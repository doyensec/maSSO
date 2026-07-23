package dashboard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"

	"masso/interceptor"
	massoSCIM "masso/scim"
	"masso/storage"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

// wsMessage is the envelope sent over WebSocket to the frontend.
type wsMessage struct {
	Type string      `json:"type"` // "intercept" or "flowlog"
	Data interface{} `json:"data"`
}

// InstanceConfig holds the runtime state for one IdP instance in duo mode.
// In single mode the Dashboard's own Engine/OIDCStor/SAMLNodeURL fields are used instead.
type InstanceConfig struct {
	Index        int
	Name         string
	Color        string // hex accent, e.g. "#fe9832"
	Port         string
	Mode         string // "oidc" or "saml"
	Issuer       string // this instance's advertised issuer (public tunnel URL or localhost)
	IssuerSource string // "cloudflared", "flag", or "default"
	Engine       *interceptor.Engine
	OIDCStor     OIDCRuntime
	SAMLNodeURL  string

	wsClients map[*websocket.Conn]bool
	wsMu      sync.Mutex
}

func (ic *InstanceConfig) sendWS(msg wsMessage) {
	ic.wsMu.Lock()
	defer ic.wsMu.Unlock()
	for conn := range ic.wsClients {
		if err := conn.WriteJSON(msg); err != nil {
			conn.Close()
			delete(ic.wsClients, conn)
		}
	}
}

// StartBroadcasts launches the goroutines that forward Engine events to
// WebSocket clients connected to this instance's /ws/{idx} endpoint.
func (ic *InstanceConfig) StartBroadcasts() {
	go func() {
		for p := range ic.Engine.WsChan {
			ic.sendWS(wsMessage{Type: "intercept", Data: p})
		}
	}()
	go func() {
		for e := range ic.Engine.FlowChan {
			ic.sendWS(wsMessage{Type: "flowlog", Data: e})
		}
	}()
}

// OIDCRuntime is satisfied by *storage.Storage and allows the dashboard to
// read and update the live OIDC configuration without importing the full type.
type OIDCRuntime interface {
	GetOIDCConfig() storage.OIDCConfig
	SetOIDCConfig(storage.OIDCConfig)
	GetMainClientID() string
	ReplaceWebClients(cfgs []storage.OIDCClientConfig)
	ResignIDToken(claimsJSON string) (string, error)
	VerifyIDToken(tokenStr string) (*storage.VerifyResult, error)
}

type Dashboard struct {
	Engine       *interceptor.Engine
	Users        storage.UserStore
	ConfigStore  storage.ConfigStore
	Logger       *slog.Logger
	Router       chi.Router
	Clients      map[*websocket.Conn]bool
	Mu           sync.Mutex
	SCIM         *massoSCIM.Client
	Issuer       string
	IssuerSource string            // "cloudflared", "flag", or "default"
	OIDCStor     OIDCRuntime       // nil in SAML mode
	SAMLNodeURL  string            // e.g. "http://localhost:7070", set in SAML mode only
	Instances    []*InstanceConfig // nil = single mode; len==2 = duo mode
}

func NewDashboard(engine *interceptor.Engine, users storage.UserStore, cs storage.ConfigStore, logger *slog.Logger, scimClient *massoSCIM.Client, issuer, issuerSource string) *Dashboard {
	d := &Dashboard{
		Engine:       engine,
		Users:        users,
		ConfigStore:  cs,
		Logger:       logger,
		Router:       chi.NewRouter(),
		Clients:      make(map[*websocket.Conn]bool),
		SCIM:         scimClient,
		Issuer:       issuer,
		IssuerSource: issuerSource,
	}
	d.routes()
	go d.broadcastIntercepts()
	go d.broadcastFlowLog()
	return d
}

func (d *Dashboard) routes() {
	d.Router.Get("/api/info", d.getInfo)
	d.Router.Get("/api/config", d.getConfig)
	d.Router.Post("/api/config", d.setConfig)
	d.Router.Post("/api/saml-config", d.setSAMLConfig)
	d.Router.Get("/api/intercepts", d.getIntercepts)
	d.Router.Post("/api/release/{id}", d.releaseResponse)

	d.Router.Get("/api/users", d.listUsers)
	d.Router.Post("/api/users", d.createUser)
	d.Router.Put("/api/users/{id}", d.updateUser)
	d.Router.Delete("/api/users/{id}", d.deleteUser)

	d.Router.Get("/api/flowlog", d.getFlowLog)
	d.Router.Delete("/api/flowlog", d.clearFlowLog)

	d.Router.Get("/api/scim/config", d.scimConfig)
	d.Router.Put("/api/scim/config", d.scimUpdateConfig)
	d.Router.Post("/api/scim/send", d.scimSend)
	d.Router.Post("/api/scim/import", d.scimImport)

	d.Router.HandleFunc("/ws", d.handleWS)

	d.Router.Get("/api/oidc-config", d.getOIDCConfig)
	d.Router.Put("/api/oidc-config", d.setOIDCConfig)
	d.Router.Get("/api/oidc-client-config", d.getOIDCClientConfig)
	d.Router.Put("/api/oidc-client-config", d.setOIDCClientConfig)

	d.Router.Post("/api/signer/sign-jwt", d.signerSignJWT)
	d.Router.Post("/api/signer/verify-jwt", d.signerVerifyJWT)
	d.Router.Post("/api/signer/sign-saml", d.signerSignSAML)
	d.Router.Post("/api/signer/sign-xml", d.signerSignXML)
	d.Router.Post("/api/signer/verify-saml", d.signerVerifySAML)

	d.Router.Get("/masso-logo.png", ServeMassoLogo)
	d.Router.Get("/", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, "dashboard/ui.html")
	})
}

// ---------------------------------------------------------------------------
// Endpoint config handlers
// ---------------------------------------------------------------------------

func (d *Dashboard) getInfo(w http.ResponseWriter, r *http.Request) {
	type instanceMeta struct {
		Index        int    `json:"index"`
		Name         string `json:"name"`
		Color        string `json:"color"`
		Port         string `json:"port"`
		Mode         string `json:"mode"`
		Issuer       string `json:"issuer"`
		IssuerSource string `json:"issuer_source"`
	}
	info := map[string]interface{}{
		"issuer":        d.Issuer,
		"issuer_source": d.IssuerSource,
		"duo":           len(d.Instances) > 0,
	}
	if len(d.Instances) > 0 {
		metas := make([]instanceMeta, len(d.Instances))
		for i, ic := range d.Instances {
			metas[i] = instanceMeta{ic.Index, ic.Name, ic.Color, ic.Port, ic.Mode, ic.Issuer, ic.IssuerSource}
		}
		info["instances"] = metas
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(info)
}

func (d *Dashboard) getIntercepts(w http.ResponseWriter, r *http.Request) {
	d.Engine.Mu.Lock()
	defer d.Engine.Mu.Unlock()
	w.Header().Set("Content-Type", "application/json")

	list := make([]*interceptor.PendingRequest, 0, len(d.Engine.Pending))
	for _, req := range d.Engine.Pending {
		list = append(list, req)
	}
	json.NewEncoder(w).Encode(list)
}

func (d *Dashboard) getConfig(w http.ResponseWriter, r *http.Request) {
	d.Engine.Mu.Lock()
	defer d.Engine.Mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(d.Engine.Endpoints)
}

func (d *Dashboard) setConfig(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		Path         string `json:"path"`
		Mode         string `json:"mode"`
		MockResponse string `json:"mock_response"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	d.Engine.Mu.Lock()
	cfg, ok := d.Engine.Endpoints[payload.Path]
	if !ok {
		d.Engine.Mu.Unlock()
		http.Error(w, "Invalid path", http.StatusNotFound)
		return
	}

	cfg.Mode = payload.Mode
	cfg.MockResponse = payload.MockResponse
	d.Engine.Mu.Unlock()

	if d.ConfigStore != nil {
		if err := d.ConfigStore.SaveEndpointConfig(0, payload.Path, cfg); err != nil {
			d.Logger.Error("Failed to persist endpoint config", "path", payload.Path, "error", err)
		}
	}

	d.Logger.Info("Updated endpoint config", "path", payload.Path, "mode", payload.Mode)
	w.WriteHeader(http.StatusOK)
}

func (d *Dashboard) setSAMLConfig(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		Path   string              `json:"path"`
		Config *storage.SAMLConfig `json:"config"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	d.Engine.Mu.Lock()
	cfg, ok := d.Engine.Endpoints[payload.Path]
	if !ok {
		d.Engine.Mu.Unlock()
		http.Error(w, "Invalid path", http.StatusNotFound)
		return
	}

	cfg.SAMLConfig = payload.Config
	d.Engine.Mu.Unlock()

	if d.ConfigStore != nil {
		if err := d.ConfigStore.SaveEndpointConfig(0, payload.Path, cfg); err != nil {
			d.Logger.Error("Failed to persist SAML config", "path", payload.Path, "error", err)
		}
	}

	d.Logger.Info("Updated SAML configuration", "path", payload.Path)
	w.WriteHeader(http.StatusOK)
}

func (d *Dashboard) releaseResponse(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	mutatedResp, _ := io.ReadAll(r.Body)

	d.Engine.Mu.Lock()
	pending, ok := d.Engine.Pending[id]
	d.Engine.Mu.Unlock()

	if !ok {
		http.Error(w, "Request ID not found or already released", http.StatusNotFound)
		return
	}

	d.Logger.Info("Releasing intercepted request", "id", id)
	pending.RespReady <- mutatedResp
	w.WriteHeader(http.StatusOK)
}

// ---------------------------------------------------------------------------
// Flow log handlers
// ---------------------------------------------------------------------------

func (d *Dashboard) getFlowLog(w http.ResponseWriter, r *http.Request) {
	d.Engine.Mu.Lock()
	entries := make([]*interceptor.FlowEntry, len(d.Engine.FlowLog))
	copy(entries, d.Engine.FlowLog)
	d.Engine.Mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(entries)
}

func (d *Dashboard) clearFlowLog(w http.ResponseWriter, r *http.Request) {
	d.Engine.ClearFlowLog()
	d.Logger.Info("Flow log cleared")
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------------------
// User management handlers
// ---------------------------------------------------------------------------

func (d *Dashboard) listUsers(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(d.Users.ListUsers())
}

func (d *Dashboard) createUser(w http.ResponseWriter, r *http.Request) {
	var user storage.User
	if err := json.NewDecoder(r.Body).Decode(&user); err != nil {
		http.Error(w, "Invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}
	if user.ID == "" {
		http.Error(w, "User ID is required", http.StatusBadRequest)
		return
	}
	if err := d.Users.AddUser(&user); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	d.Logger.Info("Created user", "id", user.ID, "username", user.Username)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(&user)
}

func (d *Dashboard) updateUser(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var user storage.User
	if err := json.NewDecoder(r.Body).Decode(&user); err != nil {
		http.Error(w, "Invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}
	user.ID = id
	if err := d.Users.UpdateUser(&user); err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	d.Logger.Info("Updated user", "id", user.ID, "username", user.Username)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(&user)
}

func (d *Dashboard) deleteUser(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := d.Users.DeleteUser(id); err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	d.Logger.Info("Deleted user", "id", id)
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------------------
// SCIM handlers
// ---------------------------------------------------------------------------

func (d *Dashboard) scimConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if d.SCIM == nil {
		json.NewEncoder(w).Encode(map[string]interface{}{"enabled": false})
		return
	}
	json.NewEncoder(w).Encode(map[string]interface{}{
		"enabled":    true,
		"base_url":   d.SCIM.Config.BaseURL,
		"token_type": d.SCIM.Config.TokenType,
		"token":      d.SCIM.Config.Token,
		"has_token":  d.SCIM.Config.Token != "",
	})
}

func (d *Dashboard) scimUpdateConfig(w http.ResponseWriter, r *http.Request) {
	if d.SCIM == nil {
		http.Error(w, `{"error":"SCIM not enabled"}`, http.StatusBadRequest)
		return
	}
	var body struct {
		BaseURL string `json:"base_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, `{"error":"Invalid JSON"}`, http.StatusBadRequest)
		return
	}
	if body.BaseURL != "" {
		d.SCIM.Config.BaseURL = strings.TrimRight(body.BaseURL, "/")
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"enabled":    true,
		"base_url":   d.SCIM.Config.BaseURL,
		"token_type": d.SCIM.Config.TokenType,
		"token":      d.SCIM.Config.Token,
		"has_token":  d.SCIM.Config.Token != "",
	})
}

func (d *Dashboard) scimSend(w http.ResponseWriter, r *http.Request) {
	if d.SCIM == nil {
		http.Error(w, `{"error":"SCIM not enabled"}`, http.StatusBadRequest)
		return
	}
	var req massoSCIM.SCIMRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"Invalid JSON: `+err.Error()+`"}`, http.StatusBadRequest)
		return
	}
	result := d.SCIM.Do(req)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

func (d *Dashboard) scimImport(w http.ResponseWriter, r *http.Request) {
	if d.SCIM == nil {
		http.Error(w, `{"error":"SCIM not enabled"}`, http.StatusBadRequest)
		return
	}
	n, err := d.SCIM.ImportUsers(d.Users)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{"imported": n, "error": err.Error()})
		return
	}
	json.NewEncoder(w).Encode(map[string]interface{}{"imported": n})
}

// ---------------------------------------------------------------------------
// OIDC config handlers
// ---------------------------------------------------------------------------

func (d *Dashboard) getOIDCConfig(w http.ResponseWriter, r *http.Request) {
	if d.OIDCStor == nil {
		http.Error(w, `{"error":"not in OIDC mode"}`, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(d.OIDCStor.GetOIDCConfig())
}

func (d *Dashboard) setOIDCConfig(w http.ResponseWriter, r *http.Request) {
	if d.OIDCStor == nil {
		http.Error(w, `{"error":"not in OIDC mode"}`, http.StatusNotFound)
		return
	}
	var cfg storage.OIDCConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		http.Error(w, `{"error":"invalid JSON"}`, http.StatusBadRequest)
		return
	}
	if cfg.AccessTokenLifetime <= 0 {
		cfg.AccessTokenLifetime = storage.DefaultOIDCConfig().AccessTokenLifetime
	}
	if cfg.RefreshTokenLifetime <= 0 {
		cfg.RefreshTokenLifetime = storage.DefaultOIDCConfig().RefreshTokenLifetime
	}
	d.OIDCStor.SetOIDCConfig(cfg)
	if err := d.ConfigStore.SaveOIDCConfig(0, cfg); err != nil {
		d.Logger.Error("Failed to persist OIDC config", "error", err)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(cfg)
}

func (d *Dashboard) getOIDCClientConfig(w http.ResponseWriter, r *http.Request) {
	if d.OIDCStor == nil {
		http.Error(w, `{"error":"not in OIDC mode"}`, http.StatusNotFound)
		return
	}
	list, err := d.ConfigStore.LoadOIDCClientConfigs()
	if err != nil {
		d.Logger.Error("Failed to load OIDC client config", "error", err)
	}
	if len(list) == 0 {
		list = []storage.OIDCClientConfig{storage.DefaultOIDCClientConfig()}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"clients": list})
}

func (d *Dashboard) setOIDCClientConfig(w http.ResponseWriter, r *http.Request) {
	if d.OIDCStor == nil {
		http.Error(w, `{"error":"not in OIDC mode"}`, http.StatusNotFound)
		return
	}
	b, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, `{"error":"read body"}`, http.StatusBadRequest)
		return
	}
	var wrap struct {
		Clients []storage.OIDCClientConfig `json:"clients"`
	}
	var clientCfgs []storage.OIDCClientConfig
	if err := json.Unmarshal(b, &wrap); err == nil && len(wrap.Clients) > 0 {
		clientCfgs = wrap.Clients
	} else {
		var one storage.OIDCClientConfig
		if err2 := json.Unmarshal(b, &one); err2 != nil || one.ClientID == "" {
			http.Error(w, `{"error":"invalid JSON: expected { \"clients\": [ ... ] } or legacy single client object"}`, http.StatusBadRequest)
			return
		}
		clientCfgs = []storage.OIDCClientConfig{one}
	}
	if len(clientCfgs) == 0 {
		http.Error(w, `{"error":"at least one client is required"}`, http.StatusBadRequest)
		return
	}
	seen := make(map[string]struct{}, len(clientCfgs))
	for _, c := range clientCfgs {
		if c.ClientID == "" {
			http.Error(w, `{"error":"each client needs client_id"}`, http.StatusBadRequest)
			return
		}
		if c.ClientID == "native" || c.ClientID == "mcp" {
			http.Error(w, `{"error":"client_id is reserved (native, mcp)"}`, http.StatusBadRequest)
			return
		}
		if len(c.RedirectURIs) == 0 {
			http.Error(w, `{"error":"at least one redirect_uri per client"}`, http.StatusBadRequest)
			return
		}
		if _, dup := seen[c.ClientID]; dup {
			http.Error(w, `{"error":"duplicate client_id"}`, http.StatusBadRequest)
			return
		}
		seen[c.ClientID] = struct{}{}
	}
	d.OIDCStor.ReplaceWebClients(clientCfgs)
	if err := d.ConfigStore.SaveOIDCClientConfigs(clientCfgs); err != nil {
		d.Logger.Error("Failed to persist OIDC client config", "error", err)
		http.Error(w, `{"error":"persist failed"}`, http.StatusInternalServerError)
		return
	}
	ids := make([]string, len(clientCfgs))
	for i, c := range clientCfgs {
		ids[i] = c.ClientID
	}
	d.Logger.Info("OIDC client configs updated", "client_ids", strings.Join(ids, ","))
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"clients": clientCfgs})
}

// ---------------------------------------------------------------------------
// Signer handlers
// ---------------------------------------------------------------------------

func (d *Dashboard) signerSignJWT(w http.ResponseWriter, r *http.Request) {
	if d.OIDCStor == nil {
		http.Error(w, `{"error":"not in OIDC mode"}`, http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, `{"error":"read body"}`, http.StatusBadRequest)
		return
	}
	// Sign whatever bytes the user sent - no validation, testers need arbitrary payloads.
	jwt, err := d.OIDCStor.ResignIDToken(string(body))
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error":%q}`, err.Error()), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"jwt": jwt})
}

func (d *Dashboard) signerVerifyJWT(w http.ResponseWriter, r *http.Request) {
	if d.OIDCStor == nil {
		http.Error(w, `{"error":"not in OIDC mode"}`, http.StatusBadRequest)
		return
	}
	var req struct {
		JWT string `json:"jwt"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.JWT == "" {
		http.Error(w, `{"error":"missing jwt field"}`, http.StatusBadRequest)
		return
	}
	result, err := d.OIDCStor.VerifyIDToken(req.JWT)
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error":%q}`, err.Error()), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

func (d *Dashboard) signerSignSAML(w http.ResponseWriter, r *http.Request) {
	if d.SAMLNodeURL == "" {
		http.Error(w, `{"error":"not in SAML mode"}`, http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, `{"error":"read body"}`, http.StatusBadRequest)
		return
	}
	resp, err := http.Post(d.SAMLNodeURL+"/sign-direct", "application/json", bytes.NewReader(body))
	if err != nil {
		d.Logger.Error("SAML sign-direct call failed", "url", d.SAMLNodeURL+"/sign-direct", "error", err)
		http.Error(w, fmt.Sprintf(`{"error":"SAML engine unavailable: %s"}`, err.Error()), http.StatusServiceUnavailable)
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

func (d *Dashboard) signerSignXML(w http.ResponseWriter, r *http.Request) {
	if d.SAMLNodeURL == "" {
		http.Error(w, `{"error":"not in SAML mode"}`, http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, `{"error":"read body"}`, http.StatusBadRequest)
		return
	}
	resp, err := http.Post(d.SAMLNodeURL+"/sign-xml", "application/json", bytes.NewReader(body))
	if err != nil {
		d.Logger.Error("SAML sign-xml call failed", "url", d.SAMLNodeURL+"/sign-xml", "error", err)
		http.Error(w, fmt.Sprintf(`{"error":"SAML engine unavailable: %s"}`, err.Error()), http.StatusServiceUnavailable)
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

func (d *Dashboard) signerVerifySAML(w http.ResponseWriter, r *http.Request) {
	if d.SAMLNodeURL == "" {
		http.Error(w, `{"error":"not in SAML mode"}`, http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, `{"error":"read body"}`, http.StatusBadRequest)
		return
	}
	resp, err := http.Post(d.SAMLNodeURL+"/verify-saml", "application/json", bytes.NewReader(body))
	if err != nil {
		d.Logger.Error("SAML verify-saml call failed", "url", d.SAMLNodeURL+"/verify-saml", "error", err)
		http.Error(w, fmt.Sprintf(`{"error":"SAML engine unavailable: %s"}`, err.Error()), http.StatusServiceUnavailable)
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

// ---------------------------------------------------------------------------
// WebSocket
// ---------------------------------------------------------------------------

func (d *Dashboard) handleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		d.Logger.Error("WebSocket upgrade failed", "error", err)
		return
	}

	d.Mu.Lock()
	d.Clients[conn] = true
	d.Mu.Unlock()

	// Collect pending intercepts under the lock, then write outside it to avoid
	// blocking the engine goroutine on slow WebSocket I/O.
	d.Engine.Mu.Lock()
	snapshot := make([]*interceptor.PendingRequest, 0, len(d.Engine.Pending))
	for _, p := range d.Engine.Pending {
		snapshot = append(snapshot, p)
	}
	d.Engine.Mu.Unlock()
	for _, p := range snapshot {
		conn.WriteJSON(wsMessage{Type: "intercept", Data: p})
	}

	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			d.Mu.Lock()
			delete(d.Clients, conn)
			d.Mu.Unlock()
			conn.Close()
			break
		}
	}
}

func (d *Dashboard) send(msg wsMessage) {
	d.Mu.Lock()
	defer d.Mu.Unlock()
	for client := range d.Clients {
		if err := client.WriteJSON(msg); err != nil {
			client.Close()
			delete(d.Clients, client)
		}
	}
}

func (d *Dashboard) broadcastIntercepts() {
	for pending := range d.Engine.WsChan {
		msg := wsMessage{Type: "intercept", Data: pending}
		d.send(msg)
		// In duo mode, also forward to the per-instance WS clients for the instance
		// that shares d.Engine (instance A). Instance B uses its own StartBroadcasts().
		for _, ic := range d.Instances {
			if ic.Engine == d.Engine {
				ic.sendWS(msg)
			}
		}
	}
}

func (d *Dashboard) broadcastFlowLog() {
	for entry := range d.Engine.FlowChan {
		msg := wsMessage{Type: "flowlog", Data: entry}
		d.send(msg)
		for _, ic := range d.Instances {
			if ic.Engine == d.Engine {
				ic.sendWS(msg)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Duo mode: instance registration and per-instance handlers
// ---------------------------------------------------------------------------

// RegisterInstances registers per-instance API and WebSocket routes, then
// starts the broadcast goroutines for each instance.
// Must be called after d.Instances is populated (i.e. after NewDashboard returns).
func (d *Dashboard) RegisterInstances() {
	d.Router.Get("/api/instances", d.listInstances)
	d.Router.Get("/api/instances/combined/flowlog", d.combinedFlowLog)
	for _, ic := range d.Instances {
		ic := ic
		idx := strconv.Itoa(ic.Index)
		base := "/api/instances/" + idx
		d.Router.Get(base+"/config", d.makeInstanceGetConfig(ic))
		d.Router.Post(base+"/config", d.makeInstanceSetConfig(ic))
		d.Router.Post(base+"/saml-config", d.makeInstanceSetSAMLConfig(ic))
		d.Router.Get(base+"/flowlog", d.makeInstanceGetFlowLog(ic))
		d.Router.Delete(base+"/flowlog", d.makeInstanceClearFlowLog(ic))
		d.Router.Get(base+"/intercepts", d.makeInstanceGetIntercepts(ic))
		d.Router.Post(base+"/release/{id}", d.makeInstanceReleaseResponse(ic))
		d.Router.Get(base+"/oidc-config", d.makeInstanceGetOIDCConfig(ic))
		d.Router.Put(base+"/oidc-config", d.makeInstanceSetOIDCConfig(ic))
		d.Router.Get(base+"/oidc-client-config", d.makeInstanceGetOIDCClientConfig(ic))
		d.Router.Put(base+"/oidc-client-config", d.makeInstanceSetOIDCClientConfig(ic))
		d.Router.Post(base+"/signer/sign-jwt", d.makeInstanceSignerSignJWT(ic))
		d.Router.Post(base+"/signer/verify-jwt", d.makeInstanceSignerVerifyJWT(ic))
		d.Router.Post(base+"/signer/sign-saml", d.makeInstanceSignerSignSAML(ic))
		d.Router.Post(base+"/signer/sign-xml", d.makeInstanceSignerSignXML(ic))
		d.Router.Post(base+"/signer/verify-saml", d.makeInstanceSignerVerifySAML(ic))
		d.Router.HandleFunc("/ws/"+idx, d.makeInstanceWS(ic))
		// Instance A shares d.Engine — its WsChan/FlowChan are already consumed
		// by broadcastIntercepts/broadcastFlowLog, which fan out to ic.wsClients too.
		// Only instance B (separate engine) needs its own broadcast goroutines.
		if ic.Engine != d.Engine {
			ic.StartBroadcasts()
		}
	}
}

func (d *Dashboard) listInstances(w http.ResponseWriter, r *http.Request) {
	type instanceMeta struct {
		Index        int    `json:"index"`
		Name         string `json:"name"`
		Color        string `json:"color"`
		Port         string `json:"port"`
		Mode         string `json:"mode"`
		Issuer       string `json:"issuer"`
		IssuerSource string `json:"issuer_source"`
	}
	list := make([]instanceMeta, len(d.Instances))
	for i, ic := range d.Instances {
		list[i] = instanceMeta{ic.Index, ic.Name, ic.Color, ic.Port, ic.Mode, ic.Issuer, ic.IssuerSource}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(list)
}

func (d *Dashboard) combinedFlowLog(w http.ResponseWriter, r *http.Request) {
	type taggedEntry struct {
		*interceptor.FlowEntry
		InstanceIdx   int    `json:"instance_idx"`
		InstanceName  string `json:"instance_name"`
		InstanceColor string `json:"instance_color"`
	}
	var all []taggedEntry
	for _, ic := range d.Instances {
		ic.Engine.Mu.Lock()
		for _, e := range ic.Engine.FlowLog {
			all = append(all, taggedEntry{
				FlowEntry:     e,
				InstanceIdx:   ic.Index,
				InstanceName:  ic.Name,
				InstanceColor: ic.Color,
			})
		}
		ic.Engine.Mu.Unlock()
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].Timestamp < all[j].Timestamp
	})
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(all)
}

func (d *Dashboard) makeInstanceGetConfig(ic *InstanceConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ic.Engine.Mu.Lock()
		defer ic.Engine.Mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(ic.Engine.Endpoints)
	}
}

func (d *Dashboard) makeInstanceSetConfig(ic *InstanceConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Path         string `json:"path"`
			Mode         string `json:"mode"`
			MockResponse string `json:"mock_response"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ic.Engine.Mu.Lock()
		cfg, ok := ic.Engine.Endpoints[payload.Path]
		if !ok {
			ic.Engine.Mu.Unlock()
			http.Error(w, "Invalid path", http.StatusNotFound)
			return
		}
		cfg.Mode = payload.Mode
		cfg.MockResponse = payload.MockResponse
		ic.Engine.Mu.Unlock()
		if d.ConfigStore != nil {
			if err := d.ConfigStore.SaveEndpointConfig(ic.Index, payload.Path, cfg); err != nil {
				d.Logger.Error("Failed to persist endpoint config", "instance", ic.Index, "path", payload.Path, "error", err)
			}
		}
		w.WriteHeader(http.StatusOK)
	}
}

func (d *Dashboard) makeInstanceSetSAMLConfig(ic *InstanceConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Path   string              `json:"path"`
			Config *storage.SAMLConfig `json:"config"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ic.Engine.Mu.Lock()
		cfg, ok := ic.Engine.Endpoints[payload.Path]
		if !ok {
			ic.Engine.Mu.Unlock()
			http.Error(w, "Invalid path", http.StatusNotFound)
			return
		}
		cfg.SAMLConfig = payload.Config
		ic.Engine.Mu.Unlock()
		if d.ConfigStore != nil {
			if err := d.ConfigStore.SaveEndpointConfig(ic.Index, payload.Path, cfg); err != nil {
				d.Logger.Error("Failed to persist SAML config", "instance", ic.Index, "path", payload.Path, "error", err)
			}
		}
		w.WriteHeader(http.StatusOK)
	}
}

func (d *Dashboard) makeInstanceGetFlowLog(ic *InstanceConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ic.Engine.Mu.Lock()
		entries := make([]*interceptor.FlowEntry, len(ic.Engine.FlowLog))
		copy(entries, ic.Engine.FlowLog)
		ic.Engine.Mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(entries)
	}
}

func (d *Dashboard) makeInstanceClearFlowLog(ic *InstanceConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ic.Engine.ClearFlowLog()
		w.WriteHeader(http.StatusNoContent)
	}
}

func (d *Dashboard) makeInstanceGetIntercepts(ic *InstanceConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ic.Engine.Mu.Lock()
		defer ic.Engine.Mu.Unlock()
		list := make([]*interceptor.PendingRequest, 0, len(ic.Engine.Pending))
		for _, req := range ic.Engine.Pending {
			list = append(list, req)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(list)
	}
}

func (d *Dashboard) makeInstanceReleaseResponse(ic *InstanceConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		mutatedResp, _ := io.ReadAll(r.Body)
		ic.Engine.Mu.Lock()
		pending, ok := ic.Engine.Pending[id]
		ic.Engine.Mu.Unlock()
		if !ok {
			http.Error(w, "Request ID not found or already released", http.StatusNotFound)
			return
		}
		pending.RespReady <- mutatedResp
		w.WriteHeader(http.StatusOK)
	}
}

func (d *Dashboard) makeInstanceGetOIDCConfig(ic *InstanceConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ic.OIDCStor == nil {
			http.Error(w, `{"error":"not in OIDC mode"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(ic.OIDCStor.GetOIDCConfig())
	}
}

func (d *Dashboard) makeInstanceSetOIDCConfig(ic *InstanceConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ic.OIDCStor == nil {
			http.Error(w, `{"error":"not in OIDC mode"}`, http.StatusNotFound)
			return
		}
		var cfg storage.OIDCConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, `{"error":"invalid JSON"}`, http.StatusBadRequest)
			return
		}
		if cfg.AccessTokenLifetime <= 0 {
			cfg.AccessTokenLifetime = storage.DefaultOIDCConfig().AccessTokenLifetime
		}
		if cfg.RefreshTokenLifetime <= 0 {
			cfg.RefreshTokenLifetime = storage.DefaultOIDCConfig().RefreshTokenLifetime
		}
		ic.OIDCStor.SetOIDCConfig(cfg)
		if err := d.ConfigStore.SaveOIDCConfig(ic.Index, cfg); err != nil {
			d.Logger.Error("Failed to persist OIDC config", "instance", ic.Index, "error", err)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(cfg)
	}
}

func (d *Dashboard) makeInstanceGetOIDCClientConfig(ic *InstanceConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ic.OIDCStor == nil {
			http.Error(w, `{"error":"not in OIDC mode"}`, http.StatusNotFound)
			return
		}
		list, err := d.ConfigStore.LoadOIDCClientConfigs()
		if err != nil {
			d.Logger.Error("Failed to load OIDC client config", "error", err)
		}
		if len(list) == 0 {
			list = []storage.OIDCClientConfig{storage.DefaultOIDCClientConfig()}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"clients": list})
	}
}

func (d *Dashboard) makeInstanceSetOIDCClientConfig(ic *InstanceConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ic.OIDCStor == nil {
			http.Error(w, `{"error":"not in OIDC mode"}`, http.StatusNotFound)
			return
		}
		b, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, `{"error":"read body"}`, http.StatusBadRequest)
			return
		}
		var wrap struct {
			Clients []storage.OIDCClientConfig `json:"clients"`
		}
		var clientCfgs []storage.OIDCClientConfig
		if err := json.Unmarshal(b, &wrap); err == nil && len(wrap.Clients) > 0 {
			clientCfgs = wrap.Clients
		} else {
			var one storage.OIDCClientConfig
			if err2 := json.Unmarshal(b, &one); err2 != nil || one.ClientID == "" {
				http.Error(w, `{"error":"invalid JSON"}`, http.StatusBadRequest)
				return
			}
			clientCfgs = []storage.OIDCClientConfig{one}
		}
		if len(clientCfgs) == 0 {
			http.Error(w, `{"error":"at least one client required"}`, http.StatusBadRequest)
			return
		}
		ic.OIDCStor.ReplaceWebClients(clientCfgs)
		if err := d.ConfigStore.SaveOIDCClientConfigs(clientCfgs); err != nil {
			d.Logger.Error("Failed to persist OIDC client config", "error", err)
			http.Error(w, `{"error":"persist failed"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"clients": clientCfgs})
	}
}

func (d *Dashboard) makeInstanceSignerSignJWT(ic *InstanceConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ic.OIDCStor == nil {
			http.Error(w, `{"error":"not in OIDC mode"}`, http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, `{"error":"read body"}`, http.StatusBadRequest)
			return
		}
		jwt, err := ic.OIDCStor.ResignIDToken(string(body))
		if err != nil {
			http.Error(w, fmt.Sprintf(`{"error":%q}`, err.Error()), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"jwt": jwt})
	}
}

func (d *Dashboard) makeInstanceSignerVerifyJWT(ic *InstanceConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ic.OIDCStor == nil {
			http.Error(w, `{"error":"not in OIDC mode"}`, http.StatusBadRequest)
			return
		}
		var req struct {
			JWT string `json:"jwt"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.JWT == "" {
			http.Error(w, `{"error":"missing jwt field"}`, http.StatusBadRequest)
			return
		}
		result, err := ic.OIDCStor.VerifyIDToken(req.JWT)
		if err != nil {
			http.Error(w, fmt.Sprintf(`{"error":%q}`, err.Error()), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(result)
	}
}

func (d *Dashboard) makeInstanceSignerSignSAML(ic *InstanceConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ic.SAMLNodeURL == "" {
			http.Error(w, `{"error":"not in SAML mode"}`, http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, `{"error":"read body"}`, http.StatusBadRequest)
			return
		}
		resp, err := http.Post(ic.SAMLNodeURL+"/sign-direct", "application/json", bytes.NewReader(body))
		if err != nil {
			http.Error(w, fmt.Sprintf(`{"error":"SAML engine unavailable: %s"}`, err.Error()), http.StatusServiceUnavailable)
			return
		}
		defer resp.Body.Close()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	}
}

func (d *Dashboard) makeInstanceSignerSignXML(ic *InstanceConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ic.SAMLNodeURL == "" {
			http.Error(w, `{"error":"not in SAML mode"}`, http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, `{"error":"read body"}`, http.StatusBadRequest)
			return
		}
		resp, err := http.Post(ic.SAMLNodeURL+"/sign-xml", "application/json", bytes.NewReader(body))
		if err != nil {
			http.Error(w, fmt.Sprintf(`{"error":"SAML engine unavailable: %s"}`, err.Error()), http.StatusServiceUnavailable)
			return
		}
		defer resp.Body.Close()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	}
}

func (d *Dashboard) makeInstanceSignerVerifySAML(ic *InstanceConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ic.SAMLNodeURL == "" {
			http.Error(w, `{"error":"not in SAML mode"}`, http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, `{"error":"read body"}`, http.StatusBadRequest)
			return
		}
		resp, err := http.Post(ic.SAMLNodeURL+"/verify-saml", "application/json", bytes.NewReader(body))
		if err != nil {
			http.Error(w, fmt.Sprintf(`{"error":"SAML engine unavailable: %s"}`, err.Error()), http.StatusServiceUnavailable)
			return
		}
		defer resp.Body.Close()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	}
}

func (d *Dashboard) makeInstanceWS(ic *InstanceConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			d.Logger.Error("WebSocket upgrade failed", "error", err, "instance", ic.Index)
			return
		}
		ic.wsMu.Lock()
		if ic.wsClients == nil {
			ic.wsClients = make(map[*websocket.Conn]bool)
		}
		ic.wsClients[conn] = true
		ic.wsMu.Unlock()

		ic.Engine.Mu.Lock()
		snapshot := make([]*interceptor.PendingRequest, 0, len(ic.Engine.Pending))
		for _, p := range ic.Engine.Pending {
			snapshot = append(snapshot, p)
		}
		ic.Engine.Mu.Unlock()
		for _, p := range snapshot {
			conn.WriteJSON(wsMessage{Type: "intercept", Data: p})
		}

		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				ic.wsMu.Lock()
				delete(ic.wsClients, conn)
				ic.wsMu.Unlock()
				conn.Close()
				break
			}
		}
	}
}
