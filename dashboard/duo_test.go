package dashboard_test

// Functional tests for duo mode: two independent IdP instances behind one
// dashboard. Covers per-instance isolation, per-instance persistence (Option B),
// the combined flow log, and the WebSocket fan-out that replaced the buggy
// dual-consumer broadcast.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"masso/dashboard"
	"masso/interceptor"
	"masso/storage"

	"github.com/gorilla/websocket"
)

// newDuoDashboard builds a dashboard with two OIDC instances sharing one SQLite
// store, exactly as main.go's duo branch wires it: instance A shares the
// dashboard's own engine, instance B has its own engine.
func newDuoDashboard(t *testing.T) (*dashboard.Dashboard, *storage.SQLiteStore, *interceptor.Engine, *interceptor.Engine) {
	t.Helper()
	sqlStore, err := storage.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	t.Cleanup(func() { sqlStore.Close() })

	storA := storage.NewStorageWithClients(sqlStore, map[string]*storage.Client{})
	storB := storage.NewStorageWithClients(sqlStore, map[string]*storage.Client{})

	engA := interceptor.NewEngine(quietLogger(), "oidc")
	engB := interceptor.NewEngine(quietLogger(), "oidc")

	dash := dashboard.NewDashboard(engA, sqlStore, sqlStore, quietLogger(), nil,
		"http://localhost:9001/", "default")
	dash.OIDCStor = storA

	dash.Instances = []*dashboard.InstanceConfig{
		{Index: 0, Name: "Acme Corp", Color: "#fe9832", Port: "9001", Mode: "oidc",
			Issuer: "http://localhost:9001/", IssuerSource: "default", Engine: engA, OIDCStor: storA},
		{Index: 1, Name: "Contoso Corp", Color: "#4a9eff", Port: "9003", Mode: "oidc",
			Issuer: "http://localhost:9003/", IssuerSource: "default", Engine: engB, OIDCStor: storB},
	}
	dash.RegisterInstances()
	return dash, sqlStore, engA, engB
}

func TestDuo_InfoListsBothInstances(t *testing.T) {
	dash, _, _, _ := newDuoDashboard(t)
	rec := do(t, dash, http.MethodGet, "/api/info", "")
	var info struct {
		Duo       bool `json:"duo"`
		Instances []struct {
			Index int    `json:"index"`
			Name  string `json:"name"`
			Color string `json:"color"`
			Port  string `json:"port"`
			Mode  string `json:"mode"`
		} `json:"instances"`
	}
	json.NewDecoder(rec.Body).Decode(&info)
	if !info.Duo {
		t.Fatal("expected duo=true")
	}
	if len(info.Instances) != 2 {
		t.Fatalf("expected 2 instances, got %d", len(info.Instances))
	}
	if info.Instances[0].Name != "Acme Corp" || info.Instances[1].Name != "Contoso Corp" {
		t.Errorf("instance names wrong: %+v", info.Instances)
	}
	if info.Instances[0].Port != "9001" || info.Instances[1].Port != "9003" {
		t.Errorf("instance ports wrong: %+v", info.Instances)
	}
}

func TestDuo_ListInstancesEndpoint(t *testing.T) {
	dash, _, _, _ := newDuoDashboard(t)
	rec := do(t, dash, http.MethodGet, "/api/instances", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/instances: %d", rec.Code)
	}
	var list []map[string]interface{}
	json.NewDecoder(rec.Body).Decode(&list)
	if len(list) != 2 {
		t.Fatalf("expected 2 instances, got %d", len(list))
	}
}

// TestDuo_ConfigIsolationAndPersistence is the core Option B guarantee: editing
// one instance's endpoint config neither affects the other in memory nor clobbers
// it in the store — each is keyed and reloaded by instance index.
func TestDuo_ConfigIsolationAndPersistence(t *testing.T) {
	dash, store, _, _ := newDuoDashboard(t)

	// A -> mock, B -> intercept, same endpoint.
	if r := do(t, dash, http.MethodPost, "/api/instances/0/config",
		`{"path":"/oauth/token","mode":"mock","mock_response":"{\"a\":1}"}`); r.Code != http.StatusOK {
		t.Fatalf("set A: %d %s", r.Code, r.Body)
	}
	if r := do(t, dash, http.MethodPost, "/api/instances/1/config",
		`{"path":"/oauth/token","mode":"intercept"}`); r.Code != http.StatusOK {
		t.Fatalf("set B: %d %s", r.Code, r.Body)
	}

	// In-memory isolation.
	if got := instanceMode(t, dash, 0, "/oauth/token"); got != "mock" {
		t.Errorf("instance A mode = %q, want mock", got)
	}
	if got := instanceMode(t, dash, 1, "/oauth/token"); got != "intercept" {
		t.Errorf("instance B mode = %q, want intercept", got)
	}

	// Persisted separately by instance index (no clobbering).
	a, _ := store.LoadEndpointConfigs(0)
	b, _ := store.LoadEndpointConfigs(1)
	if a["/oauth/token"].Mode != "mock" {
		t.Errorf("persisted A = %q, want mock", a["/oauth/token"].Mode)
	}
	if b["/oauth/token"].Mode != "intercept" {
		t.Errorf("persisted B = %q, want intercept", b["/oauth/token"].Mode)
	}
}

func TestDuo_OIDCConfigIsolation(t *testing.T) {
	dash, store, _, _ := newDuoDashboard(t)

	do(t, dash, http.MethodPut, "/api/instances/0/oidc-config",
		`{"access_token_lifetime":111,"refresh_token_lifetime":18000,"always_issue_refresh_token":true}`)
	do(t, dash, http.MethodPut, "/api/instances/1/oidc-config",
		`{"access_token_lifetime":222,"refresh_token_lifetime":18000,"always_issue_refresh_token":true}`)

	a, _ := store.LoadOIDCConfig(0)
	b, _ := store.LoadOIDCConfig(1)
	if a.AccessTokenLifetime != 111 {
		t.Errorf("instance 0 access lifetime = %d, want 111", a.AccessTokenLifetime)
	}
	if b.AccessTokenLifetime != 222 {
		t.Errorf("instance 1 access lifetime = %d, want 222", b.AccessTokenLifetime)
	}
}

// TestDuo_InfoIncludesPerInstanceIssuer verifies /api/info surfaces each
// instance's own issuer and issuer_source, so the single dashboard can display
// the real issuer (e.g. a per-IdP cloudflared URL) of whichever IdP is selected.
func TestDuo_InfoIncludesPerInstanceIssuer(t *testing.T) {
	dash, _, _, _ := newDuoDashboard(t)
	rec := do(t, dash, http.MethodGet, "/api/info", "")
	var info struct {
		Instances []struct {
			Index        int    `json:"index"`
			Issuer       string `json:"issuer"`
			IssuerSource string `json:"issuer_source"`
		} `json:"instances"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&info); err != nil {
		t.Fatalf("decode /api/info: %v", err)
	}
	if len(info.Instances) != 2 {
		t.Fatalf("expected 2 instances, got %d", len(info.Instances))
	}
	if info.Instances[0].Issuer != "http://localhost:9001/" {
		t.Errorf("instance 0 issuer = %q, want http://localhost:9001/", info.Instances[0].Issuer)
	}
	if info.Instances[1].Issuer != "http://localhost:9003/" {
		t.Errorf("instance 1 issuer = %q, want http://localhost:9003/", info.Instances[1].Issuer)
	}
	if info.Instances[0].Issuer == info.Instances[1].Issuer {
		t.Errorf("instances share the same issuer %q; each must report its own", info.Instances[0].Issuer)
	}
	if info.Instances[1].IssuerSource != "default" {
		t.Errorf("instance 1 issuer_source = %q, want default", info.Instances[1].IssuerSource)
	}
}

// newDuoSAMLDashboard builds a dashboard with two SAML instances, mirroring
// main.go's SAML duo branch: each instance has its own SAML engine (with a
// /saml/sso endpoint) sharing one SQLite store.
func newDuoSAMLDashboard(t *testing.T) (*dashboard.Dashboard, *storage.SQLiteStore) {
	t.Helper()
	sqlStore, err := storage.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	t.Cleanup(func() { sqlStore.Close() })

	engA := interceptor.NewEngine(quietLogger(), "saml")
	engB := interceptor.NewEngine(quietLogger(), "saml")

	dash := dashboard.NewDashboard(engA, sqlStore, sqlStore, quietLogger(), nil,
		"http://localhost:9001/", "default")

	dash.Instances = []*dashboard.InstanceConfig{
		{Index: 0, Name: "Acme Corp", Color: "#fe9832", Port: "9001", Mode: "saml",
			Issuer: "http://localhost:9001/", IssuerSource: "default", Engine: engA, SAMLNodeURL: "http://localhost:7070"},
		{Index: 1, Name: "Contoso Corp", Color: "#4a9eff", Port: "9003", Mode: "saml",
			Issuer: "http://localhost:9003/", IssuerSource: "default", Engine: engB, SAMLNodeURL: "http://localhost:7071"},
	}
	dash.RegisterInstances()
	return dash, sqlStore
}

// TestDuo_SAMLConfigIsolation confirms editing an IdP's SAML settings from the
// dashboard targets the currently selected instance only: setting a distinct
// IssuerID on each instance neither clobbers the other in memory nor in the
// index-keyed store.
func TestDuo_SAMLConfigIsolation(t *testing.T) {
	dash, store := newDuoSAMLDashboard(t)

	if r := do(t, dash, http.MethodPost, "/api/instances/0/saml-config",
		`{"path":"/saml/sso","config":{"issuer_id":"https://idp-a.example/"}}`); r.Code != http.StatusOK {
		t.Fatalf("set SAML A: %d %s", r.Code, r.Body)
	}
	if r := do(t, dash, http.MethodPost, "/api/instances/1/saml-config",
		`{"path":"/saml/sso","config":{"issuer_id":"https://idp-b.example/"}}`); r.Code != http.StatusOK {
		t.Fatalf("set SAML B: %d %s", r.Code, r.Body)
	}

	// Persisted separately by instance index.
	a, _ := store.LoadEndpointConfigs(0)
	b, _ := store.LoadEndpointConfigs(1)
	if a["/saml/sso"].SAMLConfig == nil || a["/saml/sso"].SAMLConfig.IssuerID != "https://idp-a.example/" {
		t.Errorf("instance 0 SAML issuer_id = %+v, want https://idp-a.example/", a["/saml/sso"].SAMLConfig)
	}
	if b["/saml/sso"].SAMLConfig == nil || b["/saml/sso"].SAMLConfig.IssuerID != "https://idp-b.example/" {
		t.Errorf("instance 1 SAML issuer_id = %+v, want https://idp-b.example/", b["/saml/sso"].SAMLConfig)
	}
}

func TestDuo_CombinedFlowLogMergesAndTags(t *testing.T) {
	dash, _, engA, engB := newDuoDashboard(t)

	engA.Mu.Lock()
	engA.FlowLog = append(engA.FlowLog, &interceptor.FlowEntry{ID: "a1", Timestamp: "2026-01-01T00:00:01Z", Path: "/authorize"})
	engA.Mu.Unlock()
	engB.Mu.Lock()
	engB.FlowLog = append(engB.FlowLog, &interceptor.FlowEntry{ID: "b1", Timestamp: "2026-01-01T00:00:00Z", Path: "/authorize"})
	engB.Mu.Unlock()

	rec := do(t, dash, http.MethodGet, "/api/instances/combined/flowlog", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("combined flowlog: %d", rec.Code)
	}
	var entries []struct {
		ID            string `json:"id"`
		InstanceIdx   int    `json:"instance_idx"`
		InstanceName  string `json:"instance_name"`
		InstanceColor string `json:"instance_color"`
	}
	json.NewDecoder(rec.Body).Decode(&entries)
	if len(entries) != 2 {
		t.Fatalf("expected 2 merged entries, got %d", len(entries))
	}
	// Sorted by timestamp ascending: b1 (00:00:00) before a1 (00:00:01).
	if entries[0].ID != "b1" || entries[1].ID != "a1" {
		t.Errorf("entries not sorted by timestamp: %+v", entries)
	}
	// Each entry tagged with its instance metadata.
	for _, e := range entries {
		if e.ID == "a1" && (e.InstanceIdx != 0 || e.InstanceName != "Acme Corp") {
			t.Errorf("a1 tagged wrong: %+v", e)
		}
		if e.ID == "b1" && (e.InstanceIdx != 1 || e.InstanceName != "Contoso Corp") {
			t.Errorf("b1 tagged wrong: %+v", e)
		}
	}
}

// TestDuo_WebSocketFanout verifies the dual-consumer fix: an event on instance
// A's engine reaches BOTH the main /ws and the per-instance /ws/0 (no stealing),
// while instance B's engine reaches only /ws/1.
func TestDuo_WebSocketFanout(t *testing.T) {
	dash, _, engA, engB := newDuoDashboard(t)
	srv := httptest.NewServer(dash.Router)
	defer srv.Close()
	wsBase := "ws" + strings.TrimPrefix(srv.URL, "http")

	main := dialWS(t, wsBase+"/ws")
	defer main.Close()
	a := dialWS(t, wsBase+"/ws/0")
	defer a.Close()
	b := dialWS(t, wsBase+"/ws/1")
	defer b.Close()

	// Give the server goroutines time to register all three connections before
	// pushing events (otherwise a fast push races the read loop).
	time.Sleep(200 * time.Millisecond)

	// Push a flow entry on engine A -> expected on main and /ws/0, NOT /ws/1.
	engA.FlowChan <- &interceptor.FlowEntry{ID: "flowA", Timestamp: "2026-01-01T00:00:00Z", Path: "/authorize"}
	if id := readFlowID(t, main, 2*time.Second); id != "flowA" {
		t.Errorf("main /ws did not receive engine A event, got %q", id)
	}
	if id := readFlowID(t, a, 2*time.Second); id != "flowA" {
		t.Errorf("/ws/0 did not receive engine A event, got %q", id)
	}

	// Push a flow entry on engine B -> expected on /ws/1 only.
	engB.FlowChan <- &interceptor.FlowEntry{ID: "flowB", Timestamp: "2026-01-01T00:00:01Z", Path: "/authorize"}
	if id := readFlowID(t, b, 2*time.Second); id != "flowB" {
		t.Errorf("/ws/1 did not receive engine B event, got %q", id)
	}
	// The main dashboard socket (bound to engine A) must NOT see engine B's event.
	if id := readFlowID(t, main, 500*time.Millisecond); id != "" {
		t.Errorf("main /ws leaked an engine B event: %q", id)
	}
}

// ─── helpers ─────────────────────────────────────────────────────────────────

func instanceMode(t *testing.T, dash *dashboard.Dashboard, idx int, path string) string {
	t.Helper()
	rec := do(t, dash, http.MethodGet, "/api/instances/"+strconv.Itoa(idx)+"/config", "")
	var cfg map[string]struct {
		Mode string `json:"mode"`
	}
	json.NewDecoder(rec.Body).Decode(&cfg)
	return cfg[path].Mode
}

func dialWS(t *testing.T, url string) *websocket.Conn {
	t.Helper()
	c, _, err := websocket.DefaultDialer.Dial(url, nil)
	if err != nil {
		t.Fatalf("dial %s: %v", url, err)
	}
	return c
}

// readFlowID reads WebSocket messages until it sees a flowlog message and returns
// its entry ID, or "" if the deadline passes with none. Non-flowlog messages
// (e.g. the initial intercept snapshot) are skipped.
func readFlowID(t *testing.T, c *websocket.Conn, wait time.Duration) string {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(wait))
	for {
		var msg struct {
			Type string `json:"type"`
			Data struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := c.ReadJSON(&msg); err != nil {
			return ""
		}
		if msg.Type == "flowlog" {
			return msg.Data.ID
		}
	}
}
