package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

var (
	clientPort        string
	resourceServerURL string
	callbackURL       string
	clientID          string
	clientSecret      string
)

var requestedScopes = []string{"openid", "profile", "email"}

type ProtectedResourceMetadata struct {
	Resource              string   `json:"resource"`
	AuthorizationServers  []string `json:"authorization_servers"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ScopesSupported       []string `json:"scopes_supported"`
}

type OAuthASMetadata struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	JwksURI               string   `json:"jwks_uri"`
	RegistrationEndpoint  string   `json:"registration_endpoint,omitempty"`
	IntrospectionEndpoint string   `json:"introspection_endpoint,omitempty"`
	RevocationEndpoint    string   `json:"revocation_endpoint,omitempty"`
	DeviceAuthEndpoint    string   `json:"device_authorization_endpoint,omitempty"`
	ScopesSupported       []string `json:"scopes_supported,omitempty"`
	ResponseTypes         []string `json:"response_types_supported,omitempty"`
	GrantTypes            []string `json:"grant_types_supported,omitempty"`
}

type OIDCDiscovery struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	UserinfoEndpoint      string   `json:"userinfo_endpoint"`
	JwksURI               string   `json:"jwks_uri"`
}

type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token,omitempty"`
	ExpiresIn    int    `json:"expires_in"`
	IDToken      string `json:"id_token,omitempty"`
}

type FlowStep struct {
	Timestamp  string `json:"timestamp"`
	Step       string `json:"step"`
	Method     string `json:"method"`
	URL        string `json:"url"`
	ReqBody    string `json:"req_body,omitempty"`
	StatusCode int    `json:"status_code,omitempty"`
	Response   string `json:"response,omitempty"`
}

type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type JWKS struct {
	Keys []JWK `json:"keys"`
}

type ValidationCheck struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

type Session struct {
	ID           string
	State        string
	Nonce        string
	CodeVerifier string

	McpSessionID string

	RawPRM       string
	RawASMeta    string
	RawOIDCDisc  string
	PRM          *ProtectedResourceMetadata
	ASMeta       *OAuthASMetadata
	OIDCDisc     *OIDCDiscovery

	Authenticated    bool
	AuthTime         string
	RawTokenResponse string
	RawUserInfo      string

	AccessToken   string
	RefreshToken  string
	IDToken       string
	TokenType     string
	ExpiresIn     int
	IDClaims      map[string]any
	IDTokenChecks []ValidationCheck
	UserInfo      map[string]any
	FlowLog       []FlowStep

	RawRevoke string
}

var (
	sessions = make(map[string]*Session)
	sessLock sync.Mutex
	logger   *slog.Logger
)

func main() {
	defaultRS := defaultMASSOIssuer("http://localhost:8081/")
	rsFlag := flag.String("resource-server", defaultRS, "MASSO / IdP base URL (PRM, OAuth AS, token endpoints). Default: MASSO_IDP or MASSO_ISSUER, else localhost")
	idpFlag := flag.String("idp", "", "Shorthand: same as -resource-server; if set, overrides it (e.g. https://x.trycloudflare.com/ for tunneled MASSO)")
	portFlag := flag.String("port", "9997", "Port for the MCP RP test client")
	cidFlag := flag.String("client-id", "mcp", "OAuth client ID")
	csecFlag := flag.String("client-secret", "secret", "OAuth client secret")
	flag.Parse()

	raw := *rsFlag
	if strings.TrimSpace(*idpFlag) != "" {
		raw = *idpFlag
	}
	resourceServerURL = strings.TrimRight(raw, "/") + "/"
	clientPort = *portFlag
	callbackURL = "http://localhost:" + clientPort + "/callback"
	clientID = *cidFlag
	clientSecret = *csecFlag

	logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))

	mux := http.NewServeMux()
	mux.HandleFunc("/", homeHandler)
	mux.HandleFunc("/connect", connectHandler)
	mux.HandleFunc("/callback", callbackHandler)
	mux.HandleFunc("/logout", logoutHandler)
	mux.HandleFunc("/api/session", sessionAPIHandler)
	mux.HandleFunc("/api/revoke", revokeAPIHandler)
	mux.HandleFunc("/api/config", configAPIHandler)

	logger.Info("MCP client app listening", "addr", "http://localhost:"+clientPort, "resource-server", resourceServerURL)
	log.Fatal(http.ListenAndServe(":"+clientPort, mux))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func randomString(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func pkceChallenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func prettyJSON(raw string) string {
	var obj any
	if json.Unmarshal([]byte(raw), &obj) == nil {
		b, _ := json.MarshalIndent(obj, "", "  ")
		return string(b)
	}
	return raw
}

func decodeJWTPayload(jwt string) map[string]any {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return map[string]any{"error": "not a valid JWT"}
	}
	decoded, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return map[string]any{"error": "base64 decode failed"}
	}
	var claims map[string]any
	json.Unmarshal(decoded, &claims)
	return claims
}

func parseRSAPublicKey(jwk JWK) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(jwk.N)
	if err != nil {
		return nil, fmt.Errorf("decode modulus: %w", err)
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(jwk.E)
	if err != nil {
		return nil, fmt.Errorf("decode exponent: %w", err)
	}
	e := 0
	for _, b := range eBytes {
		e = e<<8 + int(b)
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: e}, nil
}

func verifyIDToken(idToken string, jwks *JWKS, expectedIssuer, expectedClientID, expectedNonce string) (map[string]any, []ValidationCheck) {
	var checks []ValidationCheck
	pass := func(name, detail string) {
		checks = append(checks, ValidationCheck{Name: name, Passed: true, Detail: detail})
	}
	fail := func(name, detail string) {
		checks = append(checks, ValidationCheck{Name: name, Passed: false, Detail: detail})
	}

	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		fail("JWT Format", fmt.Sprintf("expected 3 parts, got %d", len(parts)))
		return nil, checks
	}
	pass("JWT Format", "3-part compact serialization")

	headerBytes, _ := base64.RawURLEncoding.DecodeString(parts[0])
	var header map[string]any
	json.Unmarshal(headerBytes, &header)
	kid, _ := header["kid"].(string)
	alg, _ := header["alg"].(string)
	pass("Header Parse", fmt.Sprintf("alg=%s kid=%s", alg, kid))

	if alg != "RS256" {
		fail("Algorithm", fmt.Sprintf("unsupported alg %q", alg))
		return nil, checks
	}
	pass("Algorithm", "RS256")

	var matchingKey *JWK
	for i, k := range jwks.Keys {
		if k.Kid == kid {
			matchingKey = &jwks.Keys[i]
			break
		}
	}
	if matchingKey == nil {
		fail("Key Lookup", fmt.Sprintf("no key with kid=%q", kid))
		return nil, checks
	}
	pass("Key Lookup", fmt.Sprintf("found kid=%s", matchingKey.Kid))

	pubKey, err := parseRSAPublicKey(*matchingKey)
	if err != nil {
		fail("Key Parse", err.Error())
		return nil, checks
	}
	sigBytes, _ := base64.RawURLEncoding.DecodeString(parts[2])
	hash := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, hash[:], sigBytes); err != nil {
		fail("Signature", "RSA-SHA256 verification FAILED: "+err.Error())
	} else {
		pass("Signature", "RSA-SHA256 signature valid")
	}

	payloadBytes, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	json.Unmarshal(payloadBytes, &claims)
	pass("Payload Parse", fmt.Sprintf("%d claims", len(claims)))

	if iss, _ := claims["iss"].(string); iss != expectedIssuer {
		fail("Issuer (iss)", fmt.Sprintf("got %q, expected %q", iss, expectedIssuer))
	} else {
		pass("Issuer (iss)", iss)
	}

	switch aud := claims["aud"].(type) {
	case string:
		if aud != expectedClientID {
			fail("Audience (aud)", fmt.Sprintf("got %q, expected %q", aud, expectedClientID))
		} else {
			pass("Audience (aud)", aud)
		}
	case []any:
		found := false
		for _, a := range aud {
			if s, ok := a.(string); ok && s == expectedClientID {
				found = true
			}
		}
		if !found {
			fail("Audience (aud)", fmt.Sprintf("%v missing %q", aud, expectedClientID))
		} else {
			pass("Audience (aud)", fmt.Sprintf("%v", aud))
		}
	default:
		fail("Audience (aud)", "missing")
	}

	if nonce, _ := claims["nonce"].(string); nonce != expectedNonce {
		fail("Nonce", fmt.Sprintf("got %q, expected %q", nonce, expectedNonce))
	} else {
		pass("Nonce", "matches session nonce")
	}

	if exp, ok := claims["exp"].(float64); !ok {
		fail("Expiry (exp)", "missing")
	} else if time.Unix(int64(exp), 0).Before(time.Now()) {
		fail("Expiry (exp)", "token expired")
	} else {
		pass("Expiry (exp)", time.Unix(int64(exp), 0).Format(time.RFC3339))
	}

	return claims, checks
}

// ---------------------------------------------------------------------------
// MCP Discovery
// ---------------------------------------------------------------------------

func fetchPRM(resourceURL string) (*ProtectedResourceMetadata, string, int, error) {
	prmURL := strings.TrimRight(resourceURL, "/") + "/.well-known/oauth-protected-resource"
	resp, err := http.Get(prmURL)
	if err != nil {
		return nil, "", 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	raw := string(body)
	var prm ProtectedResourceMetadata
	if err := json.Unmarshal(body, &prm); err != nil {
		return nil, raw, resp.StatusCode, err
	}
	return &prm, raw, resp.StatusCode, nil
}

func fetchOAuthASMetadata(asURL string) (*OAuthASMetadata, string, int, error) {
	metaURL := strings.TrimRight(asURL, "/") + "/.well-known/oauth-authorization-server"
	resp, err := http.Get(metaURL)
	if err != nil {
		return nil, "", 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	raw := string(body)
	var meta OAuthASMetadata
	if err := json.Unmarshal(body, &meta); err != nil {
		return nil, raw, resp.StatusCode, err
	}
	return &meta, raw, resp.StatusCode, nil
}

func fetchOIDCDiscovery(issuerURL string) (*OIDCDiscovery, string, int, error) {
	discURL := strings.TrimRight(issuerURL, "/") + "/.well-known/openid-configuration"
	resp, err := http.Get(discURL)
	if err != nil {
		return nil, "", 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	raw := string(body)
	var disc OIDCDiscovery
	if err := json.Unmarshal(body, &disc); err != nil {
		return nil, raw, resp.StatusCode, err
	}
	return &disc, raw, resp.StatusCode, nil
}

// ---------------------------------------------------------------------------
// Session management
// ---------------------------------------------------------------------------

func getSession(r *http.Request) *Session {
	cookie, err := r.Cookie("mcp_sid")
	if err != nil {
		return nil
	}
	sessLock.Lock()
	defer sessLock.Unlock()
	return sessions[cookie.Value]
}

func createSession() *Session {
	s := &Session{ID: randomString(32)}
	sessLock.Lock()
	sessions[s.ID] = s
	sessLock.Unlock()
	return s
}

func setSessionCookie(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "mcp_sid",
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		MaxAge:   3600,
	})
}

// ---------------------------------------------------------------------------
// HTTP handlers
// ---------------------------------------------------------------------------

func homeHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	http.ServeFile(w, r, "ui.html")
}

func connectHandler(w http.ResponseWriter, r *http.Request) {
	sess := createSession()

	// ── Step 1: Fetch Protected Resource Metadata ──
	prm, rawPRM, prmStatus, err := fetchPRM(resourceServerURL)
	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp:  time.Now().Format(time.RFC3339),
		Step:       "PRM Discovery (MCP)",
		Method:     "GET",
		URL:        strings.TrimRight(resourceServerURL, "/") + "/.well-known/oauth-protected-resource",
		StatusCode: prmStatus,
		Response:   prettyJSON(rawPRM),
	})

	if err != nil {
		http.Error(w, "PRM fetch failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	sess.PRM = prm
	sess.RawPRM = rawPRM

	if len(prm.AuthorizationServers) == 0 {
		http.Error(w, "PRM contains no authorization_servers", http.StatusBadGateway)
		return
	}

	authServerURL := prm.AuthorizationServers[0]
	logger.Info("PRM resolved authorization server", "url", authServerURL)

	// ── Step 2: Fetch OAuth Authorization Server Metadata (RFC 8414) ──
	asMeta, rawAS, asStatus, _ := fetchOAuthASMetadata(authServerURL)
	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp:  time.Now().Format(time.RFC3339),
		Step:       "OAuth AS Metadata (RFC 8414)",
		Method:     "GET",
		URL:        strings.TrimRight(authServerURL, "/") + "/.well-known/oauth-authorization-server",
		StatusCode: asStatus,
		Response:   prettyJSON(rawAS),
	})

	if asMeta != nil {
		sess.ASMeta = asMeta
		sess.RawASMeta = rawAS
	}

	// ── Step 3: Also fetch OIDC Discovery (MCP clients must support both) ──
	oidcDisc, rawOIDC, oidcStatus, _ := fetchOIDCDiscovery(authServerURL)
	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp:  time.Now().Format(time.RFC3339),
		Step:       "OIDC Discovery (fallback)",
		Method:     "GET",
		URL:        strings.TrimRight(authServerURL, "/") + "/.well-known/openid-configuration",
		StatusCode: oidcStatus,
		Response:   prettyJSON(rawOIDC),
	})

	if oidcDisc != nil {
		sess.OIDCDisc = oidcDisc
		sess.RawOIDCDisc = rawOIDC
	}

	// Determine actual endpoints (prefer AS metadata, fallback to OIDC discovery)
	authzEndpoint := ""
	tokenEndpoint := ""
	if asMeta != nil && asMeta.AuthorizationEndpoint != "" {
		authzEndpoint = asMeta.AuthorizationEndpoint
		tokenEndpoint = asMeta.TokenEndpoint
	} else if oidcDisc != nil {
		authzEndpoint = oidcDisc.AuthorizationEndpoint
		tokenEndpoint = oidcDisc.TokenEndpoint
	}

	if authzEndpoint == "" || tokenEndpoint == "" {
		http.Error(w, "Could not resolve authorization/token endpoints from either OAuth AS or OIDC discovery", http.StatusBadGateway)
		return
	}

	// ── Step 4: Generate Mcp-Session-Id ──
	sess.McpSessionID = "mcp-" + randomString(16)

	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp: time.Now().Format(time.RFC3339),
		Step:      "Generate Mcp-Session-Id",
		Method:    "LOCAL",
		Response:  sess.McpSessionID,
	})

	// ── Step 5: Start authorization ──
	sess.State = randomString(16)
	sess.Nonce = randomString(16)
	sess.CodeVerifier = randomString(32)

	setSessionCookie(w, sess.ID)

	params := url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {callbackURL},
		"response_type":         {"code"},
		"scope":                 {strings.Join(requestedScopes, " ")},
		"state":                 {sess.State},
		"nonce":                 {sess.Nonce},
		"code_challenge":        {pkceChallenge(sess.CodeVerifier)},
		"code_challenge_method": {"S256"},
	}

	authURL := authzEndpoint + "?" + params.Encode()

	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp: time.Now().Format(time.RFC3339),
		Step:      "Authorization Request (MCP-resolved endpoint)",
		Method:    "GET (redirect)",
		URL:       authURL,
		ReqBody:   "Mcp-Session-Id: " + sess.McpSessionID,
	})

	http.Redirect(w, r, authURL, http.StatusFound)
}

func callbackHandler(w http.ResponseWriter, r *http.Request) {
	sess := getSession(r)
	if sess == nil {
		http.Error(w, "No active session", http.StatusBadRequest)
		return
	}

	if r.URL.Query().Get("state") != sess.State {
		http.Error(w, "State mismatch", http.StatusBadRequest)
		return
	}

	if errParam := r.URL.Query().Get("error"); errParam != "" {
		desc := r.URL.Query().Get("error_description")
		http.Error(w, fmt.Sprintf("Authorization error: %s - %s", errParam, desc), http.StatusBadRequest)
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		http.Error(w, "No authorization code", http.StatusBadRequest)
		return
	}

	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp: time.Now().Format(time.RFC3339),
		Step:      "Authorization Response",
		Method:    "GET",
		URL:       r.URL.String(),
		Response:  fmt.Sprintf("code=%s&state=%s", code, r.URL.Query().Get("state")),
	})

	// Resolve token endpoint
	tokenEndpoint := ""
	if sess.ASMeta != nil && sess.ASMeta.TokenEndpoint != "" {
		tokenEndpoint = sess.ASMeta.TokenEndpoint
	} else if sess.OIDCDisc != nil {
		tokenEndpoint = sess.OIDCDisc.TokenEndpoint
	}

	// ── Token exchange with Mcp-Session-Id ──
	data := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {callbackURL},
		"code_verifier": {sess.CodeVerifier},
	}

	req, _ := http.NewRequest("POST", tokenEndpoint, strings.NewReader(data.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Mcp-Session-Id", sess.McpSessionID)
	req.SetBasicAuth(clientID, clientSecret)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		http.Error(w, "Token exchange failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	rawTokenResp := string(body)

	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp:  time.Now().Format(time.RFC3339),
		Step:       "Token Exchange (with Mcp-Session-Id)",
		Method:     "POST",
		URL:        tokenEndpoint,
		ReqBody:    fmt.Sprintf("grant_type=authorization_code&code=%s&...\nMcp-Session-Id: %s\n[+ Basic Auth: %s:****]", code, sess.McpSessionID, clientID),
		StatusCode: resp.StatusCode,
		Response:   prettyJSON(rawTokenResp),
	})

	if resp.StatusCode != http.StatusOK {
		http.Error(w, "Token endpoint returned "+fmt.Sprint(resp.StatusCode), http.StatusBadGateway)
		return
	}

	var tokenResp TokenResponse
	json.Unmarshal(body, &tokenResp)

	sess.RawTokenResponse = rawTokenResp
	sess.AccessToken = tokenResp.AccessToken
	sess.RefreshToken = tokenResp.RefreshToken
	sess.IDToken = tokenResp.IDToken
	sess.TokenType = tokenResp.TokenType
	sess.ExpiresIn = tokenResp.ExpiresIn

	// ── JWKS + ID Token verification ──
	jwksURI := ""
	issuer := ""
	if sess.ASMeta != nil && sess.ASMeta.JwksURI != "" {
		jwksURI = sess.ASMeta.JwksURI
		issuer = sess.ASMeta.Issuer
	} else if sess.OIDCDisc != nil {
		jwksURI = sess.OIDCDisc.JwksURI
		issuer = sess.OIDCDisc.Issuer
	}

	if jwksURI != "" && tokenResp.IDToken != "" {
		jwksResp, err := http.Get(jwksURI)
		if err == nil {
			defer jwksResp.Body.Close()
			jwksBody, _ := io.ReadAll(jwksResp.Body)
			rawJWKS := string(jwksBody)

			sess.FlowLog = append(sess.FlowLog, FlowStep{
				Timestamp:  time.Now().Format(time.RFC3339),
				Step:       "JWKS Fetch",
				Method:     "GET",
				URL:        jwksURI,
				StatusCode: jwksResp.StatusCode,
				Response:   prettyJSON(rawJWKS),
			})

			var jwks JWKS
			if json.Unmarshal(jwksBody, &jwks) == nil {
				claims, validationChecks := verifyIDToken(tokenResp.IDToken, &jwks, issuer, clientID, sess.Nonce)
				sess.IDClaims = claims
				sess.IDTokenChecks = validationChecks

				var summary strings.Builder
				for _, c := range validationChecks {
					status := "PASS"
					if !c.Passed {
						status = "FAIL"
					}
					summary.WriteString(fmt.Sprintf("[%s] %s: %s\n", status, c.Name, c.Detail))
				}
				sess.FlowLog = append(sess.FlowLog, FlowStep{
					Timestamp: time.Now().Format(time.RFC3339),
					Step:      "ID Token Verification",
					Method:    fmt.Sprintf("%d checks", len(validationChecks)),
					Response:  summary.String(),
				})
			}
		}
	} else if tokenResp.IDToken != "" {
		sess.IDClaims = decodeJWTPayload(tokenResp.IDToken)
	}

	// ── UserInfo ──
	userinfoEndpoint := ""
	if sess.OIDCDisc != nil {
		userinfoEndpoint = sess.OIDCDisc.UserinfoEndpoint
	}
	if userinfoEndpoint != "" && tokenResp.AccessToken != "" {
		uiReq, _ := http.NewRequest("GET", userinfoEndpoint, nil)
		uiReq.Header.Set("Authorization", "Bearer "+tokenResp.AccessToken)
		uiReq.Header.Set("Mcp-Session-Id", sess.McpSessionID)

		uiResp, err := http.DefaultClient.Do(uiReq)
		if err == nil {
			defer uiResp.Body.Close()
			uiBody, _ := io.ReadAll(uiResp.Body)
			rawUI := string(uiBody)

			sess.FlowLog = append(sess.FlowLog, FlowStep{
				Timestamp:  time.Now().Format(time.RFC3339),
				Step:       "UserInfo (with Mcp-Session-Id)",
				Method:     "GET",
				URL:        userinfoEndpoint,
				ReqBody:    "Mcp-Session-Id: " + sess.McpSessionID,
				StatusCode: uiResp.StatusCode,
				Response:   prettyJSON(rawUI),
			})

			var userinfo map[string]any
			json.Unmarshal(uiBody, &userinfo)
			sess.UserInfo = userinfo
			sess.RawUserInfo = rawUI
		}
	}

	sess.Authenticated = true
	sess.AuthTime = time.Now().Format(time.RFC3339)

	http.Redirect(w, r, "/", http.StatusFound)
}

func logoutHandler(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("mcp_sid")
	if err == nil {
		sessLock.Lock()
		delete(sessions, cookie.Value)
		sessLock.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "mcp_sid", Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/", http.StatusFound)
}

func sessionAPIHandler(w http.ResponseWriter, r *http.Request) {
	sess := getSession(r)
	w.Header().Set("Content-Type", "application/json")
	if sess == nil || !sess.Authenticated {
		json.NewEncoder(w).Encode(map[string]any{"authenticated": false})
		return
	}

	json.NewEncoder(w).Encode(map[string]any{
		"authenticated":      true,
		"auth_time":          sess.AuthTime,
		"access_token":       sess.AccessToken,
		"id_token":           sess.IDToken,
		"token_type":         sess.TokenType,
		"expires_in":         sess.ExpiresIn,
		"id_claims":          sess.IDClaims,
		"id_token_checks":    sess.IDTokenChecks,
		"userinfo":           sess.UserInfo,
		"raw_token_response": sess.RawTokenResponse,
		"raw_userinfo":       sess.RawUserInfo,
		"raw_prm":            sess.RawPRM,
		"raw_as_meta":        sess.RawASMeta,
		"raw_oidc_disc":      sess.RawOIDCDisc,
		"mcp_session_id":     sess.McpSessionID,
		"flow_log":           sess.FlowLog,
		"raw_revoke":         sess.RawRevoke,
	})
}

func revokeAPIHandler(w http.ResponseWriter, r *http.Request) {
	sess := getSession(r)
	if sess == nil || !sess.Authenticated {
		http.Error(w, "Not authenticated", http.StatusUnauthorized)
		return
	}

	revokeURL := resourceServerURL + "oauth/revoke"

	data := url.Values{
		"token":           {sess.AccessToken},
		"token_type_hint": {"access_token"},
	}

	req, _ := http.NewRequest("POST", revokeURL, strings.NewReader(data.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Mcp-Session-Id", sess.McpSessionID)
	req.SetBasicAuth(clientID, clientSecret)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		http.Error(w, "Revocation failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	raw := string(body)

	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp:  time.Now().Format(time.RFC3339),
		Step:       "Token Revocation (MCP - access invalidation test)",
		Method:     "POST",
		URL:        revokeURL,
		ReqBody:    "token=...&token_type_hint=access_token\nMcp-Session-Id: " + sess.McpSessionID,
		StatusCode: resp.StatusCode,
		Response:   raw,
	})

	sess.RawRevoke = raw

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"status": resp.StatusCode, "response": raw})
}

func configAPIHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"resource_server": resourceServerURL,
		"redirect_uri":    callbackURL,
		"client_port":     clientPort,
		"client_id":       clientID,
	})
}

func defaultMASSOIssuer(fallback string) string {
	if s := strings.TrimSpace(os.Getenv("MASSO_IDP")); s != "" {
		return strings.TrimRight(s, "/") + "/"
	}
	if s := strings.TrimSpace(os.Getenv("MASSO_ISSUER")); s != "" {
		return strings.TrimRight(s, "/") + "/"
	}
	return fallback
}
