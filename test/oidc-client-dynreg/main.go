package main

import (
	"bytes"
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
	clientPort  string
	issuerURL   string
	callbackURL string
)

var requestedScopes = []string{"openid", "profile", "email"}

type OIDCDiscovery struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	UserinfoEndpoint      string   `json:"userinfo_endpoint"`
	JwksURI               string   `json:"jwks_uri"`
	IntrospectionEndpoint string   `json:"introspection_endpoint,omitempty"`
	RevocationEndpoint    string   `json:"revocation_endpoint,omitempty"`
	EndSessionEndpoint    string   `json:"end_session_endpoint,omitempty"`
	RegistrationEndpoint  string   `json:"registration_endpoint,omitempty"`
	ScopesSupported       []string `json:"scopes_supported,omitempty"`
}

type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token,omitempty"`
	ExpiresIn    int    `json:"expires_in"`
	IDToken      string `json:"id_token,omitempty"`
}

type RegistrationResponse struct {
	ClientID              string   `json:"client_id"`
	ClientSecret          string   `json:"client_secret"`
	ClientIDIssuedAt      int64    `json:"client_id_issued_at"`
	ClientSecretExpiresAt int64    `json:"client_secret_expires_at"`
	RedirectURIs          []string `json:"redirect_uris"`
	ClientName            string   `json:"client_name"`
	LogoURI               string   `json:"logo_uri,omitempty"`
	ClientURI             string   `json:"client_uri,omitempty"`
	PolicyURI             string   `json:"policy_uri,omitempty"`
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

	DynClientID     string
	DynClientSecret string
	RawRegistration string

	Authenticated    bool
	AuthTime         string
	RawTokenResponse string
	RawUserInfo      string
	RawDiscovery     string

	AccessToken   string
	RefreshToken  string
	IDToken       string
	TokenType     string
	ExpiresIn     int
	IDClaims      map[string]any
	IDTokenChecks []ValidationCheck
	UserInfo      map[string]any
	FlowLog       []FlowStep

	RawIntrospect    string
	IntrospectResult map[string]any
	RawRevoke        string
}

var (
	sessions     = make(map[string]*Session)
	sessLock     sync.Mutex
	discovery    *OIDCDiscovery
	rawDiscovery string
	logger       *slog.Logger
)

func main() {
	defaultIss := defaultMASSOIssuer("http://localhost:8081/")
	issuerFlag := flag.String("issuer", defaultIss, "MASSO IdP issuer URL (e.g. https://x.trycloudflare.com/ for Quick Tunnel). Default: MASSO_IDP or MASSO_ISSUER, else localhost")
	idpFlag := flag.String("idp", "", "Shorthand: same as -issuer; if set, overrides -issuer")
	portFlag := flag.String("port", "9998", "Port for the DynReg RP test client")
	flag.Parse()

	raw := *issuerFlag
	if strings.TrimSpace(*idpFlag) != "" {
		raw = *idpFlag
	}
	issuerURL = strings.TrimRight(raw, "/") + "/"
	clientPort = *portFlag
	callbackURL = "http://localhost:" + clientPort + "/callback"

	logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))

	if err := fetchDiscovery(); err != nil {
		logger.Warn("Could not fetch OIDC discovery on startup", "error", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", homeHandler)
	mux.HandleFunc("/login", loginHandler)
	mux.HandleFunc("/callback", callbackHandler)
	mux.HandleFunc("/logout", logoutHandler)
	mux.HandleFunc("/api/session", sessionAPIHandler)
	mux.HandleFunc("/api/introspect", introspectAPIHandler)
	mux.HandleFunc("/api/revoke", revokeAPIHandler)
	mux.HandleFunc("/api/discovery", discoveryAPIHandler)
	mux.HandleFunc("/api/config", configAPIHandler)

	logger.Info("DynReg client app listening", "addr", "http://localhost:"+clientPort, "issuer", issuerURL)
	log.Fatal(http.ListenAndServe(":"+clientPort, mux))
}

// ---------------------------------------------------------------------------
// OIDC helpers
// ---------------------------------------------------------------------------

func fetchDiscovery() error {
	resp, err := http.Get(issuerURL + ".well-known/openid-configuration")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	rawDiscovery = string(body)
	discovery = &OIDCDiscovery{}
	return json.Unmarshal(body, discovery)
}

func randomString(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func pkceChallenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func decodeJWTPayload(jwt string) map[string]any {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return map[string]any{"error": "not a valid JWT"}
	}
	decoded, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return map[string]any{"error": "base64 decode failed: " + err.Error()}
	}
	var claims map[string]any
	if err := json.Unmarshal(decoded, &claims); err != nil {
		return map[string]any{"error": "JSON parse failed: " + err.Error()}
	}
	return claims
}

func prettyJSON(raw string) string {
	var obj any
	if json.Unmarshal([]byte(raw), &obj) == nil {
		b, _ := json.MarshalIndent(obj, "", "  ")
		return string(b)
	}
	return raw
}

func fetchJWKS() (*JWKS, string, int, error) {
	if discovery == nil || discovery.JwksURI == "" {
		return nil, "", 0, fmt.Errorf("no jwks_uri in discovery")
	}
	resp, err := http.Get(discovery.JwksURI)
	if err != nil {
		return nil, "", 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	raw := string(body)
	var jwks JWKS
	if err := json.Unmarshal(body, &jwks); err != nil {
		return nil, raw, resp.StatusCode, err
	}
	return &jwks, raw, resp.StatusCode, nil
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

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		fail("Header Decode", err.Error())
		return nil, checks
	}
	var header map[string]any
	json.Unmarshal(headerBytes, &header)
	kid, _ := header["kid"].(string)
	alg, _ := header["alg"].(string)
	pass("Header Parse", fmt.Sprintf("alg=%s kid=%s", alg, kid))

	if alg != "RS256" {
		fail("Algorithm", fmt.Sprintf("unsupported alg %q, expected RS256", alg))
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
		fail("Key Lookup", fmt.Sprintf("no key with kid=%q in JWKS", kid))
		return nil, checks
	}
	pass("Key Lookup", fmt.Sprintf("found kid=%s", matchingKey.Kid))

	pubKey, err := parseRSAPublicKey(*matchingKey)
	if err != nil {
		fail("Key Parse", err.Error())
		return nil, checks
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		fail("Signature Decode", err.Error())
		return nil, checks
	}
	hash := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, hash[:], sigBytes); err != nil {
		fail("Signature", "RSA-SHA256 verification FAILED: "+err.Error())
	} else {
		pass("Signature", "RSA-SHA256 signature valid")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		fail("Payload Decode", err.Error())
		return nil, checks
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		fail("Payload Parse", err.Error())
		return nil, checks
	}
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
				break
			}
		}
		if !found {
			fail("Audience (aud)", fmt.Sprintf("%v does not contain %q", aud, expectedClientID))
		} else {
			pass("Audience (aud)", fmt.Sprintf("%v", aud))
		}
	default:
		fail("Audience (aud)", "missing or invalid type")
	}

	if nonce, _ := claims["nonce"].(string); nonce != expectedNonce {
		fail("Nonce", fmt.Sprintf("got %q, expected %q", nonce, expectedNonce))
	} else {
		pass("Nonce", "matches session nonce")
	}

	if exp, ok := claims["exp"].(float64); !ok {
		fail("Expiry (exp)", "missing or invalid")
	} else if time.Unix(int64(exp), 0).Before(time.Now()) {
		fail("Expiry (exp)", fmt.Sprintf("expired at %s", time.Unix(int64(exp), 0).Format(time.RFC3339)))
	} else {
		pass("Expiry (exp)", fmt.Sprintf("valid until %s", time.Unix(int64(exp), 0).Format(time.RFC3339)))
	}

	return claims, checks
}

// ---------------------------------------------------------------------------
// Dynamic Registration
// ---------------------------------------------------------------------------

func dynamicRegister() (*RegistrationResponse, string, int, error) {
	regEndpoint := issuerURL + "register"

	regReq := map[string]any{
		"redirect_uris":              []string{callbackURL},
		"client_name":                "VulnCorp DynReg Client",
		"token_endpoint_auth_method": "client_secret_basic",
		"grant_types":                []string{"authorization_code"},
		"response_types":             []string{"code"},
	}

	body, _ := json.Marshal(regReq)
	resp, err := http.Post(regEndpoint, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, "", 0, err
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	raw := string(respBody)

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return nil, raw, resp.StatusCode, fmt.Errorf("registration returned %d: %s", resp.StatusCode, raw)
	}

	var regResp RegistrationResponse
	if err := json.Unmarshal(respBody, &regResp); err != nil {
		return nil, raw, resp.StatusCode, err
	}
	return &regResp, raw, resp.StatusCode, nil
}

// ---------------------------------------------------------------------------
// Session management
// ---------------------------------------------------------------------------

func getSession(r *http.Request) *Session {
	cookie, err := r.Cookie("dynreg_sid")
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
		Name:     "dynreg_sid",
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

func loginHandler(w http.ResponseWriter, r *http.Request) {
	if err := fetchDiscovery(); err != nil {
		http.Error(w, "Cannot reach OIDC provider: "+err.Error(), http.StatusBadGateway)
		return
	}

	sess := createSession()
	sess.RawDiscovery = rawDiscovery

	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp: time.Now().Format(time.RFC3339),
		Step:      "Discovery",
		Method:    "GET",
		URL:       issuerURL + ".well-known/openid-configuration",
		Response:  prettyJSON(rawDiscovery),
	})

	// ── Step 1: Dynamic Registration ──
	regResp, rawReg, regStatus, err := dynamicRegister()
	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp:  time.Now().Format(time.RFC3339),
		Step:       "Dynamic Client Registration (RFC 7591)",
		Method:     "POST",
		URL:        issuerURL + "register",
		ReqBody:    `{"redirect_uris":["` + callbackURL + `"],"client_name":"VulnCorp DynReg Client","token_endpoint_auth_method":"client_secret_basic","grant_types":["authorization_code"],"response_types":["code"]}`,
		StatusCode: regStatus,
		Response:   prettyJSON(rawReg),
	})

	if err != nil {
		http.Error(w, "Dynamic registration failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	sess.DynClientID = regResp.ClientID
	sess.DynClientSecret = regResp.ClientSecret
	sess.RawRegistration = rawReg

	logger.Info("Dynamically registered", "client_id", regResp.ClientID)

	// ── Step 2: Authorize ──
	sess.State = randomString(16)
	sess.Nonce = randomString(16)
	sess.CodeVerifier = randomString(32)

	setSessionCookie(w, sess.ID)

	params := url.Values{
		"client_id":             {sess.DynClientID},
		"redirect_uri":          {callbackURL},
		"response_type":         {"code"},
		"scope":                 {strings.Join(requestedScopes, " ")},
		"state":                 {sess.State},
		"nonce":                 {sess.Nonce},
		"code_challenge":        {pkceChallenge(sess.CodeVerifier)},
		"code_challenge_method": {"S256"},
	}

	authURL := discovery.AuthorizationEndpoint + "?" + params.Encode()

	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp: time.Now().Format(time.RFC3339),
		Step:      "Authorization Request (using dynamic client_id)",
		Method:    "GET (redirect)",
		URL:       authURL,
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
		http.Error(w, fmt.Sprintf("State mismatch: expected %q, got %q", sess.State, r.URL.Query().Get("state")), http.StatusBadRequest)
		return
	}

	if errParam := r.URL.Query().Get("error"); errParam != "" {
		desc := r.URL.Query().Get("error_description")
		http.Error(w, fmt.Sprintf("Authorization error: %s - %s", errParam, desc), http.StatusBadRequest)
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		http.Error(w, "No authorization code in callback", http.StatusBadRequest)
		return
	}

	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp: time.Now().Format(time.RFC3339),
		Step:      "Authorization Response (callback)",
		Method:    "GET",
		URL:       r.URL.String(),
		Response:  fmt.Sprintf("code=%s&state=%s", code, r.URL.Query().Get("state")),
	})

	tokenResp, rawResp, statusCode, err := exchangeCode(code, sess.CodeVerifier, sess.DynClientID, sess.DynClientSecret)

	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp:  time.Now().Format(time.RFC3339),
		Step:       "Token Exchange (dynamic credentials)",
		Method:     "POST",
		URL:        discovery.TokenEndpoint,
		ReqBody:    fmt.Sprintf("grant_type=authorization_code&code=%s&redirect_uri=%s&code_verifier=%s\n[+ Basic Auth: %s:****]", code, callbackURL, sess.CodeVerifier, sess.DynClientID),
		StatusCode: statusCode,
		Response:   prettyJSON(rawResp),
	})

	if err != nil {
		http.Error(w, "Token exchange failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	sess.RawTokenResponse = rawResp
	sess.AccessToken = tokenResp.AccessToken
	sess.RefreshToken = tokenResp.RefreshToken
	sess.IDToken = tokenResp.IDToken
	sess.TokenType = tokenResp.TokenType
	sess.ExpiresIn = tokenResp.ExpiresIn

	jwks, rawJWKS, jwksStatus, jwksErr := fetchJWKS()
	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp:  time.Now().Format(time.RFC3339),
		Step:       "JWKS Fetch",
		Method:     "GET",
		URL:        discovery.JwksURI,
		StatusCode: jwksStatus,
		Response:   prettyJSON(rawJWKS),
	})

	if tokenResp.IDToken != "" && jwksErr == nil && jwks != nil {
		claims, validationChecks := verifyIDToken(
			tokenResp.IDToken, jwks,
			discovery.Issuer, sess.DynClientID, sess.Nonce,
		)
		sess.IDClaims = claims
		sess.IDTokenChecks = validationChecks

		allPassed := true
		var summary strings.Builder
		for _, c := range validationChecks {
			status := "PASS"
			if !c.Passed {
				status = "FAIL"
				allPassed = false
			}
			summary.WriteString(fmt.Sprintf("[%s] %s: %s\n", status, c.Name, c.Detail))
		}

		sess.FlowLog = append(sess.FlowLog, FlowStep{
			Timestamp: time.Now().Format(time.RFC3339),
			Step:      "ID Token Verification",
			Method:    fmt.Sprintf("%d checks", len(validationChecks)),
			Response:  summary.String(),
		})

		if !allPassed {
			logger.Warn("ID token verification failed", "session", sess.ID)
			http.Error(w, "ID Token verification failed:\n"+summary.String(), http.StatusUnauthorized)
			return
		}
	} else if tokenResp.IDToken != "" && jwksErr != nil {
		http.Error(w, "Cannot verify ID token: JWKS fetch failed: "+jwksErr.Error(), http.StatusBadGateway)
		return
	} else {
		sess.IDClaims = decodeJWTPayload(tokenResp.IDToken)
	}

	sess.Authenticated = true
	sess.AuthTime = time.Now().Format(time.RFC3339)

	userinfo, rawUI, uiStatus, err := doFetchUserInfo(tokenResp.AccessToken)
	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp:  time.Now().Format(time.RFC3339),
		Step:       "UserInfo Request",
		Method:     "GET",
		URL:        discovery.UserinfoEndpoint,
		StatusCode: uiStatus,
		Response:   prettyJSON(rawUI),
	})
	if err == nil {
		sess.UserInfo = userinfo
		sess.RawUserInfo = rawUI
	}

	http.Redirect(w, r, "/", http.StatusFound)
}

func exchangeCode(code, codeVerifier, dynClientID, dynClientSecret string) (*TokenResponse, string, int, error) {
	data := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {callbackURL},
		"code_verifier": {codeVerifier},
	}

	req, _ := http.NewRequest("POST", discovery.TokenEndpoint, strings.NewReader(data.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(dynClientID, dynClientSecret)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, "", 0, err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	raw := string(body)

	if resp.StatusCode != http.StatusOK {
		return nil, raw, resp.StatusCode, fmt.Errorf("token endpoint returned %d: %s", resp.StatusCode, raw)
	}

	var tokenResp TokenResponse
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return nil, raw, resp.StatusCode, err
	}
	return &tokenResp, raw, resp.StatusCode, nil
}

func doFetchUserInfo(accessToken string) (map[string]any, string, int, error) {
	if discovery == nil || discovery.UserinfoEndpoint == "" {
		return nil, "", 0, fmt.Errorf("no userinfo endpoint")
	}
	req, _ := http.NewRequest("GET", discovery.UserinfoEndpoint, nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, "", 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	raw := string(body)
	var userinfo map[string]any
	json.Unmarshal(body, &userinfo)
	return userinfo, raw, resp.StatusCode, nil
}

// ---------------------------------------------------------------------------
// Introspection & Revocation
// ---------------------------------------------------------------------------

func doIntrospect(accessToken, dynClientID, dynClientSecret string) (map[string]any, string, int, error) {
	introspectURL := issuerURL + "oauth/introspect"

	data := url.Values{
		"token":           {accessToken},
		"token_type_hint": {"access_token"},
	}

	req, _ := http.NewRequest("POST", introspectURL, strings.NewReader(data.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(dynClientID, dynClientSecret)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, "", 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	raw := string(body)
	var result map[string]any
	json.Unmarshal(body, &result)
	return result, raw, resp.StatusCode, nil
}

func doRevoke(accessToken, dynClientID, dynClientSecret string) (string, int, error) {
	revokeURL := issuerURL + "oauth/revoke"

	data := url.Values{
		"token":           {accessToken},
		"token_type_hint": {"access_token"},
	}

	req, _ := http.NewRequest("POST", revokeURL, strings.NewReader(data.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(dynClientID, dynClientSecret)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return string(body), resp.StatusCode, nil
}

// ---------------------------------------------------------------------------
// API handlers
// ---------------------------------------------------------------------------

func logoutHandler(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("dynreg_sid")
	if err == nil {
		sessLock.Lock()
		delete(sessions, cookie.Value)
		sessLock.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "dynreg_sid", Value: "", Path: "/", MaxAge: -1})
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
		"refresh_token":      sess.RefreshToken,
		"id_token":           sess.IDToken,
		"token_type":         sess.TokenType,
		"expires_in":         sess.ExpiresIn,
		"id_claims":          sess.IDClaims,
		"id_token_checks":    sess.IDTokenChecks,
		"userinfo":           sess.UserInfo,
		"raw_token_response": sess.RawTokenResponse,
		"raw_userinfo":       sess.RawUserInfo,
		"raw_discovery":      sess.RawDiscovery,
		"raw_registration":   sess.RawRegistration,
		"dyn_client_id":      sess.DynClientID,
		"dyn_client_secret":  sess.DynClientSecret,
		"flow_log":           sess.FlowLog,
		"raw_introspect":     sess.RawIntrospect,
		"introspect_result":  sess.IntrospectResult,
		"raw_revoke":         sess.RawRevoke,
	})
}

func introspectAPIHandler(w http.ResponseWriter, r *http.Request) {
	sess := getSession(r)
	if sess == nil || !sess.Authenticated {
		http.Error(w, "Not authenticated", http.StatusUnauthorized)
		return
	}

	result, raw, status, err := doIntrospect(sess.AccessToken, sess.DynClientID, sess.DynClientSecret)

	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp:  time.Now().Format(time.RFC3339),
		Step:       "Token Introspection (RFC 7662)",
		Method:     "POST",
		URL:        issuerURL + "oauth/introspect",
		ReqBody:    "token=" + sess.AccessToken[:min(40, len(sess.AccessToken))] + "...\n[+ Basic Auth: " + sess.DynClientID + ":****]",
		StatusCode: status,
		Response:   prettyJSON(raw),
	})

	if err != nil {
		http.Error(w, "Introspection failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	sess.RawIntrospect = raw
	sess.IntrospectResult = result

	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(raw))
}

func revokeAPIHandler(w http.ResponseWriter, r *http.Request) {
	sess := getSession(r)
	if sess == nil || !sess.Authenticated {
		http.Error(w, "Not authenticated", http.StatusUnauthorized)
		return
	}

	raw, status, err := doRevoke(sess.AccessToken, sess.DynClientID, sess.DynClientSecret)

	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp:  time.Now().Format(time.RFC3339),
		Step:       "Token Revocation (RFC 7009)",
		Method:     "POST",
		URL:        issuerURL + "oauth/revoke",
		ReqBody:    "token=" + sess.AccessToken[:min(40, len(sess.AccessToken))] + "...\n[+ Basic Auth: " + sess.DynClientID + ":****]",
		StatusCode: status,
		Response:   raw,
	})

	if err != nil {
		http.Error(w, "Revocation failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	sess.RawRevoke = raw

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"status": status, "response": raw})
}

func discoveryAPIHandler(w http.ResponseWriter, r *http.Request) {
	if err := fetchDiscovery(); err != nil {
		http.Error(w, "Discovery fetch failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(rawDiscovery))
}

func configAPIHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"issuer":       issuerURL,
		"redirect_uri": callbackURL,
		"client_port":  clientPort,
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
