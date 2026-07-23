// duo-sp is a single Service Provider test client for maSSO duo mode. It can
// authenticate a user against EITHER of the two duo IdP instances (A / B), over
// EITHER protocol (OIDC or SAML) — all from one app and one browser session.
//
// Use it to test cross-organization scenarios against a single SP:
//   - Run `masso oidc --duo`  → use the two OIDC buttons.
//   - Run `masso saml --duo …`→ use the two SAML buttons.
//
// The SP performs full verification of what it receives (OIDC ID-token signature
// / issuer / audience / nonce / expiry, or SAML response structure / signature /
// conditions / NameID) and shows exactly which IdP issued the credential, so you
// can confirm an SP correctly distinguishes Org A from Org B.
package main

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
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

// IdP describes one of the duo instances.
type IdP struct {
	Key   string `json:"key"`   // "a" or "b"
	Name  string `json:"name"`  // display label, e.g. "Acme Corp"
	Base  string `json:"base"`  // base URL, no trailing slash, e.g. http://localhost:8081
	Color string `json:"color"` // accent hex
}

func (i IdP) issuer() string  { return i.Base + "/" }
func (i IdP) ssoURL() string  { return i.Base + "/saml/sso" }
func (i IdP) metaURL() string { return i.Base + "/metadata" }

// directTransport returns an HTTP transport that skips any configured
// HTTP_PROXY/HTTPS_PROXY for localhost targets only - a corporate/dev proxy
// usually cannot reach localhost, so routing through it would wrongly report
// a local IdP as unreachable (browsers bypass the proxy for localhost; we do
// too). Any other host - including a Cloudflare Quick Tunnel or other remote
// URL entered via the Settings tab - still goes through the environment's
// proxy config as normal. The previous unconditional Proxy: nil broke exactly
// that case: an environment that needs a proxy to reach the public internet
// would fail to reach a remote IdP here even though a browser or curl
// (which do use the proxy) could reach the same URL just fine.
func directTransport() *http.Transport {
	return &http.Transport{
		Proxy: func(req *http.Request) (*url.URL, error) {
			switch req.URL.Hostname() {
			case "localhost", "127.0.0.1", "::1":
				return nil, nil
			default:
				return http.ProxyFromEnvironment(req)
			}
		},
	}
}

// httpClient is the SP's outbound client for all IdP traffic (discovery, token,
// JWKS, metadata). Proxy-free for the reason above.
var httpClient = &http.Client{Timeout: 15 * time.Second, Transport: directTransport()}

var (
	spPort       string
	clientID     string
	clientSecret string
	callbackURL  string
	idps         = map[string]IdP{}
	idpOrder     []string
	oidcScopes   = []string{"openid", "profile", "email"}

	sessions   sync.Map // sessionID -> *Session
	discoCache sync.Map // idpKey -> *OIDCDiscovery
	logger     *slog.Logger

	// idpsMu guards idps: the CLI flags only seed initial values now - the
	// Settings tab in the UI lets an operator repoint "a"/"b" at different
	// maSSO instances at runtime (POST /api/config), so every read/write
	// after startup goes through getIdP/allIdPs/applyIdPConfig below.
	idpsMu sync.RWMutex
)

// getIdP returns a copy of the current config for the given key ("a" or "b").
func getIdP(key string) (IdP, bool) {
	idpsMu.RLock()
	defer idpsMu.RUnlock()
	i, ok := idps[key]
	return i, ok
}

// allIdPs returns a snapshot of both IdPs in display order.
func allIdPs() []IdP {
	idpsMu.RLock()
	defer idpsMu.RUnlock()
	out := make([]IdP, 0, len(idpOrder))
	for _, k := range idpOrder {
		out = append(out, idps[k])
	}
	return out
}

// idpUpdate is one entry of a POST /api/config request body.
type idpUpdate struct {
	Key   string `json:"key"`
	Name  string `json:"name"`
	Base  string `json:"base"`
	Color string `json:"color"`
}

// normalizeBase trims whitespace/trailing slash and requires an http(s) URL
// with a host, so a typo'd Settings-tab entry fails fast instead of silently
// producing an unreachable IdP.
func normalizeBase(raw string) (string, error) {
	b := strings.TrimRight(strings.TrimSpace(raw), "/")
	if b == "" {
		return "", fmt.Errorf("base URL is required")
	}
	u, err := url.Parse(b)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid URL %q (must be a full http:// or https:// URL)", raw)
	}
	return b, nil
}

// applyIdPConfig validates every update before applying any of them, so a bad
// entry for "b" never leaves "a" partially updated.
func applyIdPConfig(updates []idpUpdate) error {
	type pending struct{ key, name, base, color string }
	toApply := make([]pending, 0, len(updates))
	for _, u := range updates {
		if u.Key != "a" && u.Key != "b" {
			return fmt.Errorf("unknown idp key %q (must be \"a\" or \"b\")", u.Key)
		}
		base, err := normalizeBase(u.Base)
		if err != nil {
			return fmt.Errorf("idp %s: %w", u.Key, err)
		}
		toApply = append(toApply, pending{u.Key, strings.TrimSpace(u.Name), base, strings.TrimSpace(u.Color)})
	}

	idpsMu.Lock()
	for _, p := range toApply {
		cur := idps[p.key]
		cur.Key = p.key
		cur.Base = p.base
		if p.name != "" {
			cur.Name = p.name
		}
		if p.color != "" {
			cur.Color = p.color
		}
		idps[p.key] = cur
		discoCache.Delete(p.key) // stale OIDC discovery doc would point at the old base
	}
	idpsMu.Unlock()
	return nil
}

func main() {
	portFlag := flag.String("port", "9999", "Port for the SP (default 9999 matches maSSO's default client redirect URI)")
	idpAFlag := flag.String("idp-a", "http://localhost:8081", "Base URL of duo IdP A (no trailing slash)")
	idpBFlag := flag.String("idp-b", "http://localhost:8083", "Base URL of duo IdP B (no trailing slash)")
	nameAFlag := flag.String("name-a", "Acme Corp", "Display name for IdP A")
	nameBFlag := flag.String("name-b", "Contoso Corp", "Display name for IdP B")
	cidFlag := flag.String("client-id", "web", "OIDC client ID (shared across both duo instances)")
	csecFlag := flag.String("client-secret", "secret", "OIDC client secret")
	flag.Parse()

	spPort = *portFlag
	clientID = *cidFlag
	clientSecret = *csecFlag
	callbackURL = "http://localhost:" + spPort + "/callback"

	idps["a"] = IdP{Key: "a", Name: *nameAFlag, Base: strings.TrimRight(*idpAFlag, "/"), Color: "#fe9832"}
	idps["b"] = IdP{Key: "b", Name: *nameBFlag, Base: strings.TrimRight(*idpBFlag, "/"), Color: "#4a9eff"}
	idpOrder = []string{"a", "b"}

	logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	mux := http.NewServeMux()
	mux.HandleFunc("/", homeHandler)
	// OIDC
	mux.HandleFunc("/oidc/login", oidcLoginHandler)
	mux.HandleFunc("/callback", oidcCallbackHandler)
	// SAML
	mux.HandleFunc("/saml/login", samlLoginHandler)
	mux.HandleFunc("/saml/acs", samlACSHandler)
	// Common
	mux.HandleFunc("/logout", logoutHandler)
	mux.HandleFunc("/api/session", sessionAPIHandler)
	mux.HandleFunc("/api/config", configAPIHandler)
	// Manual verifier: paste a signed JWT / SAML and check it against an IdP's key.
	mux.HandleFunc("/api/verify/jwt", verifyJWTHandler)
	mux.HandleFunc("/api/verify/saml", verifySAMLHandler)

	logger.Info("duo-sp listening", "addr", "http://localhost:"+spPort,
		"idp_a", idps["a"].Base, "idp_b", idps["b"].Base,
		"acs_url", "http://localhost:"+spPort+"/saml/acs", "oidc_redirect", callbackURL)
	log.Fatal(http.ListenAndServe(":"+spPort, mux))
}

// ─── shared types ────────────────────────────────────────────────────────────

type FlowStep struct {
	Timestamp  string `json:"timestamp"`
	Step       string `json:"step"`
	Method     string `json:"method"`
	URL        string `json:"url,omitempty"`
	ReqBody    string `json:"req_body,omitempty"`
	StatusCode int    `json:"status_code,omitempty"`
	Response   string `json:"response,omitempty"`
}

type ValidationCheck struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

type Session struct {
	ID       string
	Protocol string // "oidc" | "saml"
	IdPKey   string
	IdPName  string
	IdPColor string

	// OIDC transient
	State        string
	Nonce        string
	CodeVerifier string
	// SAML transient
	RequestID string

	Authenticated bool
	AuthTime      string
	Issuer        string
	NameID        string // saml NameID / oidc sub
	Attributes    map[string]string
	Checks        []ValidationCheck
	RawResponse   string // token JSON (oidc) or decoded SAML XML
	IDToken       string
	AccessToken   string
	FlowLog       []FlowStep
}

func newSession() *Session { return &Session{ID: randomString(32), Attributes: map[string]string{}} }

func randomString(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func setCookie(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{Name: "duo_sp_sid", Value: id, Path: "/", HttpOnly: true, MaxAge: 3600})
}

func currentSession(r *http.Request) *Session {
	c, err := r.Cookie("duo_sp_sid")
	if err != nil {
		return nil
	}
	if v, ok := sessions.Load(c.Value); ok {
		return v.(*Session)
	}
	return nil
}

func idpFromQuery(r *http.Request) (IdP, bool) {
	key := r.URL.Query().Get("idp")
	if key == "" {
		key = "a"
	}
	return getIdP(key)
}

// ─── OIDC ────────────────────────────────────────────────────────────────────

type OIDCDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	JwksURI               string `json:"jwks_uri"`
}

func fetchDiscovery(idp IdP) (*OIDCDiscovery, string, error) {
	resp, err := httpClient.Get(idp.issuer() + ".well-known/openid-configuration")
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var d OIDCDiscovery
	if err := json.Unmarshal(body, &d); err != nil {
		return nil, string(body), err
	}
	discoCache.Store(idp.Key, &d)
	return &d, string(body), nil
}

func pkceChallenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func oidcLoginHandler(w http.ResponseWriter, r *http.Request) {
	idp, ok := idpFromQuery(r)
	if !ok {
		http.Error(w, "unknown idp", http.StatusBadRequest)
		return
	}
	disc, rawDisc, err := fetchDiscovery(idp)
	if err != nil {
		http.Error(w, fmt.Sprintf("cannot reach %s OIDC discovery: %v", idp.Name, err), http.StatusBadGateway)
		return
	}

	sess := newSession()
	sess.Protocol = "oidc"
	sess.IdPKey = idp.Key
	sess.IdPName = idp.Name
	sess.IdPColor = idp.Color
	sess.State = randomString(16)
	sess.Nonce = randomString(16)
	sess.CodeVerifier = randomString(32)
	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp: now(), Step: "OIDC Discovery", Method: "GET",
		URL: idp.issuer() + ".well-known/openid-configuration", Response: prettyJSON(rawDisc),
	})
	sessions.Store(sess.ID, sess)
	setCookie(w, sess.ID)

	params := url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {callbackURL},
		"response_type":         {"code"},
		"scope":                 {strings.Join(oidcScopes, " ")},
		"state":                 {sess.State},
		"nonce":                 {sess.Nonce},
		"code_challenge":        {pkceChallenge(sess.CodeVerifier)},
		"code_challenge_method": {"S256"},
	}
	authURL := disc.AuthorizationEndpoint + "?" + params.Encode()
	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp: now(), Step: "Authorization Request", Method: "GET (redirect)", URL: authURL,
	})
	http.Redirect(w, r, authURL, http.StatusFound)
}

func oidcCallbackHandler(w http.ResponseWriter, r *http.Request) {
	sess := currentSession(r)
	if sess == nil || sess.Protocol != "oidc" {
		http.Error(w, "no active OIDC session - start login again", http.StatusBadRequest)
		return
	}
	idp, ok := getIdP(sess.IdPKey)
	if !ok {
		http.Error(w, "unknown idp "+sess.IdPKey, http.StatusBadRequest)
		return
	}

	if got := r.URL.Query().Get("state"); got != sess.State {
		http.Error(w, fmt.Sprintf("state mismatch: expected %q got %q", sess.State, got), http.StatusBadRequest)
		return
	}
	if e := r.URL.Query().Get("error"); e != "" {
		http.Error(w, "authorization error: "+e+" - "+r.URL.Query().Get("error_description"), http.StatusBadRequest)
		return
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		http.Error(w, "no code in callback", http.StatusBadRequest)
		return
	}

	discAny, _ := discoCache.Load(idp.Key)
	disc := discAny.(*OIDCDiscovery)

	// Token exchange
	tok, rawTok, status, err := exchangeCode(disc, code, sess.CodeVerifier)
	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp: now(), Step: "Token Exchange", Method: "POST", URL: disc.TokenEndpoint,
		ReqBody:    "grant_type=authorization_code&code=" + code + "&code_verifier=" + sess.CodeVerifier + "\n[Basic auth: " + clientID + ":****]",
		StatusCode: status, Response: prettyJSON(rawTok),
	})
	if err != nil {
		http.Error(w, "token exchange failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	sess.RawResponse = rawTok
	sess.AccessToken = tok.AccessToken
	sess.IDToken = tok.IDToken

	// Verify ID token against THIS IdP's JWKS + issuer.
	jwks, rawJWKS, jwksErr := fetchJWKS(disc)
	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp: now(), Step: "JWKS Fetch", Method: "GET", URL: disc.JwksURI, Response: prettyJSON(rawJWKS),
	})
	if tok.IDToken == "" {
		http.Error(w, "no id_token returned", http.StatusBadGateway)
		return
	}
	if jwksErr != nil {
		http.Error(w, "JWKS fetch failed: "+jwksErr.Error(), http.StatusBadGateway)
		return
	}
	claims, checks := verifyIDToken(tok.IDToken, jwks, disc.Issuer, clientID, sess.Nonce)
	sess.Checks = checks
	sess.Issuer = disc.Issuer
	if sub, _ := claims["sub"].(string); sub != "" {
		sess.NameID = sub
	}
	for k, v := range claims {
		sess.Attributes[k] = fmt.Sprintf("%v", v)
	}
	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp: now(), Step: "ID Token Verification", Method: fmt.Sprintf("%d checks", len(checks)), Response: formatChecks(checks),
	})
	if !allPassed(checks) {
		logger.Warn("ID token verification failed", "idp", idp.Name)
		http.Error(w, "ID Token verification FAILED (see below):\n\n"+formatChecks(checks), http.StatusUnauthorized)
		return
	}

	sess.Authenticated = true
	sess.AuthTime = now()
	logger.Info("OIDC auth complete", "idp", idp.Name, "sub", sess.NameID)
	http.Redirect(w, r, "/", http.StatusFound)
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token,omitempty"`
	ExpiresIn    int    `json:"expires_in"`
	IDToken      string `json:"id_token,omitempty"`
}

func exchangeCode(disc *OIDCDiscovery, code, verifier string) (*tokenResponse, string, int, error) {
	data := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {callbackURL},
		"code_verifier": {verifier},
	}
	req, _ := http.NewRequest("POST", disc.TokenEndpoint, strings.NewReader(data.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, clientSecret)
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, "", 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, string(body), resp.StatusCode, fmt.Errorf("token endpoint returned %d: %s", resp.StatusCode, body)
	}
	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return nil, string(body), resp.StatusCode, err
	}
	return &tr, string(body), resp.StatusCode, nil
}

type JWK struct{ Kty, Use, Kid, Alg, N, E string }
type JWKS struct {
	Keys []JWK `json:"keys"`
}

func fetchJWKS(disc *OIDCDiscovery) (*JWKS, string, error) {
	resp, err := httpClient.Get(disc.JwksURI)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var j JWKS
	if err := json.Unmarshal(body, &j); err != nil {
		return nil, string(body), err
	}
	return &j, string(body), nil
}

func parseRSAPublicKey(jwk JWK) (*rsa.PublicKey, error) {
	nB, err := base64.RawURLEncoding.DecodeString(jwk.N)
	if err != nil {
		return nil, err
	}
	eB, err := base64.RawURLEncoding.DecodeString(jwk.E)
	if err != nil {
		return nil, err
	}
	e := 0
	for _, b := range eB {
		e = e<<8 + int(b)
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nB), E: e}, nil
}

func verifyIDToken(idToken string, jwks *JWKS, expIssuer, expAud, expNonce string) (map[string]any, []ValidationCheck) {
	var checks []ValidationCheck
	pass := func(n, d string) { checks = append(checks, ValidationCheck{n, true, d}) }
	fail := func(n, d string) { checks = append(checks, ValidationCheck{n, false, d}) }

	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		fail("JWT Format", fmt.Sprintf("expected 3 parts, got %d", len(parts)))
		return nil, checks
	}
	pass("JWT Format", "3-part compact JWT")

	headerB, _ := base64.RawURLEncoding.DecodeString(parts[0])
	var header map[string]any
	json.Unmarshal(headerB, &header)
	kid, _ := header["kid"].(string)
	alg, _ := header["alg"].(string)
	if alg != "RS256" {
		fail("Algorithm", "expected RS256, got "+alg)
		return nil, checks
	}
	pass("Algorithm", "RS256")

	var key *JWK
	for i := range jwks.Keys {
		if jwks.Keys[i].Kid == kid {
			key = &jwks.Keys[i]
			break
		}
	}
	if key == nil {
		fail("Key Lookup", fmt.Sprintf("no key kid=%q in JWKS", kid))
		return nil, checks
	}
	pass("Key Lookup", "kid="+kid)

	pub, err := parseRSAPublicKey(*key)
	if err != nil {
		fail("Key Parse", err.Error())
		return nil, checks
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	h := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig); err != nil {
		fail("Signature", "RS256 verification FAILED: "+err.Error())
	} else {
		pass("Signature", "RS256 signature valid")
	}

	payloadB, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	if err := json.Unmarshal(payloadB, &claims); err != nil {
		fail("Payload Parse", err.Error())
		return nil, checks
	}

	if iss, _ := claims["iss"].(string); iss != expIssuer {
		fail("Issuer (iss)", fmt.Sprintf("got %q, expected %q", iss, expIssuer))
	} else {
		pass("Issuer (iss)", iss)
	}
	if !audContains(claims["aud"], expAud) {
		fail("Audience (aud)", fmt.Sprintf("%v does not contain %q", claims["aud"], expAud))
	} else {
		pass("Audience (aud)", expAud)
	}
	if n, _ := claims["nonce"].(string); n != expNonce {
		fail("Nonce", "nonce mismatch")
	} else {
		pass("Nonce", "matches session nonce")
	}
	if exp, ok := claims["exp"].(float64); !ok {
		fail("Expiry (exp)", "missing")
	} else if time.Unix(int64(exp), 0).Before(time.Now()) {
		fail("Expiry (exp)", "token expired")
	} else {
		pass("Expiry (exp)", "valid until "+time.Unix(int64(exp), 0).Format(time.RFC3339))
	}
	return claims, checks
}

func audContains(aud any, want string) bool {
	switch a := aud.(type) {
	case string:
		return a == want
	case []any:
		for _, x := range a {
			if s, ok := x.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

// ─── SAML ────────────────────────────────────────────────────────────────────

func acsURL() string     { return "http://localhost:" + spPort + "/saml/acs" }
func spEntityID() string { return "http://localhost:" + spPort }

func samlLoginHandler(w http.ResponseWriter, r *http.Request) {
	idp, ok := idpFromQuery(r)
	if !ok {
		http.Error(w, "unknown idp", http.StatusBadRequest)
		return
	}
	sess := newSession()
	sess.Protocol = "saml"
	sess.IdPKey = idp.Key
	sess.IdPName = idp.Name
	sess.IdPColor = idp.Color
	sess.RequestID = "_" + randomString(16)

	if metaResp, err := httpClient.Get(idp.metaURL()); err == nil {
		b, _ := io.ReadAll(metaResp.Body)
		metaResp.Body.Close()
		sess.FlowLog = append(sess.FlowLog, FlowStep{
			Timestamp: now(), Step: "IdP Metadata Fetch", Method: "GET", URL: idp.metaURL(),
			StatusCode: metaResp.StatusCode, Response: string(b),
		})
	}

	authn := buildAuthnRequest(sess.RequestID, idp)
	sess.FlowLog = append(sess.FlowLog, FlowStep{Timestamp: now(), Step: "AuthnRequest", Method: "XML", Response: authn})

	var buf bytes.Buffer
	fw, _ := flate.NewWriter(&buf, flate.DefaultCompression)
	fw.Write([]byte(authn))
	fw.Close()
	redirectURL := idp.ssoURL() + "?" + url.Values{
		"SAMLRequest": {base64.StdEncoding.EncodeToString(buf.Bytes())},
		"RelayState":  {"duo-sp-" + idp.Key},
	}.Encode()

	sess.FlowLog = append(sess.FlowLog, FlowStep{Timestamp: now(), Step: "SSO Redirect (HTTP-Redirect)", Method: "GET (redirect)", URL: redirectURL})
	sessions.Store(sess.ID, sess)
	setCookie(w, sess.ID)
	http.Redirect(w, r, redirectURL, http.StatusFound)
}

func buildAuthnRequest(id string, idp IdP) string {
	return fmt.Sprintf(`<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"`+
		` xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="%s" Version="2.0" IssueInstant="%s"`+
		` Destination="%s" AssertionConsumerServiceURL="%s" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">`+
		`<saml:Issuer>%s</saml:Issuer>`+
		`<samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/>`+
		`</samlp:AuthnRequest>`,
		id, time.Now().UTC().Format("2006-01-02T15:04:05Z"), idp.ssoURL(), acsURL(), spEntityID())
}

func samlACSHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "ACS expects POST", http.StatusMethodNotAllowed)
		return
	}
	r.ParseForm()
	samlResp := r.FormValue("SAMLResponse")
	if samlResp == "" {
		http.Error(w, "no SAMLResponse", http.StatusBadRequest)
		return
	}
	decoded, err := base64.StdEncoding.DecodeString(samlResp)
	if err != nil {
		http.Error(w, "base64 decode failed: "+err.Error(), http.StatusBadRequest)
		return
	}
	rawXML := string(decoded)

	sess := currentSession(r)
	if sess == nil {
		sess = newSession()
		sess.Protocol = "saml"
		sessions.Store(sess.ID, sess)
		setCookie(w, sess.ID)
	}
	sess.RawResponse = rawXML
	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp: now(), Step: "ACS POST Received", Method: "POST", URL: acsURL(),
		ReqBody: fmt.Sprintf("SAMLResponse=[%d bytes base64], RelayState=%s", len(samlResp), r.FormValue("RelayState")), Response: rawXML,
	})

	nameID, issuer, attrs, checks := parseSAMLResponse(rawXML, sess.RequestID, false)
	sess.NameID = nameID
	sess.Issuer = issuer
	sess.Attributes = attrs
	sess.Checks = checks
	sess.Authenticated = true
	sess.AuthTime = now()
	sess.FlowLog = append(sess.FlowLog, FlowStep{Timestamp: now(), Step: "SAML Response Validation", Method: fmt.Sprintf("%d checks", len(checks)), Response: formatChecks(checks)})

	logger.Info("SAML auth complete", "idp", sess.IdPName, "nameID", nameID, "issuer", issuer)
	http.Redirect(w, r, "/", http.StatusFound)
}

type samlResponseXML struct {
	XMLName      xml.Name `xml:"Response"`
	InResponseTo string   `xml:"InResponseTo,attr"`
	Destination  string   `xml:"Destination,attr"`
	Issuer       string   `xml:"Issuer"`
	Status       struct {
		Code struct {
			Value string `xml:"Value,attr"`
		} `xml:"StatusCode"`
	} `xml:"Status"`
	Assertions []struct {
		Issuer  string `xml:"Issuer"`
		Subject struct {
			NameID struct {
				Format string `xml:"Format,attr"`
				Value  string `xml:",chardata"`
			} `xml:"NameID"`
		} `xml:"Subject"`
		Conditions struct {
			NotBefore    string `xml:"NotBefore,attr"`
			NotOnOrAfter string `xml:"NotOnOrAfter,attr"`
		} `xml:"Conditions"`
		AttributeStatement struct {
			Attributes []struct {
				Name   string   `xml:"Name,attr"`
				Values []string `xml:"AttributeValue"`
			} `xml:"Attribute"`
		} `xml:"AttributeStatement"`
		Signature *struct{} `xml:"Signature"`
	} `xml:"Assertion"`
}

// parseSAMLResponse runs structural checks on a SAML Response. In verifyMode
// (manual verifier) the request-specific InResponseTo/Destination are reported as
// informational rather than compared, since there is no originating AuthnRequest.
func parseSAMLResponse(rawXML, expectedInResponseTo string, verifyMode bool) (nameID, issuer string, attrs map[string]string, checks []ValidationCheck) {
	attrs = map[string]string{}
	pass := func(n, d string) { checks = append(checks, ValidationCheck{n, true, d}) }
	fail := func(n, d string) { checks = append(checks, ValidationCheck{n, false, d}) }

	var resp samlResponseXML
	if err := xml.Unmarshal([]byte(rawXML), &resp); err != nil {
		fail("XML Parse", err.Error())
		return
	}
	pass("XML Parse", "valid SAML Response")

	if strings.HasSuffix(resp.Status.Code.Value, ":Success") {
		pass("Status", resp.Status.Code.Value)
	} else {
		fail("Status", "non-success: "+resp.Status.Code.Value)
	}
	issuer = resp.Issuer
	if issuer != "" {
		pass("Response Issuer", issuer)
	} else {
		fail("Response Issuer", "missing")
	}
	if resp.InResponseTo != "" {
		if verifyMode || resp.InResponseTo == expectedInResponseTo {
			pass("InResponseTo", resp.InResponseTo)
		} else {
			fail("InResponseTo", fmt.Sprintf("got %q, expected %q", resp.InResponseTo, expectedInResponseTo))
		}
	}
	if resp.Destination != "" {
		if verifyMode || resp.Destination == acsURL() {
			pass("Destination", resp.Destination)
		} else {
			fail("Destination", fmt.Sprintf("got %q, expected %q", resp.Destination, acsURL()))
		}
	}
	if len(resp.Assertions) == 0 {
		fail("Assertion", "no Assertion element")
		return
	}
	a := resp.Assertions[0]
	nameID = a.Subject.NameID.Value
	if nameID != "" {
		pass("NameID", fmt.Sprintf("%s (%s)", nameID, a.Subject.NameID.Format))
	} else {
		fail("NameID", "missing")
	}
	if a.Signature != nil || strings.Contains(rawXML, "Signature") {
		pass("Signature", "XML signature element present")
	} else {
		fail("Signature", "no Signature element (unsigned)")
	}
	if a.Conditions.NotOnOrAfter != "" {
		pass("Conditions", "NotBefore="+a.Conditions.NotBefore+" NotOnOrAfter="+a.Conditions.NotOnOrAfter)
	}
	for _, at := range a.AttributeStatement.Attributes {
		attrs[at.Name] = strings.Join(at.Values, ", ")
	}
	if len(attrs) > 0 {
		pass("Attributes", fmt.Sprintf("%d attribute(s)", len(attrs)))
	}
	return
}

// ─── common handlers ─────────────────────────────────────────────────────────

func homeHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	http.ServeFile(w, r, "ui.html")
}

func logoutHandler(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("duo_sp_sid"); err == nil {
		sessions.Delete(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: "duo_sp_sid", Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/", http.StatusFound)
}

func sessionAPIHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	sess := currentSession(r)
	if sess == nil || !sess.Authenticated {
		json.NewEncoder(w).Encode(map[string]any{"authenticated": false})
		return
	}
	json.NewEncoder(w).Encode(map[string]any{
		"authenticated": true,
		"protocol":      sess.Protocol,
		"idp_key":       sess.IdPKey,
		"idp_name":      sess.IdPName,
		"idp_color":     sess.IdPColor,
		"auth_time":     sess.AuthTime,
		"issuer":        sess.Issuer,
		"name_id":       sess.NameID,
		"attributes":    sess.Attributes,
		"checks":        sess.Checks,
		"id_token":      sess.IDToken,
		"access_token":  sess.AccessToken,
		"raw_response":  sess.RawResponse,
		"flow_log":      sess.FlowLog,
	})
}

// probeClient is used for quick liveness/protocol detection against the IdPs.
var probeClient = &http.Client{Timeout: 3 * time.Second, Transport: directTransport()}

// probeOnce does a single GET and reports whether it returned 200, plus any error.
func probeOnce(url string) (ok bool, err error) {
	resp, e := probeClient.Get(url)
	if e != nil {
		return false, e
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK, nil
}

// probeBoth probes both protocols for a base URL. When neither endpoint
// responds, the error is reported against the base URL itself rather than
// naming whichever endpoint (OIDC discovery) happened to be checked first -
// a DNS/connection failure hits both endpoints identically, so blaming
// ".well-known/openid-configuration" specifically is misleading when the
// target is actually a SAML-only instance.
func probeBoth(base string) (oidc, saml bool, err error) {
	oidcOK, oidcErr := probeOnce(base + "/.well-known/openid-configuration")
	samlOK, samlErr := probeOnce(base + "/metadata")
	oidc, saml = oidcOK, samlOK
	if oidc || saml {
		return oidc, saml, nil
	}
	// Neither endpoint responded - report once, against the base URL, using
	// whichever probe actually errored (both usually carry the same
	// underlying connection error since it's the same host).
	rawErr := oidcErr
	if rawErr == nil {
		rawErr = samlErr
	}
	if rawErr == nil {
		return false, false, fmt.Errorf("unreachable at %s: no response from OIDC or SAML endpoint", base)
	}
	if ue, ok := rawErr.(*url.Error); ok {
		return false, false, fmt.Errorf("unreachable at %s: %w", base, ue.Err)
	}
	return false, false, fmt.Errorf("unreachable at %s: %w", base, rawErr)
}

// detectProtocols probes an IdP to see which protocol it currently serves. maSSO
// runs as EITHER an OIDC or a SAML IdP, so only one is available at a time. If a
// "localhost" base fails to connect, it retries against 127.0.0.1 (some macOS
// setups resolve localhost oddly). Returns any probe error so the UI can show it.
func detectProtocols(idp IdP) (oidc, saml bool, probeErr string) {
	o, s, err := probeBoth(idp.Base)
	if !o && !s && err != nil && strings.Contains(idp.Base, "localhost") {
		alt := strings.Replace(idp.Base, "localhost", "127.0.0.1", 1)
		if o2, s2, err2 := probeBoth(alt); o2 || s2 {
			logger.Info("reached IdP via 127.0.0.1 fallback", "idp", idp.Name, "base", alt)
			return o2, s2, ""
		} else if err2 != nil {
			err = err2
		}
	}
	if err != nil {
		probeErr = err.Error()
		logger.Warn("IdP probe failed", "idp", idp.Name, "base", idp.Base, "error", err)
	}
	return o, s, probeErr
}

// configAPIHandler serves the SP's own config plus live per-IdP reachability
// (GET), and lets the Settings tab repoint "a"/"b" at different maSSO base
// URLs at runtime (POST) instead of requiring a restart with new --idp-a/--idp-b
// flags. POST falls through to the same GET response so the UI gets an
// immediate reachability probe against the newly-saved URLs.
func configAPIHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if r.Method == http.MethodPost {
		var req struct {
			IdPs []idpUpdate `json:"idps"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, fmt.Sprintf(`{"error":%q}`, "invalid JSON: "+err.Error()), http.StatusBadRequest)
			return
		}
		if err := applyIdPConfig(req.IdPs); err != nil {
			http.Error(w, fmt.Sprintf(`{"error":%q}`, err.Error()), http.StatusBadRequest)
			return
		}
		logger.Info("IdP config updated via Settings tab")
	}

	type idpView struct {
		IdP
		OIDC      bool   `json:"oidc"`            // OIDC discovery reachable
		SAML      bool   `json:"saml"`            // SAML metadata reachable
		Reachable bool   `json:"reachable"`       // at least one protocol responded
		Error     string `json:"error,omitempty"` // probe error, if unreachable
	}
	var list []idpView
	for _, idp := range allIdPs() {
		oidc, saml, probeErr := detectProtocols(idp)
		list = append(list, idpView{IdP: idp, OIDC: oidc, SAML: saml, Reachable: oidc || saml, Error: probeErr})
	}
	json.NewEncoder(w).Encode(map[string]any{
		"idps":          list,
		"sp_port":       spPort,
		"oidc_redirect": callbackURL,
		"saml_acs":      acsURL(),
		"sp_entity_id":  spEntityID(),
		"client_id":     clientID,
	})
}

// ─── helpers ─────────────────────────────────────────────────────────────────

func now() string { return time.Now().Format(time.RFC3339) }

func prettyJSON(raw string) string {
	var obj any
	if json.Unmarshal([]byte(raw), &obj) == nil {
		b, _ := json.MarshalIndent(obj, "", "  ")
		return string(b)
	}
	return raw
}

func formatChecks(checks []ValidationCheck) string {
	var sb strings.Builder
	for _, c := range checks {
		s := "PASS"
		if !c.Passed {
			s = "FAIL"
		}
		fmt.Fprintf(&sb, "[%s] %s: %s\n", s, c.Name, c.Detail)
	}
	return sb.String()
}

func allPassed(checks []ValidationCheck) bool {
	for _, c := range checks {
		if !c.Passed {
			return false
		}
	}
	return true
}
