package dashboard_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"masso/dashboard"
	"masso/interceptor"
	"masso/storage"
)

// newTestDashboardOIDC wires up a Dashboard in OIDC mode with an in-memory store.
func newTestDashboardOIDC(t *testing.T) (*dashboard.Dashboard, *storage.Storage) {
	t.Helper()

	// SQLite in-memory for the test
	sqlStore, err := storage.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	t.Cleanup(func() { sqlStore.Close() })

	stor := storage.NewStorageWithClients(sqlStore, map[string]*storage.Client{})

	eng := interceptor.NewEngine(slog.New(slog.NewTextHandler(os.Stderr, nil)), "oidc")
	dash := dashboard.NewDashboard(eng, sqlStore, sqlStore,
		slog.New(slog.NewTextHandler(os.Stderr, nil)), nil,
		"http://localhost:8081/", "default")
	dash.OIDCStor = stor
	return dash, stor
}

// ─── OIDC JWT signer ─────────────────────────────────────────────────────────

func TestSignerSignJWT_ValidPayload(t *testing.T) {
	dash, _ := newTestDashboardOIDC(t)

	payload := map[string]interface{}{
		"sub":            "alice@example.com",
		"iss":            "http://localhost:8081/",
		"aud":            "web",
		"email":          "alice@example.com",
		"email_verified": true,
	}
	body, _ := json.Marshal(payload)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/signer/sign-jwt", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	dash.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d - body: %s", rec.Code, rec.Body)
	}

	var result struct {
		JWT string `json:"jwt"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&result); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if result.JWT == "" {
		t.Fatal("expected non-empty jwt")
	}

	parts := strings.Split(result.JWT, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT must have 3 parts, got %d: %s", len(parts), result.JWT)
	}

	// Verify header claims alg=RS256
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode JWT header: %v", err)
	}
	var header map[string]string
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		t.Fatalf("parse JWT header JSON: %v", err)
	}
	if header["alg"] != "RS256" {
		t.Errorf("expected alg=RS256, got %q", header["alg"])
	}
	if header["kid"] == "" {
		t.Error("expected non-empty kid")
	}

	// Verify payload round-trips correctly
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode JWT payload: %v", err)
	}
	var gotClaims map[string]interface{}
	if err := json.Unmarshal(payloadJSON, &gotClaims); err != nil {
		t.Fatalf("parse JWT payload JSON: %v", err)
	}
	if gotClaims["sub"] != "alice@example.com" {
		t.Errorf("sub mismatch: %v", gotClaims["sub"])
	}
	if gotClaims["email"] != "alice@example.com" {
		t.Errorf("email mismatch: %v", gotClaims["email"])
	}
	t.Logf("JWT header: %s", headerJSON)
	t.Logf("JWT payload: %s", payloadJSON)
}

func TestSignerSignJWT_ArbitraryPayloadSigned(t *testing.T) {
	// The signer must accept and sign ANY bytes - no JSON validation.
	// Testers need to inject malformed payloads, invalid escapes, non-JSON, etc.
	dash, _ := newTestDashboardOIDC(t)

	cases := []string{
		`{not valid json`,
		`{"sub":"x","exp":0}`,
		`not json at all`,
		`{"key":"bad\escape"}`,
	}
	for _, payload := range cases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/signer/sign-jwt",
			strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		dash.Router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("payload %q: expected 200, got %d", payload, rec.Code)
		}
		var res struct {
			JWT string `json:"jwt"`
		}
		if err := json.NewDecoder(rec.Body).Decode(&res); err != nil || res.JWT == "" {
			t.Errorf("payload %q: expected non-empty jwt in response", payload)
		}
	}
}

func TestSignerSignJWT_SAMLModeReturns400(t *testing.T) {
	// Dashboard without OIDCStor (as in SAML mode)
	sqlStore, err := storage.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	t.Cleanup(func() { sqlStore.Close() })
	eng := interceptor.NewEngine(slog.New(slog.NewTextHandler(os.Stderr, nil)), "saml")
	dash := dashboard.NewDashboard(eng, sqlStore, sqlStore,
		slog.New(slog.NewTextHandler(os.Stderr, nil)), nil, "http://localhost:8081/", "default")
	// OIDCStor intentionally left nil

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/signer/sign-jwt",
		strings.NewReader(`{"sub":"x"}`))
	dash.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 when OIDCStor=nil, got %d", rec.Code)
	}
}

func TestSignerSignJWT_SignatureIsVerifiable(t *testing.T) {
	dash, stor := newTestDashboardOIDC(t)

	rawClaims := `{"sub":"bob","iss":"http://localhost/","aud":"test"}`

	// Sign via the handler
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/signer/sign-jwt",
		strings.NewReader(rawClaims))
	req.Header.Set("Content-Type", "application/json")
	dash.Router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sign-jwt failed: %d %s", rec.Code, rec.Body)
	}

	var res struct {
		JWT string `json:"jwt"`
	}
	json.NewDecoder(rec.Body).Decode(&res)

	// Sign the raw string directly - handler must not reorder or reformat.
	direct, err := stor.ResignIDToken(rawClaims)
	if err != nil {
		t.Fatalf("ResignIDToken: %v", err)
	}

	if res.JWT != direct {
		t.Errorf("handler JWT differs from direct ResignIDToken output\nhandler: %s\ndirect:  %s",
			res.JWT, direct)
	}
}

func TestSignerSignJWT_PreservesKeyOrder(t *testing.T) {
	dash, _ := newTestDashboardOIDC(t)

	// Deliberately non-alphabetical key order; a normalizing handler would sort these.
	rawClaims := `{"zzz":"last","aaa":"first","sub":"user"}`

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/signer/sign-jwt", strings.NewReader(rawClaims))
	req.Header.Set("Content-Type", "application/json")
	dash.Router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sign-jwt failed: %d %s", rec.Code, rec.Body)
	}

	var res struct {
		JWT string `json:"jwt"`
	}
	json.NewDecoder(rec.Body).Decode(&res)

	parts := strings.Split(res.JWT, ".")
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	// Exact byte match: the payload must be the user's input, not a sorted form.
	if string(payloadJSON) != rawClaims {
		t.Errorf("payload was modified by handler\n  want: %s\n   got: %s", rawClaims, payloadJSON)
	}
}

// ─── JWT verify endpoint ──────────────────────────────────────────────────────

func TestVerifyJWT_ValidToken(t *testing.T) {
	dash, _ := newTestDashboardOIDC(t)

	// Sign a well-formed token first
	now := 9999999999 // far future
	claims := fmt.Sprintf(`{"sub":"alice","exp":%d}`, now)
	signRec := httptest.NewRecorder()
	dash.Router.ServeHTTP(signRec, httptest.NewRequest(http.MethodPost, "/api/signer/sign-jwt", strings.NewReader(claims)))
	if signRec.Code != http.StatusOK {
		t.Fatalf("sign: %d %s", signRec.Code, signRec.Body)
	}
	var signed struct {
		JWT string `json:"jwt"`
	}
	json.NewDecoder(signRec.Body).Decode(&signed)

	// Verify it
	body := fmt.Sprintf(`{"jwt":%q}`, signed.JWT)
	rec := httptest.NewRecorder()
	dash.Router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/signer/verify-jwt", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("verify: %d %s", rec.Code, rec.Body)
	}
	var result struct {
		Verdict string `json:"verdict"`
		Checks  []struct {
			Name string `json:"name"`
			Pass bool   `json:"pass"`
		} `json:"checks"`
	}
	json.NewDecoder(rec.Body).Decode(&result)
	if result.Verdict != "ACCEPT" {
		t.Errorf("expected ACCEPT, got %q", result.Verdict)
	}
	sigCheck := false
	for _, c := range result.Checks {
		if c.Name == "Signature (RS256)" && c.Pass {
			sigCheck = true
		}
	}
	if !sigCheck {
		t.Error("expected Signature (RS256) check to pass")
	}
}

func TestVerifyJWT_TamperedToken(t *testing.T) {
	dash, _ := newTestDashboardOIDC(t)

	// Sign a token then tamper with the payload
	claims := `{"sub":"alice"}`
	signRec := httptest.NewRecorder()
	dash.Router.ServeHTTP(signRec, httptest.NewRequest(http.MethodPost, "/api/signer/sign-jwt", strings.NewReader(claims)))
	var signed struct {
		JWT string `json:"jwt"`
	}
	json.NewDecoder(signRec.Body).Decode(&signed)

	parts := strings.Split(signed.JWT, ".")
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin"}`)) + "." + parts[2]

	body := fmt.Sprintf(`{"jwt":%q}`, tampered)
	rec := httptest.NewRecorder()
	dash.Router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/signer/verify-jwt", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("verify: %d %s", rec.Code, rec.Body)
	}
	var result struct {
		Verdict string `json:"verdict"`
	}
	json.NewDecoder(rec.Body).Decode(&result)
	if result.Verdict != "REJECT" {
		t.Errorf("expected REJECT for tampered token, got %q", result.Verdict)
	}
}

func TestVerifyJWT_ExpiredToken(t *testing.T) {
	dash, _ := newTestDashboardOIDC(t)

	claims := `{"sub":"alice","exp":1}` // epoch+1s, definitely expired
	signRec := httptest.NewRecorder()
	dash.Router.ServeHTTP(signRec, httptest.NewRequest(http.MethodPost, "/api/signer/sign-jwt", strings.NewReader(claims)))
	var signed struct {
		JWT string `json:"jwt"`
	}
	json.NewDecoder(signRec.Body).Decode(&signed)

	body := fmt.Sprintf(`{"jwt":%q}`, signed.JWT)
	rec := httptest.NewRecorder()
	dash.Router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/signer/verify-jwt", strings.NewReader(body)))
	var result struct {
		Verdict string `json:"verdict"`
	}
	json.NewDecoder(rec.Body).Decode(&result)
	if result.Verdict != "REJECT" {
		t.Errorf("expected REJECT for expired token, got %q", result.Verdict)
	}
}

func TestVerifyJWT_ArbitraryPayloadRejectedBySig(t *testing.T) {
	dash, _ := newTestDashboardOIDC(t)

	// A hand-crafted JWT with garbage payload - signature won't match
	fakeJWT := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"x"}`)) +
		"." + base64.RawURLEncoding.EncodeToString([]byte(`not json`)) +
		"." + base64.RawURLEncoding.EncodeToString([]byte("fakesig"))

	body := fmt.Sprintf(`{"jwt":%q}`, fakeJWT)
	rec := httptest.NewRecorder()
	dash.Router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/signer/verify-jwt", strings.NewReader(body)))
	var result struct {
		Verdict string `json:"verdict"`
	}
	json.NewDecoder(rec.Body).Decode(&result)
	if result.Verdict != "REJECT" {
		t.Errorf("expected REJECT for fake JWT, got %q", result.Verdict)
	}
}

// ─── SAML signer (SAMLNodeURL path) ──────────────────────────────────────────

func TestSignerSignSAML_NoNodeURLReturns400(t *testing.T) {
	// Dashboard without SAMLNodeURL (as in OIDC mode)
	sqlStore, _ := storage.NewSQLiteStore(":memory:")
	t.Cleanup(func() { sqlStore.Close() })
	eng := interceptor.NewEngine(slog.New(slog.NewTextHandler(os.Stderr, nil)), "oidc")
	dash := dashboard.NewDashboard(eng, sqlStore, sqlStore,
		slog.New(slog.NewTextHandler(os.Stderr, nil)), nil, "http://localhost:8081/", "default")
	// SAMLNodeURL intentionally empty

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/signer/sign-saml",
		strings.NewReader(`{"user":{},"saml_config":{}}`))
	dash.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 when SAMLNodeURL empty, got %d", rec.Code)
	}
}

func TestSignerSignSAML_ProxiesErrorFromNode(t *testing.T) {
	// Stand up a fake Node.js endpoint that returns a 500
	fakeNode := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sign-direct" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"error":"no nameIdentifier found"}`))
	}))
	defer fakeNode.Close()

	sqlStore, _ := storage.NewSQLiteStore(":memory:")
	t.Cleanup(func() { sqlStore.Close() })
	eng := interceptor.NewEngine(slog.New(slog.NewTextHandler(os.Stderr, nil)), "saml")
	dash := dashboard.NewDashboard(eng, sqlStore, sqlStore,
		slog.New(slog.NewTextHandler(os.Stderr, nil)), nil, "http://localhost:8081/", "default")
	dash.SAMLNodeURL = fakeNode.URL

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/signer/sign-saml",
		strings.NewReader(`{"user":{},"saml_config":{}}`))
	dash.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("expected 500 proxied from node, got %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "no nameIdentifier") {
		t.Errorf("expected proxied error body, got: %s", body)
	}
}

func TestSignerSignSAML_ProxiesSuccessFromNode(t *testing.T) {
	fakeXML := `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">SIGNED</samlp:Response>`
	fakeB64 := base64.StdEncoding.EncodeToString([]byte(fakeXML))

	fakeNode := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sign-direct" {
			http.NotFound(w, r)
			return
		}
		// Echo back a plausible success payload
		var req struct {
			User       map[string]interface{} `json:"user"`
			SAMLConfig map[string]interface{} `json:"saml_config"`
		}
		json.NewDecoder(r.Body).Decode(&req)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"xml":         fakeXML,
			"base64":      fakeB64,
			"acs_url":     "https://sp.example.com/acs",
			"relay_state": "",
		})
	}))
	defer fakeNode.Close()

	sqlStore, _ := storage.NewSQLiteStore(":memory:")
	t.Cleanup(func() { sqlStore.Close() })
	eng := interceptor.NewEngine(slog.New(slog.NewTextHandler(os.Stderr, nil)), "saml")
	dash := dashboard.NewDashboard(eng, sqlStore, sqlStore,
		slog.New(slog.NewTextHandler(os.Stderr, nil)), nil, "http://localhost:8081/", "default")
	dash.SAMLNodeURL = fakeNode.URL

	body := `{"user":{"email":"admin@example.com"},"saml_config":{"acs_url":"https://sp.example.com/acs","name_id_field":"email"}}`
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/signer/sign-saml",
		strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	dash.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body)
	}
	var result map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&result); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if result["base64"] != fakeB64 {
		t.Errorf("base64 mismatch: got %q", result["base64"])
	}
	if result["acs_url"] != "https://sp.example.com/acs" {
		t.Errorf("acs_url mismatch: got %q", result["acs_url"])
	}
}

// ─── sign-xml endpoint ────────────────────────────────────────────────────────

func TestSignerSignXML_NoNodeURLReturns400(t *testing.T) {
	sqlStore, _ := storage.NewSQLiteStore(":memory:")
	t.Cleanup(func() { sqlStore.Close() })
	eng := interceptor.NewEngine(slog.New(slog.NewTextHandler(os.Stderr, nil)), "oidc")
	dash := dashboard.NewDashboard(eng, sqlStore, sqlStore,
		slog.New(slog.NewTextHandler(os.Stderr, nil)), nil, "http://localhost:8081/", "default")
	// SAMLNodeURL intentionally empty

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/signer/sign-xml",
		strings.NewReader(`{"assertion_xml":"<saml:Assertion/>","acs_url":""}`))
	dash.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 when SAMLNodeURL empty, got %d", rec.Code)
	}
}

func TestSignerSignXML_ProxiesSuccessFromNode(t *testing.T) {
	fakeXML := `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><Assertion>SIGNED</Assertion></samlp:Response>`
	fakeB64 := base64.StdEncoding.EncodeToString([]byte(fakeXML))

	var receivedBody map[string]interface{}
	fakeNode := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sign-xml" {
			http.NotFound(w, r)
			return
		}
		json.NewDecoder(r.Body).Decode(&receivedBody)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"xml":         fakeXML,
			"base64":      fakeB64,
			"acs_url":     "https://sp.example.com/acs",
			"relay_state": "state123",
		})
	}))
	defer fakeNode.Close()

	sqlStore, _ := storage.NewSQLiteStore(":memory:")
	t.Cleanup(func() { sqlStore.Close() })
	eng := interceptor.NewEngine(slog.New(slog.NewTextHandler(os.Stderr, nil)), "saml")
	dash := dashboard.NewDashboard(eng, sqlStore, sqlStore,
		slog.New(slog.NewTextHandler(os.Stderr, nil)), nil, "http://localhost:8081/", "default")
	dash.SAMLNodeURL = fakeNode.URL

	assertionXML := `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_test"><saml:Issuer>http://idp/</saml:Issuer></saml:Assertion>`
	reqBody, _ := json.Marshal(map[string]interface{}{
		"assertion_xml":  assertionXML,
		"acs_url":        "https://sp.example.com/acs",
		"relay_state":    "state123",
		"sign_response":  true,
		"sign_assertion": true,
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/signer/sign-xml", bytes.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	dash.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body)
	}

	var result map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&result); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if result["base64"] != fakeB64 {
		t.Errorf("base64 mismatch: got %q", result["base64"])
	}
	if result["xml"] != fakeXML {
		t.Errorf("xml mismatch: got %q", result["xml"])
	}
	// Verify the assertion_xml was passed through unchanged (byte-for-byte)
	if got, ok := receivedBody["assertion_xml"].(string); !ok || got != assertionXML {
		t.Errorf("assertion_xml not forwarded correctly to node: %v", receivedBody["assertion_xml"])
	}
}

func TestSignerSignXML_ProxiesErrorFromNode(t *testing.T) {
	fakeNode := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"error":"EJS template error: samlStatusMessage is not defined"}`))
	}))
	defer fakeNode.Close()

	sqlStore, _ := storage.NewSQLiteStore(":memory:")
	t.Cleanup(func() { sqlStore.Close() })
	eng := interceptor.NewEngine(slog.New(slog.NewTextHandler(os.Stderr, nil)), "saml")
	dash := dashboard.NewDashboard(eng, sqlStore, sqlStore,
		slog.New(slog.NewTextHandler(os.Stderr, nil)), nil, "http://localhost:8081/", "default")
	dash.SAMLNodeURL = fakeNode.URL

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/signer/sign-xml",
		strings.NewReader(`{"assertion_xml":"<bad/>","acs_url":""}`))
	dash.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("expected 500 proxied from node, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "EJS") {
		t.Errorf("expected proxied error body, got: %s", rec.Body)
	}
}

// ─── verify-saml endpoint ─────────────────────────────────────────────────────

func TestSignerVerifySAML_NoNodeURLReturns400(t *testing.T) {
	sqlStore, _ := storage.NewSQLiteStore(":memory:")
	t.Cleanup(func() { sqlStore.Close() })
	eng := interceptor.NewEngine(slog.New(slog.NewTextHandler(os.Stderr, nil)), "oidc")
	dash := dashboard.NewDashboard(eng, sqlStore, sqlStore,
		slog.New(slog.NewTextHandler(os.Stderr, nil)), nil, "http://localhost:8081/", "default")
	// SAMLNodeURL intentionally empty

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/signer/verify-saml",
		strings.NewReader(`{"base64":"dGVzdA=="}`))
	dash.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 when SAMLNodeURL empty, got %d", rec.Code)
	}
}

func TestSignerVerifySAML_AcceptVerdict(t *testing.T) {
	acceptPayload := map[string]interface{}{
		"checks": []map[string]interface{}{
			{"name": "Base64", "pass": true, "detail": "decoded successfully"},
			{"name": "XML structure", "pass": true, "detail": "Response"},
			{"name": "Signature (XML-DSIG)", "pass": true, "detail": "2 signature(s) valid"},
			{"name": "NotBefore", "pass": true, "detail": "2024-01-01T00:00:00Z"},
			{"name": "NotOnOrAfter", "pass": true, "detail": "valid, expires in 3599s"},
			{"name": "NameID", "pass": true, "detail": "user@example.com"},
		},
		"verdict": "ACCEPT",
	}

	fakeNode := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/verify-saml" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(acceptPayload)
	}))
	defer fakeNode.Close()

	sqlStore, _ := storage.NewSQLiteStore(":memory:")
	t.Cleanup(func() { sqlStore.Close() })
	eng := interceptor.NewEngine(slog.New(slog.NewTextHandler(os.Stderr, nil)), "saml")
	dash := dashboard.NewDashboard(eng, sqlStore, sqlStore,
		slog.New(slog.NewTextHandler(os.Stderr, nil)), nil, "http://localhost:8081/", "default")
	dash.SAMLNodeURL = fakeNode.URL

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/signer/verify-saml",
		strings.NewReader(`{"base64":"PHNhbWxwOlJlc3BvbnNlLz4="}`))
	req.Header.Set("Content-Type", "application/json")
	dash.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body)
	}
	var result struct {
		Verdict string `json:"verdict"`
		Checks  []struct {
			Name string `json:"name"`
			Pass bool   `json:"pass"`
		} `json:"checks"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&result); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if result.Verdict != "ACCEPT" {
		t.Errorf("expected ACCEPT verdict, got %q", result.Verdict)
	}
	if len(result.Checks) != 6 {
		t.Errorf("expected 6 checks, got %d", len(result.Checks))
	}
	sigCheck := false
	for _, c := range result.Checks {
		if c.Name == "Signature (XML-DSIG)" && c.Pass {
			sigCheck = true
		}
	}
	if !sigCheck {
		t.Error("expected Signature (XML-DSIG) check to pass")
	}
}

func TestSignerVerifySAML_RejectVerdict(t *testing.T) {
	rejectPayload := map[string]interface{}{
		"checks": []map[string]interface{}{
			{"name": "Base64", "pass": true, "detail": "decoded successfully"},
			{"name": "XML structure", "pass": true, "detail": "Response"},
			{"name": "Signature (XML-DSIG)", "pass": false, "detail": "invalid signature"},
		},
		"verdict": "REJECT",
	}

	fakeNode := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(rejectPayload)
	}))
	defer fakeNode.Close()

	sqlStore, _ := storage.NewSQLiteStore(":memory:")
	t.Cleanup(func() { sqlStore.Close() })
	eng := interceptor.NewEngine(slog.New(slog.NewTextHandler(os.Stderr, nil)), "saml")
	dash := dashboard.NewDashboard(eng, sqlStore, sqlStore,
		slog.New(slog.NewTextHandler(os.Stderr, nil)), nil, "http://localhost:8081/", "default")
	dash.SAMLNodeURL = fakeNode.URL

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/signer/verify-saml",
		strings.NewReader(`{"base64":"dGFtcGVyZWQ="}`))
	dash.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 (verdict in body), got %d: %s", rec.Code, rec.Body)
	}
	var result struct {
		Verdict string `json:"verdict"`
	}
	json.NewDecoder(rec.Body).Decode(&result)
	if result.Verdict != "REJECT" {
		t.Errorf("expected REJECT verdict, got %q", result.Verdict)
	}
}

func TestSignerVerifySAML_ForwardsBase64Unmodified(t *testing.T) {
	// The Go proxy must forward the exact base64 the caller sent, without re-encoding.
	testB64 := base64.StdEncoding.EncodeToString([]byte(`<samlp:Response>test</samlp:Response>`))
	var receivedB64 string

	fakeNode := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		receivedB64 = body["base64"]
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"checks":  []interface{}{},
			"verdict": "REJECT",
		})
	}))
	defer fakeNode.Close()

	sqlStore, _ := storage.NewSQLiteStore(":memory:")
	t.Cleanup(func() { sqlStore.Close() })
	eng := interceptor.NewEngine(slog.New(slog.NewTextHandler(os.Stderr, nil)), "saml")
	dash := dashboard.NewDashboard(eng, sqlStore, sqlStore,
		slog.New(slog.NewTextHandler(os.Stderr, nil)), nil, "http://localhost:8081/", "default")
	dash.SAMLNodeURL = fakeNode.URL

	reqBody, _ := json.Marshal(map[string]string{"base64": testB64})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/signer/verify-saml", bytes.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	dash.Router.ServeHTTP(rec, req)

	if receivedB64 != testB64 {
		t.Errorf("base64 was modified in transit\n  sent: %q\n  got:  %q", testB64, receivedB64)
	}
}
