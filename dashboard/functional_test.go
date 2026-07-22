package dashboard_test

// Functional tests for the single-mode dashboard HTTP API. Each test drives the
// real chi router (dash.Router) against a real interceptor engine and an
// in-memory SQLite store — no mocks, no network — exercising the same handlers
// the browser dashboard calls.

import (
	"encoding/json"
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

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
}

// newSingleDashboard wires a single-mode OIDC dashboard backed by a real
// in-memory SQLite store. Returns the dashboard and the underlying store so
// tests can assert persistence directly.
func newSingleDashboard(t *testing.T) (*dashboard.Dashboard, *storage.SQLiteStore) {
	t.Helper()
	sqlStore, err := storage.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	t.Cleanup(func() { sqlStore.Close() })

	stor := storage.NewStorageWithClients(sqlStore, map[string]*storage.Client{})
	eng := interceptor.NewEngine(quietLogger(), "oidc")
	dash := dashboard.NewDashboard(eng, sqlStore, sqlStore, quietLogger(), nil,
		"http://localhost:8081/", "default")
	dash.OIDCStor = stor
	return dash, sqlStore
}

// do is a small helper that runs a request through the router and returns the recorder.
func do(t *testing.T, dash *dashboard.Dashboard, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	rec := httptest.NewRecorder()
	dash.Router.ServeHTTP(rec, r)
	return rec
}

// ─── Endpoint config ─────────────────────────────────────────────────────────

func TestConfig_DefaultsArePassthrough(t *testing.T) {
	dash, _ := newSingleDashboard(t)
	rec := do(t, dash, http.MethodGet, "/api/config", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/config: %d", rec.Code)
	}
	var cfg map[string]struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&cfg); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(cfg) == 0 {
		t.Fatal("expected OIDC endpoints in config")
	}
	for path, c := range cfg {
		if c.Mode != "passthrough" {
			t.Errorf("endpoint %s default mode = %q, want passthrough", path, c.Mode)
		}
	}
}

func TestConfig_SetModePersists(t *testing.T) {
	dash, store := newSingleDashboard(t)

	rec := do(t, dash, http.MethodPost, "/api/config",
		`{"path":"/oauth/token","mode":"mock","mock_response":"{\"x\":1}"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/config: %d %s", rec.Code, rec.Body)
	}

	// In-memory reflects the change.
	got := do(t, dash, http.MethodGet, "/api/config", "")
	var cfg map[string]struct {
		Mode string `json:"mode"`
	}
	json.NewDecoder(got.Body).Decode(&cfg)
	if cfg["/oauth/token"].Mode != "mock" {
		t.Errorf("in-memory mode = %q, want mock", cfg["/oauth/token"].Mode)
	}

	// Persisted under instance 0.
	saved, err := store.LoadEndpointConfigs(0)
	if err != nil {
		t.Fatalf("LoadEndpointConfigs: %v", err)
	}
	if ec, ok := saved["/oauth/token"]; !ok || ec.Mode != "mock" || ec.MockResponse != `{"x":1}` {
		t.Errorf("persisted config wrong: %+v", saved["/oauth/token"])
	}
}

func TestConfig_InvalidPathReturns404(t *testing.T) {
	dash, _ := newSingleDashboard(t)
	rec := do(t, dash, http.MethodPost, "/api/config", `{"path":"/nope","mode":"mock"}`)
	if rec.Code != http.StatusNotFound {
		t.Errorf("expected 404 for unknown path, got %d", rec.Code)
	}
}

func TestConfig_BadJSONReturns400(t *testing.T) {
	dash, _ := newSingleDashboard(t)
	rec := do(t, dash, http.MethodPost, "/api/config", `{not json`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for bad JSON, got %d", rec.Code)
	}
}

// ─── OIDC config (Settings tab) ──────────────────────────────────────────────

func TestOIDCConfig_GetSetRoundTrip(t *testing.T) {
	dash, store := newSingleDashboard(t)

	rec := do(t, dash, http.MethodPut, "/api/oidc-config",
		`{"access_token_lifetime":777,"refresh_token_lifetime":8888,"always_issue_refresh_token":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/oidc-config: %d %s", rec.Code, rec.Body)
	}

	got := do(t, dash, http.MethodGet, "/api/oidc-config", "")
	var cfg storage.OIDCConfig
	json.NewDecoder(got.Body).Decode(&cfg)
	if cfg.AccessTokenLifetime != 777 || cfg.RefreshTokenLifetime != 8888 || cfg.AlwaysIssueRefreshToken {
		t.Errorf("round-trip mismatch: %+v", cfg)
	}

	// Persisted under instance 0.
	saved, _ := store.LoadOIDCConfig(0)
	if saved.AccessTokenLifetime != 777 {
		t.Errorf("persisted access lifetime = %d, want 777", saved.AccessTokenLifetime)
	}
}

func TestOIDCConfig_InvalidLifetimesFallBackToDefaults(t *testing.T) {
	dash, _ := newSingleDashboard(t)
	rec := do(t, dash, http.MethodPut, "/api/oidc-config",
		`{"access_token_lifetime":0,"refresh_token_lifetime":-5,"always_issue_refresh_token":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT: %d %s", rec.Code, rec.Body)
	}
	def := storage.DefaultOIDCConfig()
	var cfg storage.OIDCConfig
	json.NewDecoder(rec.Body).Decode(&cfg)
	if cfg.AccessTokenLifetime != def.AccessTokenLifetime || cfg.RefreshTokenLifetime != def.RefreshTokenLifetime {
		t.Errorf("expected defaults for non-positive lifetimes, got %+v", cfg)
	}
}

// ─── Users (Users tab) ───────────────────────────────────────────────────────

func TestUsers_CRUD(t *testing.T) {
	dash, _ := newSingleDashboard(t)

	// Create
	rec := do(t, dash, http.MethodPost, "/api/users",
		`{"id":"u1","username":"alice","password":"pw","email":"alice@example.com"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create user: %d %s", rec.Code, rec.Body)
	}

	// List contains it
	list := do(t, dash, http.MethodGet, "/api/users", "")
	var users []storage.User
	json.NewDecoder(list.Body).Decode(&users)
	if !hasUser(users, "u1", "alice") {
		t.Fatalf("created user not in list: %+v", users)
	}

	// Update
	up := do(t, dash, http.MethodPut, "/api/users/u1",
		`{"username":"alice2","password":"pw","email":"alice2@example.com"}`)
	if up.Code != http.StatusOK {
		t.Fatalf("update user: %d %s", up.Code, up.Body)
	}
	list2 := do(t, dash, http.MethodGet, "/api/users", "")
	users = nil
	json.NewDecoder(list2.Body).Decode(&users)
	if !hasUser(users, "u1", "alice2") {
		t.Errorf("update not reflected: %+v", users)
	}

	// Delete
	del := do(t, dash, http.MethodDelete, "/api/users/u1", "")
	if del.Code != http.StatusNoContent {
		t.Fatalf("delete user: %d", del.Code)
	}
	list3 := do(t, dash, http.MethodGet, "/api/users", "")
	users = nil
	json.NewDecoder(list3.Body).Decode(&users)
	if hasUser(users, "u1", "") {
		t.Errorf("user still present after delete: %+v", users)
	}
}

func TestUsers_CreateWithoutIDReturns400(t *testing.T) {
	dash, _ := newSingleDashboard(t)
	rec := do(t, dash, http.MethodPost, "/api/users", `{"username":"noid","password":"pw"}`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for missing id, got %d", rec.Code)
	}
}

func hasUser(users []storage.User, id, username string) bool {
	for _, u := range users {
		if u.ID == id && (username == "" || u.Username == username) {
			return true
		}
	}
	return false
}

// ─── Flow log ────────────────────────────────────────────────────────────────

func TestFlowLog_GetAndClear(t *testing.T) {
	dash, _ := newSingleDashboard(t)

	// Seed a flow entry directly on the engine.
	dash.Engine.Mu.Lock()
	dash.Engine.FlowLog = append(dash.Engine.FlowLog, &interceptor.FlowEntry{
		ID: "f1", Timestamp: "2026-01-01T00:00:00Z", Method: "GET", Path: "/authorize", Mode: "passthrough", Status: 200,
	})
	dash.Engine.Mu.Unlock()

	rec := do(t, dash, http.MethodGet, "/api/flowlog", "")
	var entries []interceptor.FlowEntry
	json.NewDecoder(rec.Body).Decode(&entries)
	if len(entries) != 1 || entries[0].ID != "f1" {
		t.Fatalf("expected 1 flow entry, got %+v", entries)
	}

	if c := do(t, dash, http.MethodDelete, "/api/flowlog", ""); c.Code >= 300 {
		t.Fatalf("clear flowlog: %d", c.Code)
	}
	after := do(t, dash, http.MethodGet, "/api/flowlog", "")
	entries = nil
	json.NewDecoder(after.Body).Decode(&entries)
	if len(entries) != 0 {
		t.Errorf("expected empty flowlog after clear, got %+v", entries)
	}
}

// ─── Intercepts (release) ────────────────────────────────────────────────────

func TestIntercepts_GetAndRelease(t *testing.T) {
	dash, _ := newSingleDashboard(t)

	pending := &interceptor.PendingRequest{
		ID: "req1", Path: "/oauth/token", Method: "POST",
		RespReady: make(chan []byte, 1),
	}
	dash.Engine.Mu.Lock()
	dash.Engine.Pending["req1"] = pending
	dash.Engine.Mu.Unlock()

	// GET lists it.
	rec := do(t, dash, http.MethodGet, "/api/intercepts", "")
	var list []interceptor.PendingRequest
	json.NewDecoder(rec.Body).Decode(&list)
	if len(list) != 1 || list[0].ID != "req1" {
		t.Fatalf("expected 1 pending intercept, got %+v", list)
	}

	// Release delivers the mutated body to the waiting goroutine.
	rel := do(t, dash, http.MethodPost, "/api/release/req1", `{"mutated":true}`)
	if rel.Code != http.StatusOK {
		t.Fatalf("release: %d %s", rel.Code, rel.Body)
	}
	select {
	case got := <-pending.RespReady:
		if string(got) != `{"mutated":true}` {
			t.Errorf("release payload mismatch: %s", got)
		}
	default:
		t.Error("release did not deliver body to RespReady channel")
	}
}

func TestIntercepts_ReleaseUnknownIDReturns404(t *testing.T) {
	dash, _ := newSingleDashboard(t)
	rec := do(t, dash, http.MethodPost, "/api/release/does-not-exist", `{}`)
	if rec.Code != http.StatusNotFound {
		t.Errorf("expected 404 releasing unknown id, got %d", rec.Code)
	}
}

// ─── Info ────────────────────────────────────────────────────────────────────

func TestInfo_SingleModeReportsNoDuo(t *testing.T) {
	dash, _ := newSingleDashboard(t)
	rec := do(t, dash, http.MethodGet, "/api/info", "")
	var info map[string]interface{}
	json.NewDecoder(rec.Body).Decode(&info)
	if info["duo"] != false {
		t.Errorf("expected duo=false in single mode, got %v", info["duo"])
	}
	if _, ok := info["instances"]; ok {
		t.Errorf("single mode must not include instances key, got %v", info["instances"])
	}
	if info["issuer"] != "http://localhost:8081/" {
		t.Errorf("issuer mismatch: %v", info["issuer"])
	}
}
