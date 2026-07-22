package scim

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"log/slog"
	"masso/interceptor"
)

func TestClientDo_getUsers(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/scim/v2/Users" {
			t.Fatalf("path %s", r.URL.Path)
		}
		if r.Header.Get("Accept") == "" {
			t.Fatal("no Accept")
		}
		w.Header().Set("Content-Type", "application/scim+json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"schemas":      []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
			"totalResults": 0, "Resources": []any{},
		})
	}))
	defer srv.Close()
	eng := interceptor.NewEngine(slog.Default(), "oidc")
	c := NewClient(Config{BaseURL: srv.URL + "/scim/v2", Token: "t"}, eng, slog.Default())
	res := c.Do(SCIMRequest{Method: "GET", Path: "/Users?startIndex=1&count=1"})
	if res.Response.Status != 200 {
		t.Fatalf("status %d body %s", res.Response.Status, res.Response.Body)
	}
}
