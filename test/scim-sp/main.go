package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// In-memory SCIM resource store.
type Resource map[string]interface{}

var (
	mu         sync.Mutex
	users      = map[string]Resource{}
	groups     = map[string]Resource{}
	bearerTok  string
	logger     *slog.Logger
	listenAddr string
)

func main() {
	port := flag.String("port", "5000", "Listen port")
	token := flag.String("token", "test-scim-token", "Expected Bearer token (empty = no auth)")
	public := flag.String("public-url", os.Getenv("MASSO_SCIM_SP_URL"), "Public base URL to paste into MASSO --scim-url when this SP is tunneled (e.g. https://y.trycloudflare.com). Default: http://localhost:PORT. Env: MASSO_SCIM_SP_URL")
	flag.Parse()

	bearerTok = *token
	listenAddr = ":" + *port
	publicBase := strings.TrimSpace(*public)
	if publicBase == "" {
		publicBase = "http://localhost:" + *port
	} else {
		publicBase = strings.TrimRight(publicBase, "/")
	}
	logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	seedUsers()

	mux := http.NewServeMux()
	mux.HandleFunc("/scim/v2/ServiceProviderConfig", handleServiceProviderConfig)
	mux.HandleFunc("/scim/v2/Schemas", handleSchemas)
	mux.HandleFunc("/scim/v2/ResourceTypes", handleResourceTypes)
	mux.HandleFunc("/scim/v2/Users", handleUsers)
	mux.HandleFunc("/scim/v2/Users/", handleUserByID)
	mux.HandleFunc("/scim/v2/Groups", handleGroups)
	mux.HandleFunc("/scim/v2/Groups/", handleGroupByID)
	mux.HandleFunc("/scim/v2/Bulk", handleBulk)
	mux.HandleFunc("/", handleUI)

	scimV2 := publicBase + "/scim/v2"
	fmt.Printf(`
  ╔══════════════════════════════════════════════════════════════╗
  ║          SCIM SP Test Server                                 ║
  ╚══════════════════════════════════════════════════════════════╝

  Listen (local)     :  http://localhost%s
  Public / SCIM URL  :  %s
  SCIM v2 path       :  %s
  Bearer Token       :  %s
  Seeded Users       :  %d
  Dashboard          :  %s/

  Usage with MASSO (use the SCIM v2 line above for --scim-url when the SP is on a tunnel):
    ./masso oidc --scim-url %s --scim-token %s
    ./masso saml --scim-url %s --scim-token %s --acs ...
`, listenAddr, publicBase, scimV2, bearerTok, len(users), publicBase, scimV2, bearerTok, scimV2, bearerTok)

	logger.Info("SCIM SP test server started", "addr", listenAddr, "token", bearerTok)
	if err := http.ListenAndServe(listenAddr, logMiddleware(mux)); err != nil {
		logger.Error("Server failed", "error", err)
		os.Exit(1)
	}
}

func seedUsers() {
	defaults := []Resource{
		{
			"id": "u-001", "userName": "alice@example.com", "active": true,
			"name":   map[string]interface{}{"givenName": "Alice", "familyName": "Admin"},
			"emails": []interface{}{map[string]interface{}{"value": "alice@example.com", "primary": true, "type": "work"}},
			"groups": []interface{}{map[string]interface{}{"value": "g-001", "display": "Admins"}},
			"meta": map[string]interface{}{
				"resourceType": "User", "created": time.Now().Add(-30 * 24 * time.Hour).Format(time.RFC3339),
				"lastModified": time.Now().Format(time.RFC3339),
			},
		},
		{
			"id": "u-002", "userName": "bob@example.com", "active": true,
			"name":   map[string]interface{}{"givenName": "Bob", "familyName": "Builder"},
			"emails": []interface{}{map[string]interface{}{"value": "bob@example.com", "primary": true, "type": "work"}},
			"groups": []interface{}{map[string]interface{}{"value": "g-002", "display": "Engineers"}},
			"meta": map[string]interface{}{
				"resourceType": "User", "created": time.Now().Add(-10 * 24 * time.Hour).Format(time.RFC3339),
				"lastModified": time.Now().Format(time.RFC3339),
			},
		},
		{
			"id": "u-003", "userName": "carol@example.com", "active": false,
			"name":   map[string]interface{}{"givenName": "Carol", "familyName": "Deactivated"},
			"emails": []interface{}{map[string]interface{}{"value": "carol@example.com", "primary": true, "type": "work"}},
			"meta": map[string]interface{}{
				"resourceType": "User", "created": time.Now().Add(-60 * 24 * time.Hour).Format(time.RFC3339),
				"lastModified": time.Now().Add(-5 * 24 * time.Hour).Format(time.RFC3339),
			},
		},
	}
	for _, u := range defaults {
		u["schemas"] = []string{"urn:ietf:params:scim:schemas:core:2.0:User"}
		users[u["id"].(string)] = u
	}

	groups["g-001"] = Resource{
		"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"id":      "g-001", "displayName": "Admins",
		"members": []interface{}{map[string]interface{}{"value": "u-001", "display": "Alice Admin"}},
	}
	groups["g-002"] = Resource{
		"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"id":      "g-002", "displayName": "Engineers",
		"members": []interface{}{map[string]interface{}{"value": "u-002", "display": "Bob Builder"}},
	}
}

func logMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logger.Info("Request", "method", r.Method, "path", r.URL.String())
		next.ServeHTTP(w, r)
	})
}

func checkAuth(w http.ResponseWriter, r *http.Request) bool {
	if bearerTok == "" {
		return true
	}
	auth := r.Header.Get("Authorization")
	if auth == "Bearer "+bearerTok {
		return true
	}
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(http.StatusUnauthorized)
	json.NewEncoder(w).Encode(scimError("unauthorized", "Invalid or missing Bearer token", 401))
	return false
}

func scimError(scimType, detail string, status int) map[string]interface{} {
	return map[string]interface{}{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:Error"},
		"detail":  detail,
		"status":  status,
	}
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// ── ServiceProviderConfig / Schemas / ResourceTypes ──

func handleServiceProviderConfig(w http.ResponseWriter, r *http.Request) {
	if !checkAuth(w, r) {
		return
	}
	writeJSON(w, 200, map[string]interface{}{
		"schemas":        []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"patch":          map[string]bool{"supported": true},
		"bulk":           map[string]interface{}{"supported": true, "maxOperations": 100, "maxPayloadSize": 1048576},
		"filter":         map[string]interface{}{"supported": true, "maxResults": 200},
		"changePassword": map[string]bool{"supported": false},
		"sort":           map[string]bool{"supported": false},
		"etag":           map[string]bool{"supported": false},
		"authenticationSchemes": []map[string]string{
			{"type": "oauthbearertoken", "name": "OAuth Bearer Token", "description": "Authentication via Bearer token"},
		},
	})
}

func handleSchemas(w http.ResponseWriter, r *http.Request) {
	if !checkAuth(w, r) {
		return
	}
	writeJSON(w, 200, map[string]interface{}{
		"schemas":      []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
		"totalResults": 2,
		"Resources": []map[string]interface{}{
			{"id": "urn:ietf:params:scim:schemas:core:2.0:User", "name": "User"},
			{"id": "urn:ietf:params:scim:schemas:core:2.0:Group", "name": "Group"},
		},
	})
}

func handleResourceTypes(w http.ResponseWriter, r *http.Request) {
	if !checkAuth(w, r) {
		return
	}
	writeJSON(w, 200, map[string]interface{}{
		"schemas":      []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
		"totalResults": 2,
		"Resources": []map[string]interface{}{
			{"id": "User", "name": "User", "endpoint": "/Users", "schema": "urn:ietf:params:scim:schemas:core:2.0:User"},
			{"id": "Group", "name": "Group", "endpoint": "/Groups", "schema": "urn:ietf:params:scim:schemas:core:2.0:Group"},
		},
	})
}

// ── Users ──

func handleUsers(w http.ResponseWriter, r *http.Request) {
	if !checkAuth(w, r) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		listUsers(w, r)
	case http.MethodPost:
		createUser(w, r)
	default:
		writeJSON(w, 405, scimError("invalidMethod", "Method not allowed", 405))
	}
}

func listUsers(w http.ResponseWriter, r *http.Request) {
	mu.Lock()
	defer mu.Unlock()

	result := make([]Resource, 0, len(users))
	filter := r.URL.Query().Get("filter")
	for _, u := range users {
		if filter != "" && !matchesFilter(u, filter) {
			continue
		}
		result = append(result, u)
	}

	writeJSON(w, 200, map[string]interface{}{
		"schemas":      []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
		"totalResults": len(result),
		"Resources":    result,
		"startIndex":   1,
		"itemsPerPage": len(result),
	})
}

func matchesFilter(u Resource, filter string) bool {
	filter = strings.TrimSpace(filter)
	if strings.Contains(filter, " or ") {
		return true
	}
	if strings.Contains(filter, " pr") {
		return true
	}
	if strings.Contains(filter, " eq ") {
		parts := strings.SplitN(filter, " eq ", 2)
		attr := strings.TrimSpace(parts[0])
		val := strings.Trim(strings.TrimSpace(parts[1]), `"`)
		if v, ok := u[attr].(string); ok {
			return v == val
		}
	}
	if strings.Contains(filter, " co ") {
		parts := strings.SplitN(filter, " co ", 2)
		attr := strings.TrimSpace(parts[0])
		val := strings.Trim(strings.TrimSpace(parts[1]), `"`)
		if v, ok := u[attr].(string); ok {
			return strings.Contains(v, val)
		}
	}
	return true
}

func createUser(w http.ResponseWriter, r *http.Request) {
	var body Resource
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, 400, scimError("invalidValue", "Invalid JSON: "+err.Error(), 400))
		return
	}

	mu.Lock()
	defer mu.Unlock()

	id := "u-" + uuid.NewString()[:8]
	body["id"] = id
	if body["schemas"] == nil {
		body["schemas"] = []string{"urn:ietf:params:scim:schemas:core:2.0:User"}
	}
	body["meta"] = map[string]interface{}{
		"resourceType": "User",
		"created":      time.Now().Format(time.RFC3339),
		"lastModified": time.Now().Format(time.RFC3339),
		"location":     fmt.Sprintf("/scim/v2/Users/%s", id),
	}

	users[id] = body
	logger.Info("Created user", "id", id, "userName", body["userName"])
	writeJSON(w, 201, body)
}

func handleUserByID(w http.ResponseWriter, r *http.Request) {
	if !checkAuth(w, r) {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/scim/v2/Users/")
	if id == "" {
		writeJSON(w, 400, scimError("invalidValue", "Missing user ID", 400))
		return
	}

	switch r.Method {
	case http.MethodGet:
		mu.Lock()
		u, ok := users[id]
		mu.Unlock()
		if !ok {
			writeJSON(w, 404, scimError("notFound", "User not found: "+id, 404))
			return
		}
		writeJSON(w, 200, u)

	case http.MethodPut:
		var body Resource
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, scimError("invalidValue", "Invalid JSON", 400))
			return
		}
		mu.Lock()
		if _, ok := users[id]; !ok {
			mu.Unlock()
			writeJSON(w, 404, scimError("notFound", "User not found: "+id, 404))
			return
		}
		body["id"] = id
		body["meta"] = map[string]interface{}{
			"resourceType": "User", "lastModified": time.Now().Format(time.RFC3339),
		}
		users[id] = body
		mu.Unlock()
		logger.Info("Replaced user", "id", id)
		writeJSON(w, 200, body)

	case http.MethodPatch:
		patchUser(w, r, id)

	case http.MethodDelete:
		mu.Lock()
		if _, ok := users[id]; !ok {
			mu.Unlock()
			writeJSON(w, 404, scimError("notFound", "User not found: "+id, 404))
			return
		}
		delete(users, id)
		mu.Unlock()
		logger.Info("Deleted user", "id", id)
		w.WriteHeader(204)

	default:
		writeJSON(w, 405, scimError("invalidMethod", "Method not allowed", 405))
	}
}

func patchUser(w http.ResponseWriter, r *http.Request, id string) {
	var body struct {
		Operations []struct {
			Op    string      `json:"op"`
			Path  string      `json:"path,omitempty"`
			Value interface{} `json:"value,omitempty"`
		} `json:"Operations"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, 400, scimError("invalidValue", "Invalid JSON", 400))
		return
	}

	mu.Lock()
	u, ok := users[id]
	if !ok {
		mu.Unlock()
		writeJSON(w, 404, scimError("notFound", "User not found: "+id, 404))
		return
	}

	for _, op := range body.Operations {
		switch strings.ToLower(op.Op) {
		case "add", "replace":
			if op.Path != "" {
				attr := strings.Split(op.Path, "[")[0]
				u[attr] = op.Value
			} else if valMap, ok := op.Value.(map[string]interface{}); ok {
				for k, v := range valMap {
					u[k] = v
				}
			}
		case "remove":
			if op.Path != "" {
				attr := strings.Split(op.Path, "[")[0]
				delete(u, attr)
			}
		}
	}

	if meta, ok := u["meta"].(map[string]interface{}); ok {
		meta["lastModified"] = time.Now().Format(time.RFC3339)
	}
	users[id] = u
	mu.Unlock()

	logger.Info("Patched user", "id", id, "ops", len(body.Operations))
	writeJSON(w, 200, u)
}

// ── Groups ──

func handleGroups(w http.ResponseWriter, r *http.Request) {
	if !checkAuth(w, r) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		mu.Lock()
		result := make([]Resource, 0, len(groups))
		for _, g := range groups {
			result = append(result, g)
		}
		mu.Unlock()
		writeJSON(w, 200, map[string]interface{}{
			"schemas":      []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
			"totalResults": len(result),
			"Resources":    result,
		})
	case http.MethodPost:
		var body Resource
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, scimError("invalidValue", "Invalid JSON", 400))
			return
		}
		mu.Lock()
		id := body["id"]
		if id == nil || id == "" {
			id = "g-" + uuid.NewString()[:8]
		}
		body["id"] = id
		groups[id.(string)] = body
		mu.Unlock()
		logger.Info("Created group", "id", id, "displayName", body["displayName"])
		writeJSON(w, 201, body)
	default:
		writeJSON(w, 405, scimError("invalidMethod", "Method not allowed", 405))
	}
}

func handleGroupByID(w http.ResponseWriter, r *http.Request) {
	if !checkAuth(w, r) {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/scim/v2/Groups/")
	mu.Lock()
	g, ok := groups[id]
	mu.Unlock()
	if !ok {
		writeJSON(w, 404, scimError("notFound", "Group not found: "+id, 404))
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, 200, g)
	case http.MethodDelete:
		mu.Lock()
		delete(groups, id)
		mu.Unlock()
		w.WriteHeader(204)
	default:
		writeJSON(w, 405, scimError("invalidMethod", "Method not allowed", 405))
	}
}

// ── Bulk ──

func handleBulk(w http.ResponseWriter, r *http.Request) {
	if !checkAuth(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, scimError("invalidMethod", "Method not allowed", 405))
		return
	}
	var body struct {
		Operations []map[string]interface{} `json:"Operations"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, 400, scimError("invalidValue", "Invalid JSON", 400))
		return
	}

	results := make([]map[string]interface{}, 0, len(body.Operations))
	for _, op := range body.Operations {
		results = append(results, map[string]interface{}{
			"method":   op["method"],
			"path":     op["path"],
			"status":   "200",
			"response": map[string]string{"detail": "processed"},
		})
	}
	logger.Info("Bulk operation", "ops", len(body.Operations))
	writeJSON(w, 200, map[string]interface{}{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:BulkResponse"},
		"Operations": results,
	})
}

// ── UI ──

func handleUI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html")
	fmt.Fprint(w, uiHTML)
}

var uiHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>SCIM SP Test Server</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:system-ui,-apple-system,sans-serif;background:#0d0b08;color:#fcf3e2;padding:40px}
h1{color:#fe9832;margin-bottom:8px}
.sub{color:#a39a8b;font-size:14px;margin-bottom:32px}
.card{background:#1a1710;border:1px solid #35302a;border-radius:12px;padding:24px;margin-bottom:20px}
h2{color:#fe9832;font-size:18px;margin-bottom:16px}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:8px 12px;border-bottom:1px solid #35302a;font-size:13px}
th{color:#a39a8b;font-size:12px;text-transform:uppercase}
td{color:#fcf3e2}
.badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700}
.active{background:#22c55e20;color:#22c55e}
.inactive{background:#ef444420;color:#ef4444}
code{background:#242019;padding:3px 8px;border-radius:4px;font-size:12px;color:#fe9832}
.hint{color:#655d4f;font-size:12px;margin-top:24px;line-height:1.6}
.hint b{color:#a39a8b}
</style>
</head>
<body>
<h1>SCIM SP Test Server</h1>
<p class="sub">A vulnerable-by-design SCIM Service Provider for testing MASSO's SCIM client mode.</p>

<div class="card">
<h2>Seeded Users</h2>
<table>
<thead><tr><th>ID</th><th>Username</th><th>Name</th><th>Status</th></tr></thead>
<tbody id="user-table"></tbody>
</table>
</div>

<div class="card">
<h2>Seeded Groups</h2>
<table>
<thead><tr><th>ID</th><th>Display Name</th><th>Members</th></tr></thead>
<tbody id="group-table"></tbody>
</table>
</div>

<div class="card">
<h2>Endpoints</h2>
<table>
<thead><tr><th>Method</th><th>Path</th><th>Description</th></tr></thead>
<tbody>
<tr><td>GET</td><td><code>/scim/v2/ServiceProviderConfig</code></td><td>SP capabilities</td></tr>
<tr><td>GET</td><td><code>/scim/v2/Schemas</code></td><td>Supported schemas</td></tr>
<tr><td>GET</td><td><code>/scim/v2/ResourceTypes</code></td><td>Resource types</td></tr>
<tr><td>GET/POST</td><td><code>/scim/v2/Users</code></td><td>List / Create users</td></tr>
<tr><td>GET/PUT/PATCH/DELETE</td><td><code>/scim/v2/Users/{id}</code></td><td>Single user ops</td></tr>
<tr><td>GET/POST</td><td><code>/scim/v2/Groups</code></td><td>List / Create groups</td></tr>
<tr><td>POST</td><td><code>/scim/v2/Bulk</code></td><td>Bulk operations</td></tr>
</tbody>
</table>
</div>

<div class="hint">
<b>Usage with MASSO:</b><br>
<code>./masso oidc --scim-url http://localhost` + listenAddr + `/scim/v2 --scim-token ` + bearerTok + `</code>
</div>

<script>
async function load() {
    const h = {'Authorization': 'Bearer ` + bearerTok + `'};
    try {
        const ur = await fetch('/scim/v2/Users', {headers: h});
        const ud = await ur.json();
        const ut = document.getElementById('user-table');
        (ud.Resources || []).forEach(u => {
            const name = u.name ? (u.name.givenName||'') + ' ' + (u.name.familyName||'') : '';
            const active = u.active !== false;
            ut.innerHTML += '<tr><td><code>'+u.id+'</code></td><td>'+u.userName+'</td><td>'+name+'</td><td><span class="badge '+(active?'active':'inactive')+'">'+(active?'Active':'Inactive')+'</span></td></tr>';
        });
    } catch(e) {}
    try {
        const gr = await fetch('/scim/v2/Groups', {headers: h});
        const gd = await gr.json();
        const gt = document.getElementById('group-table');
        (gd.Resources || []).forEach(g => {
            const members = (g.members||[]).map(m => m.display || m.value).join(', ');
            gt.innerHTML += '<tr><td><code>'+g.id+'</code></td><td>'+g.displayName+'</td><td>'+members+'</td></tr>';
        });
    } catch(e) {}
}
load();
</script>
</body>
</html>`
