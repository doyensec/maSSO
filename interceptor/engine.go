package interceptor

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"

	"masso/storage"
)

// Structs moved to storage/config.go

type PendingRequest struct {
	ID        string      `json:"id"`
	Path      string      `json:"path"`
	Method    string      `json:"method"`
	OrigReq   string      `json:"orig_req"`
	OrigResp  string      `json:"orig_resp"`
	RespReady chan []byte `json:"-"`
}

type FlowEntry struct {
	ID         string `json:"id"`
	Timestamp  string `json:"timestamp"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	Query      string `json:"query,omitempty"`
	Mode       string `json:"mode"`
	Status     int    `json:"status"`
	DurationMs int64  `json:"duration_ms"`
	RawReq     string `json:"raw_req"`
	RawResp    string `json:"raw_resp"`
}

const maxFlowLog = 500

type Engine struct {
	Mu          sync.Mutex
	Endpoints   map[string]*storage.EndpointConfig
	Pending     map[string]*PendingRequest
	FlowLog     []*FlowEntry
	Logger      *slog.Logger
	WsChan      chan *PendingRequest
	FlowChan    chan *FlowEntry
	JWTResigner func(claimsJSON string) (string, error)
}

func oidcEndpoints() map[string]*storage.EndpointConfig {
	return map[string]*storage.EndpointConfig{
		"/.well-known/openid-configuration": {Mode: "passthrough"},
		"/authorize":                        {Mode: "passthrough"},
		"/oauth/token":                      {Mode: "passthrough"},
		"/userinfo":                         {Mode: "passthrough"},
		"/keys":                             {Mode: "passthrough"},

		// RFC 7591 - Dynamic Client Registration
		"/register": {Mode: "passthrough"},
		// RFC 7592 - Client Management (prefix key: matches /register/{client_id})
		"/register/": {Mode: "passthrough"},

		"/oauth/introspect": {Mode: "passthrough"},
		// zitadel/oidc serves revocation at /revoke, not /oauth/revoke (see
		// oidcmeta.PathRevoke) - this key previously didn't match any real
		// request path, so /revoke traffic silently bypassed the interceptor
		// entirely: no flow log entry, no mock/intercept capability from the
		// dashboard despite "/oauth/revoke" appearing there as a toggleable row.
		"/revoke":               {Mode: "passthrough"},
		"/end_session":          {Mode: "passthrough"},
		"/device_authorization": {Mode: "passthrough"},
		"/device":               {Mode: "passthrough"},

		"/.well-known/oauth-protected-resource":   {Mode: "passthrough"},
		"/.well-known/oauth-authorization-server": {Mode: "passthrough"},
	}
}

func samlEndpoints() map[string]*storage.EndpointConfig {
	return map[string]*storage.EndpointConfig{
		"/metadata": {Mode: "passthrough"},
		"/saml/sso": {Mode: "passthrough", SAMLProxy: true},
		"/saml/slo": {Mode: "passthrough"},
		"/signin":   {Mode: "passthrough"},
	}
}

func NewEngine(logger *slog.Logger, mode string) *Engine {
	var endpoints map[string]*storage.EndpointConfig
	switch mode {
	case "saml":
		endpoints = samlEndpoints()
	default:
		endpoints = oidcEndpoints()
	}
	return &Engine{
		Endpoints: endpoints,
		Pending:   make(map[string]*PendingRequest),
		FlowLog:   make([]*FlowEntry, 0, maxFlowLog),
		Logger:    logger,
		WsChan:    make(chan *PendingRequest, 100),
		FlowChan:  make(chan *FlowEntry, 200),
	}
}

func (e *Engine) AppendFlow(entry *FlowEntry) {
	e.Mu.Lock()
	if len(e.FlowLog) >= maxFlowLog {
		e.FlowLog = e.FlowLog[1:]
	}
	e.FlowLog = append(e.FlowLog, entry)
	e.Mu.Unlock()

	select {
	case e.FlowChan <- entry:
	default:
	}
}

func (e *Engine) ClearFlowLog() {
	e.Mu.Lock()
	e.FlowLog = e.FlowLog[:0]
	e.Mu.Unlock()
}

// SerializeRawRequest encodes an *http.Request into standard HTTP/1.1 wire format.
// The request body is read and restored so downstream handlers can still consume it.
func SerializeRawRequest(r *http.Request) string {
	var buf strings.Builder
	uri := r.RequestURI
	if uri == "" {
		uri = r.URL.RequestURI()
	}
	buf.WriteString(fmt.Sprintf("%s %s HTTP/1.1\r\n", r.Method, uri))
	buf.WriteString(fmt.Sprintf("Host: %s\r\n", r.Host))
	for k, vals := range r.Header {
		for _, v := range vals {
			buf.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
		}
	}
	buf.WriteString("\r\n")
	if r.Body != nil {
		body, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err == nil && len(body) > 0 {
			buf.Write(body)
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	return buf.String()
}

// SerializeRawHTTP encodes a status + headers + body into standard HTTP/1.1 wire format.
func SerializeRawHTTP(status int, headers http.Header, body []byte) string {
	var buf strings.Builder
	buf.WriteString(fmt.Sprintf("HTTP/1.1 %d %s\r\n", status, http.StatusText(status)))
	for k, vals := range headers {
		for _, v := range vals {
			buf.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
		}
	}
	buf.WriteString("\r\n")
	buf.Write(body)
	return buf.String()
}

// writeRawHTTP parses a raw HTTP response string and writes it to the ResponseWriter.
// Returns the parsed status code (or 200 on fallback).
func writeRawHTTP(w http.ResponseWriter, raw []byte) int {
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil)
	if err != nil {
		w.WriteHeader(http.StatusOK)
		w.Write(raw)
		return http.StatusOK
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
	w.WriteHeader(resp.StatusCode)
	w.Write(body)
	return resp.StatusCode
}

// responseLogger wraps a ResponseWriter to transparently capture status, headers,
// and body without buffering - the real response flows to the client immediately.
type responseLogger struct {
	http.ResponseWriter
	status  int
	headers http.Header
	body    bytes.Buffer
	wrote   bool
}

func (rl *responseLogger) WriteHeader(code int) {
	if !rl.wrote {
		rl.status = code
		rl.headers = rl.ResponseWriter.Header().Clone()
		rl.wrote = true
	}
	rl.ResponseWriter.WriteHeader(code)
}

func (rl *responseLogger) Write(b []byte) (int, error) {
	if !rl.wrote {
		rl.status = http.StatusOK
		rl.headers = rl.ResponseWriter.Header().Clone()
		rl.wrote = true
	}
	rl.body.Write(b)
	return rl.ResponseWriter.Write(b)
}

func (rl *responseLogger) Flush() {
	if f, ok := rl.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (e *Engine) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		e.Mu.Lock()
		cfg, exists := e.Endpoints[path]
		var mode, mockResp string
		if exists {
			mode = cfg.Mode
			mockResp = cfg.MockResponse
		} else {
			// Prefix-match for dynamic-segment paths (e.g. /register/{client_id} → /register/ key)
			for prefix, pcfg := range e.Endpoints {
				if len(prefix) > 1 && strings.HasSuffix(prefix, "/") && strings.HasPrefix(path, prefix) {
					cfg = pcfg
					path = prefix // normalise for flow log / storage key
					exists = true
					mode = cfg.Mode
					mockResp = cfg.MockResponse
					break
				}
			}
		}
		e.Mu.Unlock()

		if !exists {
			next.ServeHTTP(w, r)
			return
		}

		start := time.Now()
		entryID := fmt.Sprintf("%d", time.Now().UnixNano())
		query := r.URL.RawQuery

		e.Mu.Lock()
		isSAMLProxy := exists && cfg.SAMLProxy
		e.Mu.Unlock()

		// SAMLProxy + "intercept" = Node.js calls /internal/intercept-before-sign; HTTP is passthrough.
		// SAMLProxy + "intercept-response" = full HTTP intercept of the signed SAML response.
		if isSAMLProxy && mode == "intercept" {
			mode = "passthrough"
		}
		if mode == "intercept-response" {
			mode = "intercept"
		}

		// ── Pass-through ──
		if mode == "passthrough" {
			rawReq := SerializeRawRequest(r)

			rl := &responseLogger{ResponseWriter: w, status: 200}
			next.ServeHTTP(rl, r)

			rawResp := SerializeRawHTTP(rl.status, rl.headers, rl.body.Bytes())

			e.AppendFlow(&FlowEntry{
				ID:         entryID,
				Timestamp:  start.Format(time.RFC3339),
				Method:     r.Method,
				Path:       path,
				Query:      query,
				Mode:       "passthrough",
				Status:     rl.status,
				DurationMs: time.Since(start).Milliseconds(),
				RawReq:     rawReq,
				RawResp:    rawResp,
			})
			return
		}

		rawReq := SerializeRawRequest(r)

		// Buffer the real OP response
		rec := httptest.NewRecorder()
		next.ServeHTTP(rec, r)

		// ── Mock Mode ──
		if mode == "mock" {
			e.Logger.Info("Mocking response", "path", path)
			status := writeRawHTTP(w, []byte(mockResp))

			e.AppendFlow(&FlowEntry{
				ID:         entryID,
				Timestamp:  start.Format(time.RFC3339),
				Method:     r.Method,
				Path:       path,
				Query:      query,
				Mode:       "mock",
				Status:     status,
				DurationMs: time.Since(start).Milliseconds(),
				RawReq:     rawReq,
				RawResp:    mockResp,
			})
			return
		}

		// ── Intercept Mode ──
		if mode == "intercept" {
			e.Logger.Info("Intercepting request", "path", path)

			pending := &PendingRequest{
				ID:        entryID,
				Path:      path,
				Method:    r.Method,
				OrigReq:   rawReq,
				OrigResp:  SerializeRawHTTP(rec.Code, rec.Header(), rec.Body.Bytes()),
				RespReady: make(chan []byte),
			}

			e.Mu.Lock()
			e.Pending[pending.ID] = pending
			e.Mu.Unlock()

			select {
			case e.WsChan <- pending:
			default:
				e.Logger.Warn("WebSocket channel full, dropping alert")
			}

			mutatedResp := <-pending.RespReady

			e.Mu.Lock()
			delete(e.Pending, pending.ID)
			e.Mu.Unlock()

			status := writeRawHTTP(w, mutatedResp)

			e.AppendFlow(&FlowEntry{
				ID:         entryID,
				Timestamp:  start.Format(time.RFC3339),
				Method:     r.Method,
				Path:       path,
				Query:      query,
				Mode:       "intercept",
				Status:     status,
				DurationMs: time.Since(start).Milliseconds(),
				RawReq:     rawReq,
				RawResp:    string(mutatedResp),
			})
			return
		}

		// ── Intercept-JWT Mode ──
		// Buffer the zitadel token response, extract the id_token JWT payload, present
		// it to the dashboard operator for editing, then re-sign with masso's RSA key so
		// the resulting JWT contains exactly what the operator specified.
		if mode == "intercept-jwt" {
			body := rec.Body.Bytes()

			// Decode the token endpoint JSON response.
			var tokenResp map[string]json.RawMessage
			if err := json.Unmarshal(body, &tokenResp); err != nil || e.JWTResigner == nil {
				// Not a JSON token response or no resigner wired - pass through unchanged.
				passthroughRecorder(w, rec, body)
				e.AppendFlow(&FlowEntry{
					ID: entryID, Timestamp: start.Format(time.RFC3339),
					Method: r.Method, Path: path, Query: query,
					Mode: "passthrough", Status: rec.Code,
					DurationMs: time.Since(start).Milliseconds(),
					RawReq:     rawReq,
					RawResp:    SerializeRawHTTP(rec.Code, rec.Header(), body),
				})
				return
			}

			idTokenRaw, hasIDToken := tokenResp["id_token"]
			var idTokenStr string
			if hasIDToken {
				json.Unmarshal(idTokenRaw, &idTokenStr)
			}

			parts := strings.SplitN(idTokenStr, ".", 3)
			if !hasIDToken || idTokenStr == "" || len(parts) != 3 {
				// No id_token in this response (e.g. refresh flow without openid scope).
				passthroughRecorder(w, rec, body)
				e.AppendFlow(&FlowEntry{
					ID: entryID, Timestamp: start.Format(time.RFC3339),
					Method: r.Method, Path: path, Query: query,
					Mode: "passthrough", Status: rec.Code,
					DurationMs: time.Since(start).Milliseconds(),
					RawReq:     rawReq,
					RawResp:    SerializeRawHTTP(rec.Code, rec.Header(), body),
				})
				return
			}

			// Decode and pretty-print the JWT payload for the dashboard editor.
			payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
			if err != nil {
				passthroughRecorder(w, rec, body)
				return
			}
			var payloadMap interface{}
			json.Unmarshal(payloadBytes, &payloadMap)
			prettyPayload, _ := json.MarshalIndent(payloadMap, "", "  ")

			pending := &PendingRequest{
				ID:        entryID,
				Path:      path + " (before-sign)",
				Method:    "OIDC",
				OrigReq:   string(prettyPayload),
				OrigResp:  string(prettyPayload),
				RespReady: make(chan []byte),
			}

			e.Mu.Lock()
			e.Pending[pending.ID] = pending
			e.Mu.Unlock()

			select {
			case e.WsChan <- pending:
			default:
				e.Logger.Warn("WebSocket channel full, dropping JWT intercept alert")
			}

			e.Logger.Info("JWT intercept: waiting for operator release", "id", entryID)
			modifiedPayload := <-pending.RespReady

			e.Mu.Lock()
			delete(e.Pending, pending.ID)
			e.Mu.Unlock()

			// Re-sign with the exact JSON the operator provided.
			newJWT := idTokenStr
			if json.Valid(modifiedPayload) {
				if resigned, resignErr := e.JWTResigner(string(modifiedPayload)); resignErr == nil {
					newJWT = resigned
				} else {
					e.Logger.Error("JWT resign failed, using original id_token", "error", resignErr)
				}
			} else {
				e.Logger.Warn("Modified JWT payload is not valid JSON, using original id_token")
			}

			// Replace id_token in the response body.
			newIDTokenJSON, _ := json.Marshal(newJWT)
			tokenResp["id_token"] = newIDTokenJSON
			newBody, _ := json.Marshal(tokenResp)

			for k, vals := range rec.Header() {
				if strings.EqualFold(k, "content-length") || strings.EqualFold(k, "transfer-encoding") {
					continue
				}
				for _, v := range vals {
					w.Header().Add(k, v)
				}
			}
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(newBody)))
			w.WriteHeader(rec.Code)
			w.Write(newBody)

			e.AppendFlow(&FlowEntry{
				ID: entryID, Timestamp: start.Format(time.RFC3339),
				Method: r.Method, Path: path, Query: query,
				Mode: "intercept-jwt", Status: rec.Code,
				DurationMs: time.Since(start).Milliseconds(),
				RawReq:     rawReq,
				RawResp:    string(newBody),
			})
			return
		}
	})
}

// passthroughRecorder writes a buffered httptest.Recorder response to w unchanged.
func passthroughRecorder(w http.ResponseWriter, rec *httptest.ResponseRecorder, body []byte) {
	for k, vals := range rec.Header() {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(rec.Code)
	w.Write(body)
}
