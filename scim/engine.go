package scim

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"masso/interceptor"
	"masso/storage"
)

type Config struct {
	BaseURL       string
	Token         string
	TokenType     string // "Bearer", "Basic", or a custom header name
	TLSSkipVerify bool
}

type SCIMRequest struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Body    string            `json:"body,omitempty"`
	NoAuth  bool              `json:"no_auth,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

type SCIMResponse struct {
	Status     int               `json:"status"`
	StatusText string            `json:"status_text"`
	Headers    map[string]string `json:"headers"`
	Body       string            `json:"body"`
	DurationMs int64             `json:"duration_ms"`
}

type SCIMResult struct {
	Request  SCIMRequest  `json:"request"`
	Response SCIMResponse `json:"response"`
}

type Client struct {
	Config Config
	HTTP   *http.Client
	Engine *interceptor.Engine
	Logger *slog.Logger
}

func NewClient(cfg Config, engine *interceptor.Engine, logger *slog.Logger) *Client {
	transport := &http.Transport{}
	if cfg.TLSSkipVerify {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	if cfg.TokenType == "" {
		cfg.TokenType = "Bearer"
	}
	return &Client{
		Config: cfg,
		HTTP:   &http.Client{Transport: transport, Timeout: 30 * time.Second},
		Engine: engine,
		Logger: logger,
	}
}

func (c *Client) Do(req SCIMRequest) SCIMResult {
	fullURL := strings.TrimRight(c.Config.BaseURL, "/") + req.Path

	var bodyReader io.Reader
	if req.Body != "" {
		bodyReader = bytes.NewBufferString(req.Body)
	}

	httpReq, err := http.NewRequest(req.Method, fullURL, bodyReader)
	if err != nil {
		return SCIMResult{
			Request: req,
			Response: SCIMResponse{
				Status: 0, StatusText: "Request build error", Body: err.Error(),
			},
		}
	}

	httpReq.Header.Set("Content-Type", "application/scim+json")
	httpReq.Header.Set("Accept", "application/scim+json,application/json")

	if !req.NoAuth && c.Config.Token != "" {
		switch c.Config.TokenType {
		case "Bearer":
			httpReq.Header.Set("Authorization", "Bearer "+c.Config.Token)
		case "Basic":
			httpReq.Header.Set("Authorization", "Basic "+c.Config.Token)
		default:
			httpReq.Header.Set(c.Config.TokenType, c.Config.Token)
		}
	}

	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}

	start := time.Now()
	resp, err := c.HTTP.Do(httpReq)
	duration := time.Since(start).Milliseconds()

	if err != nil {
		result := SCIMResult{
			Request: req,
			Response: SCIMResponse{
				Status: 0, StatusText: "Connection error", Body: err.Error(), DurationMs: duration,
			},
		}
		c.logFlow(req, result)
		return result
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	headers := make(map[string]string)
	for k := range resp.Header {
		headers[k] = resp.Header.Get(k)
	}

	result := SCIMResult{
		Request: req,
		Response: SCIMResponse{
			Status:     resp.StatusCode,
			StatusText: resp.Status,
			Headers:    headers,
			Body:       string(body),
			DurationMs: duration,
		},
	}
	c.logFlow(req, result)
	return result
}

func (c *Client) logFlow(req SCIMRequest, result SCIMResult) {
	rawReq := fmt.Sprintf("%s %s%s\n", req.Method, c.Config.BaseURL, req.Path)
	if req.Body != "" {
		rawReq += req.Body
	}
	rawResp := fmt.Sprintf("%s\n%s", result.Response.StatusText, result.Response.Body)

	c.Engine.AppendFlow(&interceptor.FlowEntry{
		ID:         fmt.Sprintf("scim-%d", time.Now().UnixNano()),
		Timestamp:  time.Now().Format(time.RFC3339),
		Method:     "SCIM " + req.Method,
		Path:       req.Path,
		Mode:       "scim-client",
		Status:     result.Response.Status,
		DurationMs: result.Response.DurationMs,
		RawReq:     rawReq,
		RawResp:    rawResp,
	})
}

// ImportUsers fetches all users from the SP's SCIM API and adds them to the identity store.
func (c *Client) ImportUsers(store storage.UserStore) (int, error) {
	startIndex := 1
	count := 100
	total := 0

	for {
		path := fmt.Sprintf("/Users?startIndex=%d&count=%d", startIndex, count)
		result := c.Do(SCIMRequest{Method: "GET", Path: path})
		if result.Response.Status != 200 {
			return total, fmt.Errorf("SCIM list users failed: %s", result.Response.StatusText)
		}

		var listResp struct {
			TotalResults int               `json:"totalResults"`
			Resources    []json.RawMessage `json:"Resources"`
		}
		if err := json.Unmarshal([]byte(result.Response.Body), &listResp); err != nil {
			return total, fmt.Errorf("parse SCIM response: %w", err)
		}

		for _, raw := range listResp.Resources {
			user := scimResourceToUser(raw)
			if user != nil {
				_ = store.AddUser(user)
				total++
			}
		}

		if startIndex+count > listResp.TotalResults || len(listResp.Resources) == 0 {
			break
		}
		startIndex += count
	}

	c.Logger.Info("SCIM user import complete", "imported", total)
	return total, nil
}

func scimResourceToUser(raw json.RawMessage) *storage.User {
	var res map[string]interface{}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil
	}

	user := &storage.User{
		ID:       stringVal(res, "id"),
		Username: stringVal(res, "userName"),
		Password: "scim-imported",
	}
	if user.ID == "" || user.Username == "" {
		return nil
	}

	if name, ok := res["name"].(map[string]interface{}); ok {
		user.FirstName = stringVal(name, "givenName")
		user.LastName = stringVal(name, "familyName")
	}

	if emails, ok := res["emails"].([]interface{}); ok && len(emails) > 0 {
		if em, ok := emails[0].(map[string]interface{}); ok {
			user.Email = stringVal(em, "value")
		}
	}

	if active, ok := res["active"].(bool); ok {
		user.IsAdmin = active
	}

	return user
}

func stringVal(m map[string]interface{}, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}
