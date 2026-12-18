package extmcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gaterook/grai/internal/vault"
)

type httpTransport struct {
	cfg     Config
	secrets SecretResolver
	client  *http.Client
	nextID  atomic.Int64

	mu              sync.RWMutex
	sessionID       string
	protocolVersion string
	closed          bool
	// sessionLost is set when the server answers 404 for the session: it restarted or
	// ended the session, and only a new initialize starts another.
	sessionLost bool
}

func (t *httpTransport) Alive() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return !t.closed && !t.sessionLost
}

func newHTTPTransport(cfg Config, secrets SecretResolver) *httpTransport {
	client := &http.Client{Timeout: cfg.callTimeout()}
	if cfg.HTTPClient != nil {
		copied := *cfg.HTTPClient
		client = &copied
	}
	// Streamable HTTP needs no redirects, and following one would carry the secret headers,
	// the session and the request body to wherever the server points.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &httpTransport{
		cfg:     cfg,
		secrets: secrets,
		client:  client,
	}
}

func (t *httpTransport) SetProtocolVersion(version string) {
	t.mu.Lock()
	t.protocolVersion = version
	t.mu.Unlock()
}

func (t *httpTransport) SessionID() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.sessionID
}

func (t *httpTransport) Request(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id := t.nextID.Add(1)
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		rawParams = b
	}
	msg := rpcMessage{
		JSONRPC: "2.0",
		ID:      &id,
		Method:  method,
		Params:  rawParams,
	}
	return t.post(ctx, msg, &id)
}

func (t *httpTransport) Notify(ctx context.Context, method string, params any) error {
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		rawParams = b
	}
	msg := rpcMessage{
		JSONRPC: "2.0",
		Method:  method,
		Params:  rawParams,
	}
	_, err := t.post(ctx, msg, nil)
	return err
}

func (t *httpTransport) post(ctx context.Context, msg rpcMessage, expectedID *int64) (json.RawMessage, error) {
	t.mu.RLock()
	closed := t.closed
	sid := t.sessionID
	protoVer := t.protocolVersion
	t.mu.RUnlock()
	if closed {
		return nil, ErrTransportClosed
	}

	payload, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.cfg.URL, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("extmcp: build http request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if protoVer != "" && msg.Method != "initialize" {
		req.Header.Set("MCP-Protocol-Version", protoVer)
	}
	if sid != "" && msg.Method != "initialize" {
		req.Header.Set("Mcp-Session-Id", sid)
	}

	if err := t.applyHeaders(ctx, req); err != nil {
		return nil, err
	}

	resp, err := t.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("extmcp: http post %s: %w", msg.Method, err)
	}
	defer resp.Body.Close()

	if assigned := strings.TrimSpace(resp.Header.Get("Mcp-Session-Id")); assigned != "" {
		if msg.Method == "initialize" || sid == "" {
			t.mu.Lock()
			t.sessionID = assigned
			t.mu.Unlock()
		}
	}

	if resp.StatusCode == http.StatusNotFound && sid != "" && msg.Method != "initialize" {
		t.mu.Lock()
		t.sessionID = ""
		t.sessionLost = true
		t.mu.Unlock()
		return nil, fmt.Errorf("%w: server returned 404 for session", ErrSessionExpired)
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))

	// HTTP 4xx carrying a JSON-RPC error payload is surfaced directly as RPCError.
	if resp.StatusCode >= 400 && resp.StatusCode < 500 && strings.Contains(ct, "application/json") {
		body, rerr := readBoundedBody(resp.Body, maxHTTPBodyBytes)
		if rerr == nil {
			if res, rpcErr, found := extractRPCResponse(body, expectedID); found {
				if rpcErr != nil {
					return nil, rpcErr
				}
				return res, nil
			}
		}
		return nil, fmt.Errorf("extmcp: upstream HTTP %d: %s", resp.StatusCode, truncateSnippet(string(body), 300))
	}

	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
		if expectedID == nil {
			return nil, nil
		}
		return nil, fmt.Errorf("extmcp: unexpected HTTP %d without response body for %s", resp.StatusCode, msg.Method)
	}

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("extmcp: the server answered HTTP %d, a redirect; GRAI does not follow redirects to MCP servers: use the address it redirects to", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := readBoundedBody(resp.Body, 4096)
		return nil, fmt.Errorf("extmcp: upstream HTTP %d: %s", resp.StatusCode, truncateSnippet(string(body), 300))
	}

	// Notification without expected response.
	if expectedID == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		return nil, nil
	}

	if strings.HasPrefix(ct, "text/event-stream") {
		return readSSEResponse(resp.Body, *expectedID)
	}

	body, err := readBoundedBody(resp.Body, maxHTTPBodyBytes)
	if err != nil {
		return nil, err
	}
	res, rpcErr, found := extractRPCResponse(body, expectedID)
	if !found {
		return nil, fmt.Errorf("extmcp: missing JSON-RPC response for id %d", *expectedID)
	}
	if rpcErr != nil {
		return nil, rpcErr
	}
	return res, nil
}

func (t *httpTransport) applyHeaders(ctx context.Context, req *http.Request) error {
	for k, v := range t.cfg.Headers {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}

	hasSecretHeaders := len(t.cfg.SecretHeaders) > 0 || strings.TrimSpace(t.cfg.AuthHeader) != "" || strings.TrimSpace(t.cfg.BearerToken) != ""
	if !hasSecretHeaders {
		return nil
	}
	if t.secrets == nil {
		return fmt.Errorf("%w: secret HTTP auth/headers configured without SecretResolver", ErrInvalidConfig)
	}

	if len(t.cfg.SecretHeaders) > 0 {
		names := make([]string, 0, len(t.cfg.SecretHeaders))
		for k := range t.cfg.SecretHeaders {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, hdr := range names {
			raw, err := t.secrets.ResolveSecret(ctx, t.cfg.SecretHeaders[hdr])
			if err != nil {
				return fmt.Errorf("extmcp: resolve secret header %q: %w", hdr, err)
			}
			req.Header.Set(hdr, strings.TrimSpace(string(raw)))
			vault.ZeroBytes(raw)
		}
	}

	if field := strings.TrimSpace(t.cfg.AuthHeader); field != "" {
		raw, err := t.secrets.ResolveSecret(ctx, field)
		if err != nil {
			return fmt.Errorf("extmcp: resolve authHeader secret: %w", err)
		}
		req.Header.Set("Authorization", strings.TrimSpace(string(raw)))
		vault.ZeroBytes(raw)
	} else if field := strings.TrimSpace(t.cfg.BearerToken); field != "" {
		raw, err := t.secrets.ResolveSecret(ctx, field)
		if err != nil {
			return fmt.Errorf("extmcp: resolve bearerToken secret: %w", err)
		}
		tok := strings.TrimSpace(string(raw))
		vault.ZeroBytes(raw)
		if tok != "" {
			if strings.HasPrefix(strings.ToLower(tok), "bearer ") {
				req.Header.Set("Authorization", tok)
			} else {
				req.Header.Set("Authorization", "Bearer "+tok)
			}
		}
	}
	return nil
}

// Close sends a best-effort HTTP DELETE with Mcp-Session-Id to terminate the remote session.
func (t *httpTransport) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	sid := t.sessionID
	t.sessionID = ""
	t.mu.Unlock()

	if sid == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, t.cfg.URL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Mcp-Session-Id", sid)
	_ = t.applyHeaders(ctx, req)
	resp, err := t.client.Do(req)
	if err == nil && resp != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}
	return nil
}

func readBoundedBody(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("extmcp: HTTP response exceeds %d bytes", limit)
	}
	return b, nil
}

func readSSEResponse(body io.Reader, expectedID int64) (json.RawMessage, error) {
	limited := io.LimitReader(body, maxHTTPBodyBytes)
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 16*1024), 4*1024*1024)

	var dataLines []string
	dispatch := func() (json.RawMessage, *RPCError, bool) {
		if len(dataLines) == 0 {
			return nil, nil, false
		}
		payload := []byte(strings.Join(dataLines, "\n"))
		dataLines = dataLines[:0]
		return extractRPCResponse(payload, &expectedID)
	}

	for scanner.Scan() {
		line := scanner.Text()
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			if res, rpcErr, found := dispatch(); found {
				if rpcErr != nil {
					return nil, rpcErr
				}
				return res, nil
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue // SSE comment
		}
		if strings.HasPrefix(line, "data:") {
			val := strings.TrimPrefix(line, "data:")
			val = strings.TrimPrefix(val, " ")
			dataLines = append(dataLines, val)
		}
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("extmcp: read SSE stream: %w", err)
	}
	// Flush final event if stream closed without trailing blank line.
	if res, rpcErr, found := dispatch(); found {
		if rpcErr != nil {
			return nil, rpcErr
		}
		return res, nil
	}
	return nil, fmt.Errorf("extmcp: SSE stream ended before response for id %d", expectedID)
}

func extractRPCResponse(raw []byte, expectedID *int64) (json.RawMessage, *RPCError, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil, false
	}
	var msgs []rpcMessage
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &msgs); err != nil {
			return nil, nil, false
		}
	} else if trimmed[0] == '{' {
		var single rpcMessage
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return nil, nil, false
		}
		msgs = []rpcMessage{single}
	} else {
		return nil, nil, false
	}

	for _, m := range msgs {
		if m.Method != "" {
			continue // server notification / progress message
		}
		if expectedID != nil && m.ID != nil && *m.ID == *expectedID {
			if m.Error != nil {
				return nil, m.Error, true
			}
			return append(json.RawMessage(nil), m.Result...), nil, true
		}
	}
	// Fallback: error response with null/missing ID (e.g. HTTP 400 parse/version error).
	for _, m := range msgs {
		if m.Error != nil {
			return nil, m.Error, true
		}
	}
	return nil, nil, false
}

func truncateSnippet(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
