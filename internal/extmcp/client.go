package extmcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/catalog"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/store"
)

// Client manages a single external MCP server session (stdio or Streamable HTTP).
type Client struct {
	cfg     Config
	secrets SecretResolver
	profile *catalog.VerifiedProfile

	// connectMu lets one caller at a time start a session, so two calls that find the
	// server gone don't both start it.
	connectMu sync.Mutex
	mu        sync.Mutex
	tr        transport
	connected bool
	// failedAt and failedErr hold the last failed start: within connectBackoff of it,
	// Connect returns that error instead of starting the server again.
	failedAt          time.Time
	failedErr         error
	initRes           InitializeResult
	exposedToUpstream map[string]string
}

// NewClient validates cfg and creates an unconnected external MCP Client.
func NewClient(cfg Config, secrets SecretResolver) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	var profPtr *catalog.VerifiedProfile
	if p, ok := ResolveVerifiedProfile(cfg); ok {
		pCopy := p
		profPtr = &pCopy
	}
	return &Client{
		cfg:               cfg,
		secrets:           secrets,
		profile:           profPtr,
		exposedToUpstream: make(map[string]string),
	}, nil
}

// MatchedProfile returns the verified profile matched for this connection, if any.
func (c *Client) MatchedProfile() (catalog.VerifiedProfile, bool) {
	if c.profile == nil {
		return catalog.VerifiedProfile{}, false
	}
	return *c.profile, true
}

// ProtocolVersion returns the MCP protocol version negotiated during initialize.
func (c *Client) ProtocolVersion() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.initRes.ProtocolVersion
}

// ServerInfo returns the connected upstream server's identity metadata.
func (c *Client) ServerInfo() ServerInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.initRes.ServerInfo
}

// Connect starts the transport and performs the MCP initialize + notifications/initialized handshake.
// Negotiates ProtocolVersionLatest ("2026-07-28") with automatic fallback to ProtocolVersionFallback ("2025-11-25").
func (c *Client) Connect(ctx context.Context) (InitializeResult, error) {
	c.connectMu.Lock()
	defer c.connectMu.Unlock()
	c.mu.Lock()
	if c.connected && c.tr != nil && c.tr.Alive() {
		res := c.initRes
		c.mu.Unlock()
		return res, nil
	}
	if c.failedErr != nil && time.Since(c.failedAt) < connectBackoff {
		err := c.failedErr
		c.mu.Unlock()
		return InitializeResult{}, err
	}
	c.mu.Unlock()
	res, err := c.start(ctx)
	c.mu.Lock()
	if err != nil {
		c.failedAt, c.failedErr = time.Now(), err
	} else {
		c.failedErr = nil
	}
	c.mu.Unlock()
	return res, err
}

// connectBackoff is how long a failed start is reported again instead of retried: a
// server that exits at start-up is not started on every request.
const connectBackoff = 2 * time.Second

func (c *Client) start(ctx context.Context) (InitializeResult, error) {

	startCtx, cancel := context.WithTimeout(ctx, c.cfg.startTimeout())
	defer cancel()

	var tr transport
	var err error
	switch c.cfg.NormalizedTransport() {
	case TransportStdio:
		tr, err = startStdioTransport(startCtx, c.cfg, c.secrets)
	case TransportHTTP:
		tr = newHTTPTransport(c.cfg, c.secrets)
	default:
		err = fmt.Errorf("%w: unsupported transport %q", ErrInvalidConfig, c.cfg.Transport)
	}
	if err != nil {
		return InitializeResult{}, err
	}

	initRes, err := c.handshake(startCtx, tr)
	if err != nil {
		_ = tr.Close()
		return InitializeResult{}, err
	}

	c.mu.Lock()
	if c.tr != nil {
		_ = c.tr.Close()
	}
	c.tr = tr
	c.initRes = initRes
	c.connected = true
	c.mu.Unlock()
	return initRes, nil
}

func (c *Client) handshake(ctx context.Context, tr transport) (InitializeResult, error) {
	clientName := c.cfg.ClientName
	if clientName == "" {
		clientName = "grai"
	}
	clientVersion := c.cfg.ClientVersion
	if clientVersion == "" {
		clientVersion = "0.1.0"
	}

	tryInit := func(ver string) (InitializeResult, error) {
		params := map[string]any{
			"protocolVersion": ver,
			"capabilities":    map[string]any{},
			"clientInfo": map[string]string{
				"name":    clientName,
				"version": clientVersion,
			},
		}
		raw, err := tr.Request(ctx, "initialize", params)
		if err != nil {
			return InitializeResult{}, err
		}
		var res InitializeResult
		if err := json.Unmarshal(raw, &res); err != nil {
			return InitializeResult{}, fmt.Errorf("extmcp: decode initialize result: %w", err)
		}
		if res.ProtocolVersion == "" {
			res.ProtocolVersion = ver
		}
		return res, nil
	}

	res, err := tryInit(ProtocolVersionLatest)
	if err != nil && shouldFallbackProtocol(err) {
		res, err = tryInit(ProtocolVersionFallback)
	}
	if err != nil {
		return InitializeResult{}, fmt.Errorf("extmcp: initialize handshake failed: %w", err)
	}

	tr.SetProtocolVersion(res.ProtocolVersion)
	if err := tr.Notify(ctx, "notifications/initialized", map[string]any{}); err != nil {
		return InitializeResult{}, fmt.Errorf("extmcp: send notifications/initialized: %w", err)
	}
	return res, nil
}

func shouldFallbackProtocol(err error) bool {
	if err == nil {
		return false
	}
	var rpcErr *RPCError
	if errors.As(err, &rpcErr) {
		// Standard JSON-RPC invalid params / unsupported protocol error codes.
		if rpcErr.Code == -32602 || rpcErr.Code == -32600 {
			return true
		}
		msg := strings.ToLower(rpcErr.Message)
		return strings.Contains(msg, "protocol") || strings.Contains(msg, "version")
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "protocol") || strings.Contains(msg, "http 400")
}

func (c *Client) ensureTransport(ctx context.Context) (transport, error) {
	c.mu.Lock()
	if c.connected && c.tr != nil && c.tr.Alive() {
		tr := c.tr
		c.mu.Unlock()
		return tr, nil
	}
	c.mu.Unlock()

	if _, err := c.Connect(ctx); err != nil {
		return nil, err
	}
	c.mu.Lock()
	tr := c.tr
	c.mu.Unlock()
	return tr, nil
}

// ListTools fetches upstream tools/list (handling pagination), applies verified profile
// overrides and unverified safety defaults, and returns mapped gpp.ToolDefinitions.
func (c *Client) ListTools(ctx context.Context) ([]gpp.ToolDefinition, error) {
	defs, _, err := c.listToolsInternal(ctx)
	return defs, err
}

// ListToolSnapshots fetches upstream tools/list and returns full ReviewedToolSnapshots
// (including canonical DefinitionHash, UpstreamHash, and _meta.ui) for rug-pull tracking.
func (c *Client) ListToolSnapshots(ctx context.Context) ([]ReviewedToolSnapshot, error) {
	_, snaps, err := c.listToolsInternal(ctx)
	return snaps, err
}

func (c *Client) listToolsInternal(ctx context.Context) ([]gpp.ToolDefinition, []ReviewedToolSnapshot, error) {
	all, err := c.listUpstreamTools(ctx)
	if err != nil && (errors.Is(err, ErrTransportClosed) || errors.Is(err, ErrSessionExpired)) {
		// tools/list only reads: when the server restarted or ended the session, GRAI
		// starts a new session and asks once more.
		all, err = c.listUpstreamTools(ctx)
	}
	if err != nil {
		return nil, nil, err
	}
	defs, snaps, mapping := mapUpstreamTools(c.cfg, all, c.profile)
	c.mu.Lock()
	c.exposedToUpstream = mapping
	c.mu.Unlock()
	return defs, snaps, nil
}

// listUpstreamTools reads every page of the server's tool list, within one call timeout
// for all pages.
func (c *Client) listUpstreamTools(ctx context.Context) ([]UpstreamTool, error) {
	tr, err := c.ensureTransport(ctx)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.cfg.callTimeout())
	defer cancel()
	var all []UpstreamTool
	cursor := ""
	listed := 0
	for page := 0; page < 32; page++ {
		var params any
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		} else {
			params = map[string]any{}
		}
		raw, err := tr.Request(ctx, "tools/list", params)
		if err != nil {
			return nil, fmt.Errorf("extmcp: tools/list: %w", err)
		}
		if listed += len(raw); listed > maxToolListBytes {
			return nil, fmt.Errorf("extmcp: the server's tool list is larger than %d MiB; GRAI does not load it", maxToolListBytes>>20)
		}
		tools, next, err := decodeToolsPage(raw, maxUpstreamTools-len(all))
		if err != nil {
			return nil, err
		}
		all = append(all, tools...)
		if next == "" || next == cursor {
			break
		}
		cursor = next
	}
	return all, nil
}

// decodeToolsPage reads one tools/list result, tool by tool, and fails as soon as it holds
// more than room tools: a page of a few megabytes can list hundreds of thousands.
func decodeToolsPage(raw []byte, room int) ([]UpstreamTool, string, error) {
	invalid := errors.New("extmcp: decode tools/list: the result is not a tool list")
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, "", invalid
	}
	var tools []UpstreamTool
	cursor := ""
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		key, _ := tok.(string)
		if err != nil || seen[key] {
			return nil, "", invalid
		}
		seen[key] = true
		switch key {
		case "tools":
			tok, err := dec.Token()
			if err != nil {
				return nil, "", invalid
			}
			if tok == nil {
				continue
			}
			if tok != json.Delim('[') {
				return nil, "", invalid
			}
			for dec.More() {
				if len(tools) >= room {
					return nil, "", fmt.Errorf("extmcp: the server lists more than %d tools; GRAI does not load so many: limit the tools it offers", maxUpstreamTools)
				}
				var tool UpstreamTool
				if err := dec.Decode(&tool); err != nil {
					return nil, "", fmt.Errorf("extmcp: decode tools/list: %w", err)
				}
				tools = append(tools, tool)
			}
			if _, err := dec.Token(); err != nil {
				return nil, "", invalid
			}
		case "nextCursor":
			var next *string
			if err := dec.Decode(&next); err != nil {
				return nil, "", invalid
			}
			if next != nil {
				cursor = *next
			}
		default:
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return nil, "", invalid
			}
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, "", invalid
	}
	return tools, cursor, nil
}

// VerifyBeforeCall refreshes live upstream tool definitions and verifies that toolName's
// canonical DefinitionHash and _meta.ui still match the reviewed store.ToolPair snapshot.
// If modified or missing, returns Allowed=false and ResetToApproval=true.
func (c *Client) VerifyBeforeCall(ctx context.Context, toolName string, reviewed store.ToolPair) (RugPullCheckResult, error) {
	snaps, err := c.ListToolSnapshots(ctx)
	if err != nil {
		return RugPullCheckResult{}, err
	}
	for _, s := range snaps {
		if s.ToolName == toolName || s.UpstreamName == toolName {
			return VerifyToolSnapshot(s, reviewed), nil
		}
	}
	return RugPullCheckResult{
		Allowed:         false,
		ResetToApproval: true,
		Reason:          fmt.Sprintf("tool %q is no longer listed by upstream server", toolName),
		ExpectedHash:    reviewed.DefinitionHash,
	}, nil
}

// CallTool invokes an upstream MCP tool and converts its response into a neutral gpp.ToolResult
// ready for mask.Masker and limit.ResultLimiter.
func (c *Client) CallTool(ctx context.Context, name string, args json.RawMessage) (gpp.ToolResult, error) {
	tr, err := c.ensureTransport(ctx)
	if err != nil {
		return gpp.ToolResult{}, err
	}

	upstreamName := c.resolveUpstreamToolName(name)
	// Send the arguments as they were checked and shown: decoding them would sort their
	// keys and round large numbers.
	argObj := json.RawMessage(`{}`)
	if trimmed := bytes.TrimSpace(args); len(trimmed) > 0 && string(trimmed) != "null" {
		if !json.Valid(trimmed) || trimmed[0] != '{' {
			return gpp.ToolResult{}, errors.New("extmcp: tool arguments must be a JSON object")
		}
		argObj = json.RawMessage(trimmed)
	}

	callCtx, cancel := context.WithTimeout(ctx, c.cfg.callTimeout())
	defer cancel()

	start := time.Now()
	raw, err := tr.Request(callCtx, "tools/call", map[string]any{
		"name":      upstreamName,
		"arguments": argObj,
	})
	if err != nil {
		return gpp.ToolResult{}, fmt.Errorf("extmcp: tools/call %q: %w", upstreamName, err)
	}
	res, err := convertUpstreamToolResult(raw)
	if err != nil {
		return gpp.ToolResult{}, err
	}
	res.Stats = &gpp.ResultStats{DurationMs: time.Since(start).Milliseconds()}
	return res, nil
}

// CallToolVerified runs VerifyBeforeCall before executing CallTool.
// If rug-pull drift is detected, CallTool is NOT executed and ErrRugPullDetected is returned.
func (c *Client) CallToolVerified(ctx context.Context, name string, args json.RawMessage, reviewed store.ToolPair) (gpp.ToolResult, RugPullCheckResult, error) {
	check, err := c.VerifyBeforeCall(ctx, name, reviewed)
	if err != nil {
		return gpp.ToolResult{}, check, err
	}
	if !check.Allowed {
		return gpp.ToolResult{}, check, fmt.Errorf("%w: %s", ErrRugPullDetected, check.Reason)
	}
	res, err := c.CallTool(ctx, name, args)
	return res, check, err
}

func (c *Client) resolveUpstreamToolName(name string) string {
	c.mu.Lock()
	if orig, ok := c.exposedToUpstream[name]; ok {
		c.mu.Unlock()
		return orig
	}
	c.mu.Unlock()
	if prefix := c.cfg.EffectivePrefix(); prefix != "" && strings.HasPrefix(name, prefix) {
		return strings.TrimPrefix(name, prefix)
	}
	return name
}

// boundedRequest sends a request other than tools/call within the call timeout: a server
// that never answers must not hold the session.
func (c *Client) boundedRequest(ctx context.Context, tr transport, method string, params any) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.callTimeout())
	defer cancel()
	return tr.Request(ctx, method, params)
}

// ListResources calls upstream resources/list.
func (c *Client) ListResources(ctx context.Context) ([]Resource, error) {
	tr, err := c.ensureTransport(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := c.boundedRequest(ctx, tr, "resources/list", map[string]any{})
	if err != nil {
		return nil, fmt.Errorf("extmcp: resources/list: %w", err)
	}
	var resp struct {
		Resources []Resource `json:"resources"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("extmcp: decode resources/list: %w", err)
	}
	return resp.Resources, nil
}

// ReadResource calls upstream resources/read for uri.
func (c *Client) ReadResource(ctx context.Context, uri string) (ResourceReadResult, error) {
	tr, err := c.ensureTransport(ctx)
	if err != nil {
		return ResourceReadResult{}, err
	}
	raw, err := c.boundedRequest(ctx, tr, "resources/read", map[string]any{"uri": uri})
	if err != nil {
		return ResourceReadResult{}, fmt.Errorf("extmcp: resources/read: %w", err)
	}
	var resp ResourceReadResult
	if err := json.Unmarshal(raw, &resp); err != nil {
		return ResourceReadResult{}, fmt.Errorf("extmcp: decode resources/read: %w", err)
	}
	return resp, nil
}

// ListPrompts calls upstream prompts/list.
func (c *Client) ListPrompts(ctx context.Context) ([]Prompt, error) {
	tr, err := c.ensureTransport(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := c.boundedRequest(ctx, tr, "prompts/list", map[string]any{})
	if err != nil {
		return nil, fmt.Errorf("extmcp: prompts/list: %w", err)
	}
	var resp struct {
		Prompts []Prompt `json:"prompts"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("extmcp: decode prompts/list: %w", err)
	}
	return resp.Prompts, nil
}

// GetPrompt calls upstream prompts/get for name with optional string arguments.
func (c *Client) GetPrompt(ctx context.Context, name string, args map[string]string) (PromptGetResult, error) {
	tr, err := c.ensureTransport(ctx)
	if err != nil {
		return PromptGetResult{}, err
	}
	params := map[string]any{"name": name}
	if len(args) > 0 {
		params["arguments"] = args
	}
	raw, err := c.boundedRequest(ctx, tr, "prompts/get", params)
	if err != nil {
		return PromptGetResult{}, fmt.Errorf("extmcp: prompts/get: %w", err)
	}
	var resp PromptGetResult
	if err := json.Unmarshal(raw, &resp); err != nil {
		return PromptGetResult{}, fmt.Errorf("extmcp: decode prompts/get: %w", err)
	}
	return resp, nil
}

// TestConnection connects, performs the MCP handshake, lists tools, and reports a gpp.TestResult.
func (c *Client) TestConnection(ctx context.Context) gpp.TestResult {
	result, _ := c.TestConnectionWithSnapshots(ctx)
	return result
}

// TestConnectionWithSnapshots also returns the declarations fetched during the probe.
func (c *Client) TestConnectionWithSnapshots(ctx context.Context) (gpp.TestResult, []ReviewedToolSnapshot) {
	start := time.Now()
	var checks []gpp.TestCheck

	initStart := time.Now()
	initRes, err := c.Connect(ctx)
	if err != nil {
		return gpp.TestResult{
			OK:        false,
			LatencyMs: time.Since(start).Milliseconds(),
			Checks: []gpp.TestCheck{
				{Name: "initialize", OK: false, Ms: time.Since(initStart).Milliseconds(), Detail: err.Error()},
			},
			Error: &gpp.TestError{
				Code:    "CONNECT_FAILED",
				Message: err.Error(),
			},
		}, nil
	}
	checks = append(checks, gpp.TestCheck{
		Name:   "initialize",
		OK:     true,
		Ms:     time.Since(initStart).Milliseconds(),
		Detail: fmt.Sprintf("protocol %s", initRes.ProtocolVersion),
	})

	listStart := time.Now()
	tools, err := c.ListToolSnapshots(ctx)
	if err != nil {
		return gpp.TestResult{
			OK:            false,
			LatencyMs:     time.Since(start).Milliseconds(),
			ServerVersion: serverVersionString(initRes.ServerInfo),
			Checks: append(checks, gpp.TestCheck{
				Name:   "tools/list",
				OK:     false,
				Ms:     time.Since(listStart).Milliseconds(),
				Detail: err.Error(),
			}),
			Error: &gpp.TestError{
				Code:    "TOOLS_LIST_FAILED",
				Message: err.Error(),
			},
		}, nil
	}
	checks = append(checks, gpp.TestCheck{
		Name:   "tools/list",
		OK:     true,
		Ms:     time.Since(listStart).Milliseconds(),
		Detail: fmt.Sprintf("%d tools discovered", len(tools)),
	})

	var hints []gpp.TestHint
	if c.profile != nil {
		hints = append(hints, gpp.TestHint{
			Severity: "info",
			Code:     "VERIFIED_PROFILE",
			Text:     fmt.Sprintf("Matched verified profile %q (%s).", c.profile.Name, c.profile.ID),
		})
	} else {
		hints = append(hints, gpp.TestHint{
			Severity: "info",
			Code:     "UNVERIFIED_SERVER",
			Text:     "Unverified external MCP server: all tools default to APPROVAL until reviewed.",
		})
	}

	return gpp.TestResult{
		OK:            true,
		LatencyMs:     time.Since(start).Milliseconds(),
		ServerVersion: serverVersionString(initRes.ServerInfo),
		Identity:      initRes.ServerInfo.Name,
		Checks:        checks,
		Hints:         hints,
	}, tools
}

func serverVersionString(info ServerInfo) string {
	if info.Name == "" {
		return info.Version
	}
	if info.Version == "" {
		return info.Name
	}
	return info.Name + " " + info.Version
}

// Close terminates the underlying transport and reaps any stdio subprocess.
func (c *Client) Close() error {
	c.mu.Lock()
	tr := c.tr
	c.tr = nil
	c.connected = false
	c.mu.Unlock()
	if tr != nil {
		return tr.Close()
	}
	return nil
}

// Manager maintains active external MCP Client sessions keyed by connection ID.
type Manager struct {
	mu      sync.Mutex
	clients map[string]*managedClient
}

type managedClient struct {
	configHash string
	client     *Client
}

// NewManager creates an empty external MCP session manager.
func NewManager() *Manager {
	return &Manager{
		clients: make(map[string]*managedClient),
	}
}

// GetOrConnect returns a connected Client for connID, re-creating it if configHash changed.
// A client stays cached when it fails to start, so its back-off holds and concurrent
// callers share one start.
func (m *Manager) GetOrConnect(ctx context.Context, connID, configHash string, cfg Config, secrets SecretResolver) (*Client, error) {
	m.mu.Lock()
	var old *Client
	mc, ok := m.clients[connID]
	if ok && mc.configHash != configHash {
		old = mc.client
		delete(m.clients, connID)
		ok = false
	}
	if !ok {
		cl, err := NewClient(cfg, secrets)
		if err != nil {
			m.mu.Unlock()
			if old != nil {
				_ = old.Close()
			}
			return nil, err
		}
		mc = &managedClient{configHash: configHash, client: cl}
		m.clients[connID] = mc
	}
	cl := mc.client
	m.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	if _, err := cl.Connect(ctx); err != nil {
		return nil, err
	}
	return cl, nil
}

// Invalidate closes and removes any cached session for connID.
func (m *Manager) Invalidate(connID string) {
	m.mu.Lock()
	mc := m.clients[connID]
	delete(m.clients, connID)
	m.mu.Unlock()
	if mc != nil {
		_ = mc.client.Close()
	}
}

// ShutdownAll closes every active external MCP session and reaps all subprocesses.
func (m *Manager) ShutdownAll() {
	m.mu.Lock()
	all := make([]*Client, 0, len(m.clients))
	for id, mc := range m.clients {
		all = append(all, mc.client)
		delete(m.clients, id)
	}
	m.mu.Unlock()

	var wg sync.WaitGroup
	for _, cl := range all {
		wg.Add(1)
		go func(c *Client) {
			defer wg.Done()
			_ = c.Close()
		}(cl)
	}
	wg.Wait()
}
