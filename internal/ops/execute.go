package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/approval"
	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/extmcp"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/limit"
	"github.com/gaterook/grai/internal/mask"
	"github.com/gaterook/grai/internal/policy"
	"github.com/gaterook/grai/internal/store"
)

// taintWithFingerprints mirrors every secret into BOTH per-call mask.Taint AND (for committed
// connections, excluding non-secret config identifiers) process-wide SecretFingerprints.
type taintWithFingerprints struct {
	taint        *mask.Taint
	fp           *mask.SecretFingerprints
	nonSecretIDs map[string]struct{}
}

func newCallTaint() *taintWithFingerprints {
	return &taintWithFingerprints{
		taint: mask.NewTaint(),
		fp:    mask.ProcessFingerprints(),
	}
}

func newDraftCallTaint() *taintWithFingerprints {
	return &taintWithFingerprints{
		taint: mask.NewTaint(),
	}
}

func newConnectionCallTaint(connName, connType string, configJSON json.RawMessage) *taintWithFingerprints {
	return &taintWithFingerprints{
		taint:        mask.NewTaint(),
		fp:           mask.ProcessFingerprints(),
		nonSecretIDs: extractNonSecretIdentifiers(connName, connType, configJSON),
	}
}

func (t *taintWithFingerprints) Add(value string) {
	t.taint.Add(value)
	if t.fp != nil && !isNonSecretConfigIdentifier(value, t.nonSecretIDs) {
		t.fp.LearnValue(value)
	}
}

func (t *taintWithFingerprints) AddBytes(value []byte) {
	t.taint.AddBytes(value)
	if t.fp != nil {
		t.fp.LearnBytes(value)
	}
}

func (t *taintWithFingerprints) AddLogin(username, password string) {
	t.taint.AddLogin(username, password)
	if t.fp != nil && !isNonSecretConfigIdentifier(password, t.nonSecretIDs) {
		t.fp.LearnLogin(username, password)
	}
}

func (t *taintWithFingerprints) Clear() {
	t.taint.Clear()
}

// ── Connector Test & Extension Dispatch ─────────────────────────────────────────────────────────

func (e *Engine) runConnectorTest(ctx context.Context, connCfg gpp.ConnectionConfig, provider gpp.SecretProvider, isDraft bool) (gpp.TestResult, error) {
	if connCfg.Type == "mcp-server" {
		var callTaint *taintWithFingerprints
		if isDraft {
			callTaint = newDraftCallTaint()
		} else {
			callTaint = newConnectionCallTaint(connCfg.Name, connCfg.Type, connCfg.Config)
		}
		defer callTaint.Clear()

		cfg, err := parseExtMCPConfig(connCfg.Name, connCfg.Config, connCfg.SecretFields)
		if err != nil {
			return gpp.TestResult{OK: false, Error: &gpp.TestError{Code: "INVALID_CONFIG", Message: e.masker.Text(err.Error(), callTaint.taint, mask.SecretsOnly).Text}}, nil
		}
		secRes := extmcp.SecretResolverFunc(func(ctx context.Context, field string) ([]byte, error) {
			s, err := provider.GetSecret(ctx, connCfg.ID, normalizePointer(field))
			if err != nil {
				return nil, err
			}
			callTaint.AddBytes(s.Text)
			if !isDraft {
				learnConnectionSecret(connCfg.Name, connCfg.Type, connCfg.Config, s.Text)
			}
			return s.Text, nil
		})
		cl, err := extmcp.NewClient(cfg, secRes)
		if err != nil {
			return gpp.TestResult{OK: false, Error: &gpp.TestError{Code: "INVALID_CONFIG", Message: e.masker.Text(err.Error(), callTaint.taint, mask.SecretsOnly).Text}}, nil
		}
		defer cl.Close()
		var res gpp.TestResult
		if isDraft {
			res = cl.TestConnection(ctx)
		} else {
			res = e.testSavedMCP(ctx, cl, connCfg.ID, connCfg.Version)
		}
		if res.Error != nil {
			res.Error.Message = e.masker.Text(res.Error.Message, callTaint.taint, mask.SecretsOnly).Text
			res.Error.Technical = e.masker.Text(res.Error.Technical, callTaint.taint, mask.SecretsOnly).Text
		}
		return res, nil
	}

	mod, hp, err := e.getConnectorHost(ctx, connCfg.Type, localDBWriteDirs(connCfg, e.homeDir)...)
	if err != nil {
		return gpp.TestResult{OK: false, Error: &gpp.TestError{Code: "RUNTIME_UNAVAILABLE", Message: err.Error()}}, nil
	}

	var callTaint *taintWithFingerprints
	if isDraft {
		callTaint = newDraftCallTaint()
	} else {
		callTaint = newConnectionCallTaint(connCfg.Name, connCfg.Type, connCfg.Config)
	}
	defer callTaint.Clear()

	allowedFields := mergeFieldLists(connCfg.SecretFields, mod.SecretPointers)
	callID, _ := randomPrefixedID("test_")
	permit, err := e.hosts.Registry().Open(
		hp.Instance, mod.Generation, connCfg.ID, callID, allowedFields,
		provider, e.vault, callTaint, e.callServices(callTaint, "test", connCfg.Config), true,
	)
	if err != nil {
		return gpp.TestResult{}, err
	}
	defer permit.Close()

	hashed, _ := connCfg.WithComputedHash()
	lim := policy.LimitsFrom(policy.DefaultSchemas().DefaultsFor(connCfg.Env), connCfg.Env, policy.DefaultSchemas().SectionOf(connCfg.Type))
	res, err := hp.Test(ctx, gpp.TestParams{
		Generation: mod.Generation,
		CallID:     callID,
		CallToken:  permit.Token(),
		Connection: hashed,
		TimeoutMs:  15000,
		Limits:     lim,
		Egress:     e.egressGrantFor(connCfg),
	})
	if err != nil {
		return gpp.TestResult{
			OK:    false,
			Error: &gpp.TestError{Code: "TEST_ERROR", Message: e.masker.Text(err.Error(), callTaint.taint, mask.SecretsOnly).Text},
		}, nil
	}
	if res.Error != nil {
		res.Error.Message = e.masker.Text(res.Error.Message, callTaint.taint, mask.SecretsOnly).Text
		res.Error.Technical = e.masker.Text(res.Error.Technical, callTaint.taint, mask.SecretsOnly).Text
	}
	if len(res.MetadataUpdate) > 0 {
		data, outcome, err := e.masker.TreeJSON(res.MetadataUpdate, callTaint.taint, mask.SecretsOnly)
		if err != nil || outcome.Masked() {
			// Never turn redacted names into new service or resource bindings.
			data = nil
		}
		res.MetadataUpdate = data
	}
	return res, nil
}

const (
	healthCheckTimeout     = 8 * time.Second
	healthHostStartTimeout = 20 * time.Second
	healthCheckConcurrency = 4
)

func normalizeHealthState(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "healthy", "ok", "up":
		return "healthy"
	case "degraded", "slow", "warn", "warning":
		return "degraded"
	case "unhealthy", "unreachable", "down", "error", "failed":
		return "unhealthy"
	case "disabled":
		return "disabled"
	default:
		return "unknown"
	}
}

func isHealthUnsupportedErr(err error) bool {
	if err == nil {
		return false
	}
	var rpcErr *gpp.RPCError
	if errors.As(err, &rpcErr) && rpcErr.Code == gpp.ErrCodeMethodNotFound {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "method not found") ||
		strings.Contains(lower, "not supported") ||
		strings.Contains(lower, "unsupported")
}

func (e *Engine) healthFromTestResult(res gpp.TestResult, taint *mask.Taint) ConnectionHealth {
	now := e.store.Now().UTC()
	if res.OK {
		return ConnectionHealth{
			State:         "healthy",
			LatencyMs:     res.LatencyMs,
			ServerVersion: strings.TrimSpace(res.ServerVersion),
			CheckedAt:     now,
		}
	}
	msg := "connection check failed"
	if res.NeedsConfirmation != nil {
		tk := parseAutoTrustedHostKey(res.NeedsConfirmation)
		if strings.TrimSpace(res.NeedsConfirmation.Text) != "" {
			msg = "Host key confirmation required: " + strings.TrimSpace(res.NeedsConfirmation.Text)
		} else {
			msg = "Host key confirmation required"
		}
		if tk.Fingerprint != "" && !strings.Contains(msg, tk.Fingerprint) {
			msg += " (" + tk.Fingerprint + ")"
		}
	} else if res.Error != nil && strings.TrimSpace(res.Error.Message) != "" {
		msg = res.Error.Message
	}
	msg = strings.TrimSpace(e.masker.Text(msg, taint, mask.SecretsOnly).Text)
	return ConnectionHealth{
		State:         "unhealthy",
		LatencyMs:     res.LatencyMs,
		ServerVersion: strings.TrimSpace(res.ServerVersion),
		Message:       msg,
		CheckedAt:     now,
	}
}

// CheckConnectionHealth probes a single connection (disabled, mcp-server, or JVM GPP connector/health
// with transparent fallback to connector/test), masks all messages/errors, caches the result, and returns it.
func (e *Engine) CheckConnectionHealth(ctx context.Context, idOrName string) (ConnectionHealth, error) {
	conn, err := e.resolveConnection(ctx, idOrName)
	if err != nil {
		return ConnectionHealth{}, err
	}
	if !conn.Enabled {
		h := ConnectionHealth{
			State:     "disabled",
			CheckedAt: e.store.Now().UTC(),
		}
		e.setConnectionHealth(conn.ID, h)
		return h, nil
	}

	fields, _ := e.store.ListSecretFields(ctx, conn.ID)
	callTaint := newConnectionCallTaint(conn.Name, conn.Type, conn.ConfigJSON)
	defer callTaint.Clear()
	maskMsg := func(s string) string {
		s = strings.TrimSpace(s)
		if s == "" {
			return ""
		}
		return strings.TrimSpace(e.masker.Text(s, callTaint.taint, mask.SecretsOnly).Text)
	}

	if conn.Type == "mcp-server" {
		hctx, cancel := context.WithTimeout(ctx, healthCheckTimeout)
		defer cancel()

		cfg, err := parseExtMCPConfig(conn.Name, conn.ConfigJSON, fields)
		if err != nil {
			h := ConnectionHealth{
				State:     "unhealthy",
				Message:   maskMsg(err.Error()),
				CheckedAt: e.store.Now().UTC(),
			}
			e.setConnectionHealth(conn.ID, h)
			return h, nil
		}
		provider := &connSecretProvider{store: e.store, connID: conn.ID}
		secRes := extmcp.SecretResolverFunc(func(ctx context.Context, field string) ([]byte, error) {
			s, err := provider.GetSecret(ctx, conn.ID, normalizePointer(field))
			if err != nil {
				return nil, err
			}
			callTaint.AddBytes(s.Text)
			learnConnectionSecret(conn.Name, conn.Type, conn.ConfigJSON, s.Text)
			return s.Text, nil
		})
		cl, err := extmcp.NewClient(cfg, secRes)
		if err != nil {
			h := ConnectionHealth{
				State:     "unhealthy",
				Message:   maskMsg(err.Error()),
				CheckedAt: e.store.Now().UTC(),
			}
			e.setConnectionHealth(conn.ID, h)
			return h, nil
		}
		defer cl.Close()
		tr := e.testSavedMCP(hctx, cl, conn.ID, conn.ConfigVersion)
		h := e.healthFromTestResult(tr, callTaint.taint)
		e.setConnectionHealth(conn.ID, h)
		return h, nil
	}

	// If the connection uses an unpinned SSH host/tunnel and TOFU auto-trust is enabled,
	// run TestConnection first so TOFU pins the host key cleanly before probing health!
	if hasUnpinnedSSHHost(conn.Type, conn.ConfigJSON) {
		var cfgMap map[string]any
		_ = json.Unmarshal(conn.ConfigJSON, &cfgMap)
		if autoTrustHostKeyEnabled(cfgMap) {
			tCtx, cancelT := context.WithTimeout(ctx, healthHostStartTimeout)
			tr, terr := e.TestConnection(tCtx, conn.ID)
			cancelT()
			if terr == nil {
				h := e.healthFromTestResult(tr, callTaint.taint)
				e.setConnectionHealth(conn.ID, h)
				return h, nil
			}
		}
	}

	connCfg, _ := gpp.ConnectionConfig{
		ID:           conn.ID,
		Name:         conn.Name,
		Type:         conn.Type,
		Env:          gpp.ParseEnv(conn.Env),
		Version:      conn.ConfigVersion,
		Config:       conn.ConfigJSON,
		Metadata:     conn.MetadataJSON,
		SecretFields: fields,
	}.WithComputedHash()

	startCtx, startCancel := context.WithTimeout(ctx, healthHostStartTimeout)
	mod, hp, err := e.getConnectorHost(startCtx, conn.Type, localDBWriteDirs(connCfg, e.homeDir)...)
	startCancel()
	if err != nil {
		h := ConnectionHealth{
			State:     "unhealthy",
			Message:   maskMsg(err.Error()),
			CheckedAt: e.store.Now().UTC(),
		}
		e.setConnectionHealth(conn.ID, h)
		return h, nil
	}

	callID, _ := randomPrefixedID("hlth_")
	permit, err := e.hosts.Registry().Open(
		hp.Instance, mod.Generation, conn.ID, callID, mergeFieldLists(fields, mod.SecretPointers),
		&connSecretProvider{store: e.store, connID: conn.ID}, e.vault, callTaint, e.callServices(callTaint, "health", connCfg.Config), true,
	)
	if err != nil {
		h := ConnectionHealth{
			State:     "unhealthy",
			Message:   maskMsg(err.Error()),
			CheckedAt: e.store.Now().UTC(),
		}
		e.setConnectionHealth(conn.ID, h)
		return h, nil
	}
	defer permit.Close()

	lim := policy.LimitsFrom(policy.DefaultSchemas().DefaultsFor(connCfg.Env), connCfg.Env, policy.DefaultSchemas().SectionOf(connCfg.Type))
	params := gpp.TestParams{
		Generation: mod.Generation,
		CallID:     callID,
		CallToken:  permit.Token(),
		Connection: connCfg,
		TimeoutMs:  int64(healthCheckTimeout / time.Millisecond),
		Limits:     lim,
		Egress:     e.egressGrantFor(connCfg),
	}

	healthCtx, cancelHealth := context.WithTimeout(ctx, healthCheckTimeout)
	start := time.Now()
	hr, err := hp.Health(healthCtx, params)
	elapsedMs := time.Since(start).Milliseconds()
	cancelHealth()

	var result ConnectionHealth
	if err != nil && isHealthUnsupportedErr(err) {
		fbCtx, cancelFB := context.WithTimeout(ctx, healthCheckTimeout)
		tr, terr := hp.Test(fbCtx, params)
		cancelFB()
		if terr != nil {
			result = ConnectionHealth{
				State:     "unhealthy",
				LatencyMs: time.Since(start).Milliseconds(),
				Message:   maskMsg(terr.Error()),
				CheckedAt: e.store.Now().UTC(),
			}
		} else {
			result = e.healthFromTestResult(tr, callTaint.taint)
		}
	} else if err != nil {
		result = ConnectionHealth{
			State:     "unhealthy",
			LatencyMs: elapsedMs,
			Message:   maskMsg(err.Error()),
			CheckedAt: e.store.Now().UTC(),
		}
	} else {
		state := normalizeHealthState(hr.State)
		lat := hr.LatencyMs
		if lat < 0 {
			lat = elapsedMs
		}
		result = ConnectionHealth{
			State:     state,
			LatencyMs: lat,
			Message:   maskMsg(hr.Message),
			CheckedAt: e.store.Now().UTC(),
		}
		if prev, ok := e.getConnectionHealth(conn.ID); ok && prev.ServerVersion != "" && result.ServerVersion == "" && (state == "healthy" || state == "degraded") {
			result.ServerVersion = prev.ServerVersion
		}
	}

	e.setConnectionHealth(conn.ID, result)
	return result, nil
}

// CheckAllConnectionsHealth checks all configured connections concurrently with bounded
// concurrency so one slow or unreachable host never blocks the others.
func (e *Engine) CheckAllConnectionsHealth(ctx context.Context) map[string]ConnectionHealth {
	return e.checkConnectionsHealth(ctx, false)
}

// CheckActiveConnectionsHealth refreshes the console without starting idle
// managed connectors. A manual check must still reach every enabled connection.
func (e *Engine) CheckActiveConnectionsHealth(ctx context.Context) map[string]ConnectionHealth {
	return e.checkConnectionsHealth(ctx, true)
}

func (e *Engine) checkConnectionsHealth(ctx context.Context, automatic bool) map[string]ConnectionHealth {
	conns, err := e.store.ListConnections(ctx)
	if err != nil || len(conns) == 0 {
		return map[string]ConnectionHealth{}
	}

	results := make(map[string]ConnectionHealth, len(conns))
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		sem = make(chan struct{}, healthCheckConcurrency)
	)

	for _, c := range conns {
		wg.Add(1)
		go func(conn store.Connection) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			if automatic && conn.Enabled && e.inactivePackage(conn.Type) {
				h, ok := e.getConnectionHealth(conn.ID)
				if !ok {
					h = ConnectionHealth{State: "idle", Message: "Connector starts on first use", CheckedAt: e.store.Now().UTC()}
					e.setConnectionHealth(conn.ID, h)
				}
				mu.Lock()
				results[conn.ID] = h
				mu.Unlock()
				return
			}
			h, herr := e.CheckConnectionHealth(ctx, conn.ID)
			if herr != nil {
				h = ConnectionHealth{
					State:     "unhealthy",
					Message:   strings.TrimSpace(e.masker.Text(herr.Error(), nil, mask.SecretsOnly).Text),
					CheckedAt: e.store.Now().UTC(),
				}
			}
			mu.Lock()
			results[conn.ID] = h
			mu.Unlock()
		}(c)
	}

	wg.Wait()
	return results
}

// HealthCheckConnection runs connector/health on a JVM connection (or extmcp test) and updates the health cache.
func (e *Engine) HealthCheckConnection(ctx context.Context, idOrName string) (gpp.HealthResult, error) {
	h, err := e.CheckConnectionHealth(ctx, idOrName)
	if err != nil {
		return gpp.HealthResult{}, err
	}
	return gpp.HealthResult{
		State:     h.State,
		LatencyMs: h.LatencyMs,
		Message:   h.Message,
	}, nil
}

// BrowseFiles invokes connector/browseFiles on a committed JVM connection.
func (e *Engine) BrowseFiles(ctx context.Context, idOrName, remotePath string) (json.RawMessage, error) {
	if strings.TrimSpace(remotePath) == "" {
		remotePath = "/"
	}
	res, err := e.BrowseRemoteFiles(ctx, HelperRequest{
		Existing: idOrName,
		Path:     remotePath,
	})
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(res)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(b), nil
}

// ListConnectorResources invokes connector/resources on a JVM connection (or resources/list on mcp-server).
func (e *Engine) ListConnectorResources(ctx context.Context, idOrName string) (json.RawMessage, error) {
	conn, err := e.resolveConnection(ctx, idOrName)
	if err != nil {
		return nil, err
	}
	if conn.Type == "mcp-server" {
		fields, _ := e.store.ListSecretFields(ctx, conn.ID)
		cfg, err := parseExtMCPConfig(conn.Name, conn.ConfigJSON, fields)
		if err != nil {
			return nil, err
		}
		cl, err := e.extmcp.GetOrConnect(ctx, conn.ID, fmt.Sprintf("v%d", conn.ConfigVersion), cfg, e.extMCPSecretResolver(conn.ID))
		if err != nil {
			return nil, err
		}
		res, err := cl.ListResources(ctx)
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(res)
		return json.RawMessage(b), nil
	}
	mod, hp, err := e.getConnectorHost(ctx, conn.Type)
	if err != nil {
		return nil, err
	}
	fields, _ := e.store.ListSecretFields(ctx, conn.ID)
	callTaint := newConnectionCallTaint(conn.Name, conn.Type, conn.ConfigJSON)
	defer callTaint.Clear()
	callID, _ := randomPrefixedID("res_")
	permit, err := e.hosts.Registry().Open(
		hp.Instance, mod.Generation, conn.ID, callID, mergeFieldLists(fields, mod.SecretPointers),
		&connSecretProvider{store: e.store, connID: conn.ID}, e.vault, callTaint, e.callServices(callTaint, "resources", conn.ConfigJSON), true,
	)
	if err != nil {
		return nil, err
	}
	defer permit.Close()
	cfg, _ := gpp.ConnectionConfig{
		ID: conn.ID, Name: conn.Name, Type: conn.Type, Env: gpp.ParseEnv(conn.Env),
		Version: conn.ConfigVersion, Config: conn.ConfigJSON, Metadata: conn.MetadataJSON, SecretFields: fields,
	}.WithComputedHash()
	raw, err := hp.Resources(ctx, gpp.TestParams{
		Generation: mod.Generation, CallID: callID, CallToken: permit.Token(),
		Connection: cfg, TimeoutMs: 15000, Egress: e.egressGrantFor(cfg),
	})
	if err != nil {
		return nil, err
	}
	masked, _, err := e.masker.TreeJSON(raw, callTaint.taint, mask.SecretsOnly)
	if err != nil {
		return raw, nil
	}
	return masked, nil
}

// ReadConnectorResource invokes connector/readResource on a JVM connection (or resources/read on mcp-server).
func (e *Engine) ReadConnectorResource(ctx context.Context, idOrName, uri string) (json.RawMessage, error) {
	conn, err := e.resolveConnection(ctx, idOrName)
	if err != nil {
		return nil, err
	}
	if conn.Type == "mcp-server" {
		fields, _ := e.store.ListSecretFields(ctx, conn.ID)
		cfg, err := parseExtMCPConfig(conn.Name, conn.ConfigJSON, fields)
		if err != nil {
			return nil, err
		}
		cl, err := e.extmcp.GetOrConnect(ctx, conn.ID, fmt.Sprintf("v%d", conn.ConfigVersion), cfg, e.extMCPSecretResolver(conn.ID))
		if err != nil {
			return nil, err
		}
		res, err := cl.ReadResource(ctx, uri)
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(res)
		masked, _, err := e.masker.TreeJSON(json.RawMessage(b), nil, mask.SecretsOnly)
		if err != nil {
			return json.RawMessage(b), nil
		}
		return masked, nil
	}
	mod, hp, err := e.getConnectorHost(ctx, conn.Type)
	if err != nil {
		return nil, err
	}
	fields, _ := e.store.ListSecretFields(ctx, conn.ID)
	callTaint := newConnectionCallTaint(conn.Name, conn.Type, conn.ConfigJSON)
	defer callTaint.Clear()
	callID, _ := randomPrefixedID("rres_")
	permit, err := e.hosts.Registry().Open(
		hp.Instance, mod.Generation, conn.ID, callID, mergeFieldLists(fields, mod.SecretPointers),
		&connSecretProvider{store: e.store, connID: conn.ID}, e.vault, callTaint, e.callServices(callTaint, "readResource", conn.ConfigJSON), true,
	)
	if err != nil {
		return nil, err
	}
	defer permit.Close()
	cfg, _ := gpp.ConnectionConfig{
		ID: conn.ID, Name: conn.Name, Type: conn.Type, Env: gpp.ParseEnv(conn.Env),
		Version: conn.ConfigVersion, Config: conn.ConfigJSON, Metadata: conn.MetadataJSON, SecretFields: fields,
	}.WithComputedHash()
	lim := policy.LimitsFrom(policy.DefaultSchemas().DefaultsFor(cfg.Env), cfg.Env, policy.DefaultSchemas().SectionOf(cfg.Type))
	raw, err := hp.ReadResource(ctx, gpp.ReadResourceParams{
		Generation: mod.Generation, CallID: callID, CallToken: permit.Token(), Connection: cfg,
		URI: uri, TimeoutMs: 15000, Limits: lim, Egress: e.egressGrantFor(cfg),
	})
	if err != nil {
		return nil, err
	}
	masked, _, err := e.masker.TreeJSON(raw, callTaint.taint, mask.SecretsOnly)
	if err != nil {
		return raw, nil
	}
	return masked, nil
}

// FetchLiveConnectorTools queries connector/tools directly from a loaded JVM module host.
func (e *Engine) FetchLiveConnectorTools(ctx context.Context, endpointSlug, connType string) ([]gpp.ToolDefinition, error) {
	if endpointSlug == "" {
		endpointSlug = store.DefaultEndpointSlug
	}
	ep, err := e.store.GetEndpointBySlug(ctx, endpointSlug)
	if err != nil {
		return nil, err
	}
	mod, hp, err := e.getConnectorHost(ctx, connType)
	if err != nil {
		return nil, err
	}
	conns, _ := e.store.ListConnections(ctx)
	var viewConns []gpp.ConnectionConfig
	for _, c := range conns {
		if strings.EqualFold(c.Type, connType) {
			fields, _ := e.store.ListSecretFields(ctx, c.ID)
			cfg, _ := gpp.ConnectionConfig{
				ID: c.ID, Name: c.Name, Type: c.Type, Env: gpp.ParseEnv(c.Env),
				Version: c.ConfigVersion, Config: c.ConfigJSON, Metadata: c.MetadataJSON, SecretFields: fields,
			}.WithComputedHash()
			viewConns = append(viewConns, cfg)
		}
	}
	callTaint := newCallTaint()
	defer callTaint.Clear()
	callID, _ := randomPrefixedID("tools_")
	permit, err := e.hosts.Registry().Open(
		hp.Instance, mod.Generation, "", callID, nil, nil, e.vault, callTaint, e.callServices(callTaint, "tools", nil), true,
	)
	if err != nil {
		return nil, err
	}
	defer permit.Close()
	res, err := hp.Tools(ctx, gpp.ToolsParams{
		Generation: mod.Generation,
		CallToken:  permit.Token(),
		Type:       connType,
		Endpoint: gpp.EndpointView{
			Slug: ep.Slug,
			// GPP/1 JVM WireCodec expects dev|stage|prod on EndpointView; each connection carries its own Env.
			Env:         gpp.ParseEnv(ep.Env),
			Connections: viewConns,
		},
	})
	if err != nil {
		return nil, err
	}
	return res.Tools, nil
}

// ── Unified Tool Call Execution & Policy Pipeline ───────────────────────────────────────────────

func (e *Engine) CallTool(ctx context.Context, req ToolCallRequest) (ToolCallResponse, error) {
	epSlug := strings.TrimSpace(req.EndpointSlug)
	if epSlug == "" {
		epSlug = store.DefaultEndpointSlug
	}
	clientName := strings.TrimSpace(req.ClientName)
	if clientName == "" {
		clientName = "mcp-client"
	}

	grant, ep, err := e.EnsureClientGrant(ctx, clientName, epSlug)
	if err != nil {
		return ToolCallResponse{Status: "denied", RuleID: "core.client-grant", Reason: err.Error()}, nil
	}

	conn, err := e.resolveConnection(ctx, req.Connection)
	if err != nil {
		return ToolCallResponse{Status: "error", Reason: err.Error()}, nil
	}
	if !store.VerifyConnection(e.vault, conn) {
		return ToolCallResponse{Status: "denied", RuleID: "core.integrity", Reason: "Connection failed integrity verification."}, nil
	}
	if !conn.Enabled {
		reason := fmt.Sprintf("Connection %q is disabled.", conn.Name)
		callID, _ := randomPrefixedID("call_")
		argsRaw := req.Arguments
		if len(argsRaw) == 0 || string(argsRaw) == "null" {
			argsRaw = json.RawMessage(`{}`)
		}
		maskedArgs, _, _ := e.masker.TreeJSON(argsRaw, nil, mask.SecretsOnly)
		_ = e.store.AppendToolCall(ctx, &audit.ToolCallRow{
			CallID:         callID,
			Phase:          "completed",
			EndpointSlug:   ep.Slug,
			ToolName:       strings.TrimSpace(req.ToolName),
			ToolKey:        strings.TrimSpace(req.ToolName),
			ConnectionName: conn.Name,
			Env:            conn.Env,
			Client:         grant.ID,
			TokenLabel:     grant.ClientName,
			ArgsMaskedJSON: maskedArgs,
			Decision:       "denied",
			RuleID:         "core.connection-disabled",
			ErrorKind:      "POLICY_DENIED",
			ErrorMessage:   reason,
		})
		_, _ = e.store.UpdateAuditHeadAnchor(ctx)
		e.recordToolCallDetail(ctx, toolCallDetailInput{
			CallID:         callID,
			ConnectionType: conn.Type,
			ConnectionEnv:  conn.Env,
			ClientName:     grant.ClientName,
			ToolName:       strings.TrimSpace(req.ToolName),
			ArgsRaw:        argsRaw,
			MaskedArgs:     maskedArgs,
			PolicyReason:   formatPolicyReason("core.connection-disabled", reason, ""),
			ErrorDetail:    reason,
			MaskMode:       mask.SecretsOnly,
		})
		return ToolCallResponse{Status: "denied", RuleID: "core.connection-disabled", Reason: reason}, nil
	}

	toolName := strings.TrimSpace(req.ToolName)
	tp, err := e.store.GetToolPair(ctx, ep.ID, conn.ID, toolName)
	if err != nil {
		return ToolCallResponse{Status: "denied", RuleID: "core.unknown-tool", Reason: fmt.Sprintf("Unknown tool %q on connection %q.", toolName, conn.Name)}, nil
	}
	if !store.VerifyToolPair(e.vault, tp) {
		return ToolCallResponse{Status: "denied", RuleID: "core.integrity", Reason: "Tool configuration failed integrity verification."}, nil
	}

	argsRaw := req.Arguments
	if len(argsRaw) == 0 || string(argsRaw) == "null" {
		argsRaw = json.RawMessage(`{}`)
	}

	// OFF is denied and audited locally by the policy engine. Never refresh a
	// disabled tool from upstream or reset its mode to APPROVAL on a drift.
	if conn.Type == "mcp-server" && gpp.Mode(tp.Mode) != gpp.ModeOff {
		if resp, blocked := e.checkExtMCPRugPull(ctx, ep, conn, &tp, grant.ClientName); blocked {
			if resp.Status == "denied" {
				callID, _ := randomPrefixedID("call_")
				maskedArgs, _, _ := e.masker.TreeJSON(argsRaw, nil, mask.SecretsOnly)
				_ = e.store.AppendToolCall(ctx, &audit.ToolCallRow{
					CallID:         callID,
					Phase:          "completed",
					EndpointSlug:   ep.Slug,
					ToolName:       toolName,
					ToolKey:        toolName,
					ConnectionName: conn.Name,
					Env:            conn.Env,
					Client:         grant.ID,
					TokenLabel:     grant.ClientName,
					ArgsMaskedJSON: maskedArgs,
					Decision:       "denied",
					RuleID:         resp.RuleID,
					ErrorKind:      "POLICY_DENIED",
					ErrorMessage:   resp.Reason,
				})
				_, _ = e.store.UpdateAuditHeadAnchor(ctx)
				e.recordToolCallDetail(ctx, toolCallDetailInput{
					CallID:         callID,
					ConnectionType: conn.Type,
					ConnectionEnv:  conn.Env,
					ClientName:     grant.ClientName,
					ToolName:       toolName,
					ArgsRaw:        argsRaw,
					MaskedArgs:     maskedArgs,
					PolicyReason:   formatPolicyReason(resp.RuleID, resp.Reason, ""),
					ErrorDetail:    resp.Reason,
					MaskMode:       mask.SecretsOnly,
				})
			}
			return resp, nil
		}
	}

	pv, connCfg, mod, err := e.buildPairView(ctx, ep, conn, tp)
	if err != nil {
		return ToolCallResponse{Status: "error", Reason: err.Error()}, nil
	}

	callID, _ := randomPrefixedID("call_")
	var preview gpp.ActionPreview
	var preparedState json.RawMessage
	cls := &gpp.Classification{}
	var dec policy.Decision
	var recheck func() error
	if e.runtime.managed() && mod != nil {
		// Only use the local verdict to deny, never to allow execution. The
		// worker must classify every potentially admissible request.
		dec = e.policy.Decide(pv, connCfg, cls)
		recheck = func() error {
			if err := e.recheckPackageAccess(ctx, grant, ep, conn, tp); err != nil {
				return err
			}
			if current := e.policy.Decide(pv, connCfg, cls); current.Outcome != dec.Outcome {
				return fmt.Errorf("%w: policy changed during connector startup", ErrAccessDenied)
			}
			return nil
		}
	}
	if dec.Outcome != policy.OutcomeDeny && dec.Outcome != policy.OutcomeUnknownTool {
		cls, preview, preparedState, err = e.classifyAndDescribe(ctx, conn, connCfg, pv, mod, grant.ID, callID, toolName, argsRaw, false, recheck)
		if err == nil {
			dec = e.policy.Decide(pv, connCfg, cls)
		}
	}
	if err != nil {
		maskedErr := e.masker.Text(err.Error(), nil, mask.SecretsOnly).Text
		maskedArgs, _, _ := e.masker.TreeJSON(argsRaw, nil, mask.SecretsOnly)
		_ = e.store.AppendToolCall(ctx, &audit.ToolCallRow{
			CallID:         callID,
			Phase:          "completed",
			EndpointSlug:   ep.Slug,
			ToolName:       toolName,
			ToolKey:        toolName,
			ConnectionName: conn.Name,
			Env:            conn.Env,
			Client:         grant.ID,
			TokenLabel:     grant.ClientName,
			ArgsMaskedJSON: maskedArgs,
			Decision:       "denied",
			RuleID:         "core.classify-error",
			ErrorKind:      "CLASSIFY_ERROR",
			ErrorMessage:   maskedErr,
		})
		_, _ = e.store.UpdateAuditHeadAnchor(ctx)
		e.recordToolCallDetail(ctx, toolCallDetailInput{
			CallID:         callID,
			ConnectionType: conn.Type,
			ConnectionEnv:  conn.Env,
			ClientName:     grant.ClientName,
			ToolName:       toolName,
			ArgsRaw:        argsRaw,
			MaskedArgs:     maskedArgs,
			PolicyReason:   formatPolicyReason("core.classify-error", maskedErr, ""),
			ErrorDetail:    maskedErr,
			MaskMode:       mask.SecretsOnly,
		})
		return ToolCallResponse{Status: "denied", RuleID: "core.classify-error", Reason: maskedErr}, nil
	}

	// If caller specifically invoked call_read_tool, refuse mutations cleanly.
	if req.ReadOnlyCall && (cls.Kind == gpp.ClassificationMutation || dec.Outcome == policy.OutcomeApproval) {
		reason := fmt.Sprintf("%s on %s requires approval or changes data; invoke call_tool instead of call_read_tool.", toolName, conn.Name)
		maskedArgs, _, _ := e.masker.TreeJSON(argsRaw, nil, dec.Mask)
		_ = e.store.AppendToolCall(ctx, &audit.ToolCallRow{
			CallID:         callID,
			Phase:          "completed",
			EndpointSlug:   ep.Slug,
			ToolName:       toolName,
			ToolKey:        toolName,
			ConnectionName: conn.Name,
			Env:            conn.Env,
			Client:         grant.ID,
			TokenLabel:     grant.ClientName,
			ArgsMaskedJSON: maskedArgs,
			Classification: string(cls.Kind),
			Decision:       "denied",
			RuleID:         "core.read-tool-only",
			ErrorKind:      "POLICY_DENIED",
			ErrorMessage:   reason,
		})
		_, _ = e.store.UpdateAuditHeadAnchor(ctx)
		e.recordToolCallDetail(ctx, toolCallDetailInput{
			CallID:         callID,
			ConnectionType: conn.Type,
			ConnectionEnv:  conn.Env,
			ClientName:     grant.ClientName,
			ToolName:       toolName,
			ArgsRaw:        argsRaw,
			MaskedArgs:     maskedArgs,
			Preview:        preview,
			PolicyReason:   formatPolicyReason("core.read-tool-only", reason, ""),
			ErrorDetail:    reason,
			MaskMode:       dec.Mask,
		})
		return ToolCallResponse{
			Status: "denied",
			RuleID: "core.read-tool-only",
			Reason: reason,
		}, nil
	}

	switch dec.Outcome {
	case policy.OutcomeUnknownTool, policy.OutcomeDeny:
		maskedArgs, _, _ := e.masker.TreeJSON(argsRaw, nil, dec.Mask)
		_ = e.store.AppendToolCall(ctx, &audit.ToolCallRow{
			CallID:         callID,
			Phase:          "completed",
			EndpointSlug:   ep.Slug,
			ToolName:       toolName,
			ToolKey:        toolName,
			ConnectionName: conn.Name,
			Env:            conn.Env,
			Client:         grant.ID,
			TokenLabel:     grant.ClientName,
			ArgsMaskedJSON: maskedArgs,
			Classification: string(cls.Kind),
			Decision:       "denied",
			RuleID:         dec.RuleID,
			ErrorKind:      "POLICY_DENIED",
			ErrorMessage:   dec.Reason,
		})
		_, _ = e.store.UpdateAuditHeadAnchor(ctx)
		e.recordToolCallDetail(ctx, toolCallDetailInput{
			CallID:         callID,
			ConnectionType: conn.Type,
			ConnectionEnv:  conn.Env,
			ClientName:     grant.ClientName,
			ToolName:       toolName,
			ArgsRaw:        argsRaw,
			MaskedArgs:     maskedArgs,
			Preview:        preview,
			PolicyReason:   formatPolicyReason(dec.RuleID, dec.Reason, dec.Hint),
			ErrorDetail:    dec.Reason,
			MaskMode:       dec.Mask,
		})
		return ToolCallResponse{
			Status: "denied",
			RuleID: dec.RuleID,
			Reason: dec.Reason,
			Hint:   dec.Hint,
		}, nil

	case policy.OutcomeAllow:
		start := time.Now()
		// Explicit bypass authorizes a mutation, but never supplies a human
		// approval ID. Prepare and bind it just as for a reviewed change.
		bypass := dec.RuleID == "core.bypass" && cls.Kind == gpp.ClassificationMutation && e.nativeModule(mod)
		if bypass {
			current, action, state, prepErr := e.classifyAndDescribe(ctx, conn, connCfg, pv, mod, grant.ID, callID, toolName, argsRaw, true, recheck)
			var unchanged noChange
			if errors.As(prepErr, &unchanged) {
				return ToolCallResponse{Status: "ok", RuleID: dec.RuleID, Result: &gpp.ToolResult{Content: []gpp.Content{gpp.TextContent(string(unchanged))}}}, nil
			}
			if prepErr != nil || current == nil || current.Kind != cls.Kind || e.policy.Decide(pv, connCfg, current).RuleID != "core.bypass" {
				return ToolCallResponse{Status: "denied", RuleID: "core.prepare-error", Reason: "Connector rejected bypass preparation."}, nil
			}
			preparedState, err = bindNativeAction(*mod, state, action.Payload)
			if err != nil {
				return ToolCallResponse{Status: "denied", RuleID: "core.prepare-error", Reason: "Unable to bind connector action."}, nil
			}
		}
		res, maskedCnt, err := e.executeConnectorTool(ctx, conn, *connCfg, mod, grant.ID, callID, toolName, argsRaw, bypass, "", preparedState, dec, recheck)
		elapsedMs := time.Since(start).Milliseconds()
		maskedArgs, _, _ := e.masker.TreeJSON(argsRaw, nil, dec.Mask)
		if err != nil {
			maskedErr := e.masker.Text(err.Error(), nil, dec.Mask).Text
			_ = e.store.AppendToolCall(ctx, &audit.ToolCallRow{
				CallID:         callID,
				Phase:          "completed",
				EndpointSlug:   ep.Slug,
				ToolName:       toolName,
				ToolKey:        toolName,
				ConnectionName: conn.Name,
				Env:            conn.Env,
				Client:         grant.ID,
				TokenLabel:     grant.ClientName,
				ArgsMaskedJSON: maskedArgs,
				Classification: string(cls.Kind),
				Decision:       "error",
				RuleID:         dec.RuleID,
				DurationMs:     &elapsedMs,
				ErrorKind:      "EXECUTION_ERROR",
				ErrorMessage:   maskedErr,
			})
			_, _ = e.store.UpdateAuditHeadAnchor(ctx)
			e.recordToolCallDetail(ctx, toolCallDetailInput{
				CallID:         callID,
				ConnectionType: conn.Type,
				ConnectionEnv:  conn.Env,
				ClientName:     grant.ClientName,
				ToolName:       toolName,
				ArgsRaw:        argsRaw,
				MaskedArgs:     maskedArgs,
				Preview:        preview,
				PolicyReason:   dec.RuleID,
				ErrorDetail:    maskedErr,
				MaskMode:       dec.Mask,
			})
			return ToolCallResponse{Status: "error", Reason: maskedErr}, nil
		}

		resBytes := limit.Size(res)
		trunc := res.Truncated
		toolErrText := extractToolErrorText(res)
		errKind := ""
		errMsg := ""
		if res.IsError {
			errKind = "TOOL_ERROR"
			errMsg = compactOneLine(toolErrText, 300)
			if errMsg == "" {
				errMsg = "Connector tool returned an error."
			}
		}
		_ = e.store.AppendToolCall(ctx, &audit.ToolCallRow{
			CallID:         callID,
			Phase:          "completed",
			EndpointSlug:   ep.Slug,
			ToolName:       toolName,
			ToolKey:        toolName,
			ConnectionName: conn.Name,
			Env:            conn.Env,
			Client:         grant.ID,
			TokenLabel:     grant.ClientName,
			ArgsMaskedJSON: maskedArgs,
			Classification: string(cls.Kind),
			Decision:       "allowed",
			RuleID:         dec.RuleID,
			DurationMs:     &elapsedMs,
			ResultBytes:    &resBytes,
			ResultSHA256:   limit.SHA256(res),
			ResultPreview:  limit.Preview(res, 240),
			MaskedCount:    &maskedCnt,
			Truncated:      &trunc,
			ErrorKind:      errKind,
			ErrorMessage:   errMsg,
		})
		_, _ = e.store.UpdateAuditHeadAnchor(ctx)
		e.recordToolCallDetail(ctx, toolCallDetailInput{
			CallID:         callID,
			ConnectionType: conn.Type,
			ConnectionEnv:  conn.Env,
			ClientName:     grant.ClientName,
			ToolName:       toolName,
			ArgsRaw:        argsRaw,
			MaskedArgs:     maskedArgs,
			Preview:        preview,
			Result:         &res,
			PolicyReason:   dec.RuleID,
			ErrorDetail:    toolErrText,
			MaskMode:       dec.Mask,
		})
		return ToolCallResponse{
			Status:      "ok",
			Result:      &res,
			RuleID:      dec.RuleID,
			MaskedCount: maskedCnt,
			Truncated:   res.Truncated,
		}, nil

	case policy.OutcomeApproval:
		// A description is not a prepared action. Native mutations may need a
		// live precondition check even if they have a static preview.
		native := e.nativeModule(mod)
		if preview.Text == "" || native && cls.Kind == gpp.ClassificationMutation && hasCapability(mod.Capabilities, "prepare") {
			_, p2, ps2, perr := e.classifyAndDescribe(ctx, conn, connCfg, pv, mod, grant.ID, callID, toolName, argsRaw, true, recheck)
			var unchanged noChange
			if errors.As(perr, &unchanged) {
				return ToolCallResponse{Status: "ok", RuleID: dec.RuleID, Result: &gpp.ToolResult{Content: []gpp.Content{gpp.TextContent(string(unchanged))}}}, nil
			}
			if perr != nil && recheck != nil {
				return ToolCallResponse{Status: "denied", RuleID: "core.prepare-error", Reason: e.masker.Text(perr.Error(), nil, dec.Mask).Text}, nil
			}
			if perr == nil {
				preview = p2
				preparedState = ps2
			}
		}
		maskedArgs, _, _ := e.masker.TreeJSON(argsRaw, nil, dec.Mask)
		if preview.Text == "" {
			preview = gpp.ActionPreview{
				Kind:     "tool_call",
				Language: "json",
				Text:     string(maskedArgs),
				Target:   conn.Name,
				Summary:  fmt.Sprintf("Run %s on %s (%s)", toolName, conn.Name, strings.ToUpper(conn.Env)),
			}
		}
		preview.Text = e.masker.Text(preview.Text, nil, mask.SecretsOnly).Text
		preview.Summary = e.masker.Text(preview.Summary, nil, mask.SecretsOnly).Text

		if native {
			preparedState, err = bindNativeAction(*mod, preparedState, preview.Payload)
			if err != nil {
				return ToolCallResponse{Status: "denied", RuleID: "core.prepare-error", Reason: "Unable to bind connector action."}, nil
			}
		}
		ticket, err := e.approvals.RequestOrReuse(ctx, approval.NewRequest{
			Kind:          store.ApprovalKindToolCall,
			EndpointID:    ep.ID,
			EndpointSlug:  ep.Slug,
			ClientID:      grant.ID,
			ClientLabel:   grant.ClientName,
			ConnectionID:  conn.ID,
			Connection:    conn.Name,
			ConfigVersion: conn.ConfigVersion,
			Env:           gpp.ParseEnv(conn.Env),
			CallID:        callID,
			ToolName:      toolName,
			ToolKey:       toolName,
			Arguments:     argsRaw,
			Preview:       preview,
			PreparedState: preparedState,
			RuleID:        dec.RuleID,
		})
		if err != nil {
			return ToolCallResponse{Status: "error", Reason: err.Error()}, nil
		}
		_, _ = e.store.UpdateAuditHeadAnchor(ctx)
		policyReason := formatPolicyReason(dec.RuleID, dec.Reason, dec.Hint)
		// Store masked action & args under BOTH callID (received row) and approval ID (resolved/completed rows).
		for _, cid := range []string{callID, ticket.Approval.ID} {
			e.recordToolCallDetail(ctx, toolCallDetailInput{
				CallID:         cid,
				ConnectionType: conn.Type,
				ConnectionEnv:  conn.Env,
				ClientName:     grant.ClientName,
				ToolName:       toolName,
				ArgsRaw:        argsRaw,
				MaskedArgs:     maskedArgs,
				Preview:        preview,
				PolicyReason:   policyReason,
				ApprovalID:     ticket.Approval.ID,
				MaskMode:       dec.Mask,
			})
		}
		card := e.BuildApprovalCard(ctx, ticket.Approval)
		return ToolCallResponse{
			Status:       "pending",
			Approval:     &ticket.Approval,
			ApprovalCard: &card,
			Inspection:   &ticket.Inspection,
			ReviewURL:    card.ReviewURL,
			ApprovalsURL: card.ApprovalsURL,
			PendingCount: card.PendingCount,
			RuleID:       dec.RuleID,
			Reason:       dec.Reason,
			Reused:       ticket.Reused,
		}, nil
	}

	return ToolCallResponse{Status: "denied", Reason: "Unsupported policy decision"}, nil
}

// ── Unified Human Approval Decision (NO PIN/Password) ───────────────────────────────────────────

func (e *Engine) DecideApproval(ctx context.Context, req DecideApprovalRequest) (store.Approval, error) {
	ap, err := e.GetApproval(ctx, req.IDOrHandle)
	if err != nil {
		return store.Approval{}, err
	}

	action := approval.DecisionDeny
	switch strings.ToLower(strings.TrimSpace(req.Decision)) {
	case "approve", "approved", "allow", "yes":
		action = approval.DecisionApprove
	case "decline", "deny", "denied", "reject", "rejected", "no":
		action = approval.DecisionDeny
	default:
		return store.Approval{}, fmt.Errorf("%w: invalid decision %q (want approve or decline)", ErrInvalidInput, req.Decision)
	}

	digestPrefix := strings.TrimPrefix(strings.TrimSpace(req.DigestPrefix), "sha256:")
	via := strings.TrimSpace(req.Via)
	if via == "" {
		via = "app"
	}
	actor := strings.TrimSpace(req.Actor)
	if actor == "" {
		actor = "local-user"
	}

	decided, err := e.approvals.Decide(ctx, approval.DecideRequest{
		ID:           ap.ID,
		Action:       action,
		Via:          via,
		ResolvedBy:   actor,
		Comment:      req.Comment,
		DigestPrefix: digestPrefix,
	})
	if err != nil {
		return store.Approval{}, err
	}
	_, _ = e.store.UpdateAuditHeadAnchor(ctx)
	e.notifyApproval(decided.ID, decided.Handle)

	if action == approval.DecisionDeny {
		if decided.Kind == store.ApprovalKindToolCall {
			declineMsg := fmt.Sprintf("Declined by %s via %s", actor, via)
			if strings.TrimSpace(req.Comment) != "" {
				declineMsg += ": " + strings.TrimSpace(req.Comment)
			}
			connType := ""
			if c, cerr := e.store.GetConnection(ctx, decided.ConnectionID); cerr == nil {
				connType = c.Type
			}
			e.recordToolCallDetail(ctx, toolCallDetailInput{
				CallID:         decided.ID,
				ConnectionType: connType,
				ConnectionEnv:  decided.Env,
				ClientName:     decided.ClientLabel,
				ToolName:       decided.ToolName,
				PolicyReason:   declineMsg,
				ErrorDetail:    declineMsg,
				ApprovalID:     decided.ID,
				MaskMode:       mask.SecretsOnly,
			})
		}
		return decided, nil
	}

	// Execute the approved action synchronously after full live re-verification!
	if decided.Kind == store.ApprovalKindChangeRequest {
		return e.executeApprovedChangeRequest(ctx, decided, actor)
	}
	return e.executeApprovedToolCall(ctx, decided)
}

func (e *Engine) executeApprovedToolCall(ctx context.Context, ap store.Approval) (store.Approval, error) {
	conn, err := e.store.GetConnection(ctx, ap.ConnectionID)
	if err != nil {
		errMsg := "Connection was deleted: " + err.Error()
		e.recordToolCallDetail(ctx, toolCallDetailInput{
			CallID:        ap.ID,
			ConnectionEnv: ap.Env,
			ClientName:    ap.ClientLabel,
			ToolName:      ap.ToolName,
			ErrorDetail:   errMsg,
			ApprovalID:    ap.ID,
			MaskMode:      mask.SecretsOnly,
		})
		failed, _ := e.approvals.Fail(ctx, ap.ID, ap.Version, errMsg, false)
		e.notifyApproval(ap.ID, ap.Handle)
		return failed, nil
	}

	var mod *ModuleInfo
	var configSchema map[string]any
	var toolDef gpp.ToolDefinition
	if conn.Type != "mcp-server" {
		if m, ok := e.runtime.ByType[strings.ToLower(conn.Type)]; ok {
			mc := m
			mod = &mc
			configSchema = mc.ConfigSchema
			toolDef = e.lookupToolDef(conn.Type, ap.ToolName)
		}
	} else {
		toolDef = gpp.ToolDefinition{Name: ap.ToolName, Nature: gpp.NatureMutation}
	}

	options := approval.VerifyOptions{Tool: toolDef, ConfigSchema: configSchema}
	verified, err := e.approvals.VerifyBeforeExecute(ctx, ap.ID, options)
	if err == nil && conn.Type == "mcp-server" {
		// A reviewed declaration may have changed while the approval was pending.
		if refusal, blocked := e.checkExtMCPRugPull(ctx, verified.Endpoint, conn, verified.ToolPair, ap.ClientLabel); blocked {
			err = fmt.Errorf("%w: %s", approval.ErrVerifyRefused, refusal.Reason)
		}
	}
	if err != nil {
		e.recordToolCallDetail(ctx, toolCallDetailInput{
			CallID:         ap.ID,
			ConnectionType: conn.Type,
			ConnectionEnv:  conn.Env,
			ClientName:     ap.ClientLabel,
			ToolName:       ap.ToolName,
			PolicyReason:   err.Error(),
			ErrorDetail:    err.Error(),
			ApprovalID:     ap.ID,
			MaskMode:       mask.SecretsOnly,
		})
		failed, _ := e.approvals.Fail(ctx, ap.ID, ap.Version, err.Error(), false)
		_, _ = e.store.UpdateAuditHeadAnchor(ctx)
		e.notifyApproval(ap.ID, ap.Handle)
		return failed, nil
	}

	// Extract stored arguments from canonical CallJSON.
	var callDoc struct {
		Arguments json.RawMessage `json:"arguments"`
	}
	_ = json.Unmarshal(ap.CallJSON, &callDoc)
	if len(callDoc.Arguments) == 0 {
		callDoc.Arguments = json.RawMessage(`{}`)
	}

	fields, _ := e.store.ListSecretFields(ctx, conn.ID)
	connCfg := gpp.ConnectionConfig{
		ID:           conn.ID,
		Name:         conn.Name,
		Type:         conn.Type,
		Env:          gpp.ParseEnv(conn.Env),
		Version:      conn.ConfigVersion,
		Config:       conn.ConfigJSON,
		Metadata:     conn.MetadataJSON,
		SecretFields: fields,
	}

	var preview gpp.ActionPreview
	_ = json.Unmarshal(ap.ActionPreviewJSON, &preview)

	var recheck func() error
	if e.runtime.managed() && mod != nil {
		recheck = func() error {
			current, err := e.approvals.VerifyBeforeExecute(ctx, ap.ID, options)
			if err != nil {
				return err
			}
			if current.Endpoint.RowMAC != verified.Endpoint.RowMAC || current.Connection.RowMAC != conn.RowMAC || current.ToolPair.RowMAC != verified.ToolPair.RowMAC {
				return fmt.Errorf("%w: access changed during connector startup", approval.ErrVerifyRefused)
			}
			return nil
		}
	}
	res, _, execErr := e.executeConnectorTool(ctx, conn, connCfg, mod, ap.ClientID, ap.ID, ap.ToolName, callDoc.Arguments, true, ap.ID, ap.PreparedStateJSON, *verified.Decision, recheck)
	if execErr != nil {
		e.recordToolCallDetail(ctx, toolCallDetailInput{
			CallID:         ap.ID,
			ConnectionType: conn.Type,
			ConnectionEnv:  conn.Env,
			ClientName:     ap.ClientLabel,
			ToolName:       ap.ToolName,
			ArgsRaw:        callDoc.Arguments,
			Preview:        preview,
			ErrorDetail:    execErr.Error(),
			ApprovalID:     ap.ID,
			MaskMode:       verified.Decision.Mask,
		})
		failed, _ := e.approvals.Fail(ctx, ap.ID, ap.Version, execErr.Error(), false)
		_, _ = e.store.UpdateAuditHeadAnchor(ctx)
		e.notifyApproval(ap.ID, ap.Handle)
		return failed, nil
	}

	e.recordToolCallDetail(ctx, toolCallDetailInput{
		CallID:         ap.ID,
		ConnectionType: conn.Type,
		ConnectionEnv:  conn.Env,
		ClientName:     ap.ClientLabel,
		ToolName:       ap.ToolName,
		ArgsRaw:        callDoc.Arguments,
		Preview:        preview,
		Result:         &res,
		ErrorDetail:    extractToolErrorText(res),
		ApprovalID:     ap.ID,
		MaskMode:       verified.Decision.Mask,
	})

	resJSON, _ := json.Marshal(res)
	completed, err := e.approvals.Complete(ctx, ap.ID, ap.Version, json.RawMessage(resJSON), ap.ActionSHA256)
	_, _ = e.store.UpdateAuditHeadAnchor(ctx)
	e.notifyApproval(ap.ID, ap.Handle)
	if err != nil {
		return ap, err
	}
	return completed, nil
}

func (e *Engine) executeApprovedChangeRequest(ctx context.Context, ap store.Approval, actor string) (store.Approval, error) {
	if _, err := e.approvals.VerifyBeforeExecute(ctx, ap.ID, approval.VerifyOptions{}); err != nil {
		failed, _ := e.approvals.Fail(ctx, ap.ID, ap.Version, err.Error(), false)
		_, _ = e.store.UpdateAuditHeadAnchor(ctx)
		e.notifyApproval(ap.ID, ap.Handle)
		return failed, nil
	}

	var cr map[string]any
	if err := json.Unmarshal(ap.ChangeRequestJSON, &cr); err != nil {
		failed, _ := e.approvals.Fail(ctx, ap.ID, ap.Version, "invalid change request payload: "+err.Error(), false)
		e.notifyApproval(ap.ID, ap.Handle)
		return failed, nil
	}

	changeType, _ := cr["changeType"].(string)
	var resultObj any
	var applyErr error

	switch changeType {
	case "new_connection":
		draftID, _ := cr["draftId"].(string)
		epSlug, _ := cr["endpointSlug"].(string)
		if epSlug == "" {
			epSlug = ap.EndpointSlug
		}
		d, err := e.store.GetConnectionDraft(ctx, draftID)
		if err != nil {
			applyErr = fmt.Errorf("connection draft %s expired or not found: %w", draftID, err)
			break
		}
		approved, _ := cr["draftDigest"].(string)
		current, err := e.draftDigest(ctx, d)
		if err != nil {
			applyErr = err
			break
		}
		if approved == "" || current != approved {
			applyErr = fmt.Errorf("connection draft %s changed after this approval was requested, so nothing was committed; commit the draft again to ask for a new approval", draftID)
			break
		}
		ep, err := e.store.GetEndpointBySlug(ctx, epSlug)
		if err != nil {
			applyErr = err
			break
		}
		sum, toolCount, err := e.commitDraftDirect(ctx, d, ep, actor)
		if err != nil {
			applyErr = err
			break
		}
		resultObj = map[string]any{"connection": sum, "toolCount": toolCount}

	case "mode_weakening", "policy_change", "bypass":
		epSlug, _ := cr["endpointSlug"].(string)
		if epSlug == "" {
			epSlug = ap.EndpointSlug
		}
		connName, _ := cr["connection"].(string)
		toolName, _ := cr["toolName"].(string)
		targetMode, _ := cr["targetMode"].(string)
		bypassMin, _ := cr["tempBypassMinutes"].(float64)

		ep, err := e.store.GetEndpointBySlug(ctx, epSlug)
		if err != nil {
			applyErr = err
			break
		}
		conn, err := e.resolveConnection(ctx, connName)
		if err != nil {
			applyErr = err
			break
		}
		tp, err := e.store.GetToolPair(ctx, ep.ID, conn.ID, toolName)
		if err != nil {
			applyErr = err
			break
		}
		prevMode := tp.Mode
		if targetMode != "" {
			tp.Mode = strings.ToUpper(targetMode)
		}
		if bypassMin > 0 {
			until := e.store.Now().Add(time.Duration(bypassMin) * time.Minute).UnixMilli()
			tp.TempBypassUntil = &until
		}
		if limMap, ok := cr["limitsOverride"].(map[string]any); ok && len(limMap) > 0 {
			b, _ := json.Marshal(limMap)
			tp.LimitsJSON = json.RawMessage(b)
		}
		if err := e.store.UpsertToolPair(ctx, &tp); err != nil {
			applyErr = err
			break
		}
		_ = e.store.AppendSetupChange(ctx, &audit.SetupChangeRow{
			What:           changeType,
			Subject:        conn.Name + "/" + tp.ToolName,
			ChangeFrom:     prevMode,
			ChangeTo:       tp.Mode,
			Reason:         "approved " + ap.ID,
			ByActor:        actor,
			Env:            conn.Env,
			EndpointSlug:   ep.Slug,
			ConnectionName: conn.Name,
		})
		e.emitToolsChanged()
		resultObj = map[string]any{"toolPair": tp}

	default:
		applyErr = fmt.Errorf("unsupported changeType %q", changeType)
	}

	if applyErr != nil {
		failed, _ := e.approvals.Fail(ctx, ap.ID, ap.Version, applyErr.Error(), false)
		_, _ = e.store.UpdateAuditHeadAnchor(ctx)
		e.notifyApproval(ap.ID, ap.Handle)
		return failed, nil
	}

	resBytes, _ := json.Marshal(resultObj)
	completed, err := e.approvals.Complete(ctx, ap.ID, ap.Version, json.RawMessage(resBytes), ap.ActionSHA256)
	_, _ = e.store.UpdateAuditHeadAnchor(ctx)
	e.notifyApproval(ap.ID, ap.Handle)
	if err != nil {
		return ap, err
	}
	return completed, nil
}

// RequestPolicyChange creates a 1-click change_request approval for widening a tool mode,
// enabling temporary bypass, or adjusting per-connection policy limits.
func (e *Engine) RequestPolicyChange(ctx context.Context, req RequestPolicyChangeRequest) (ApprovalCardView, store.Approval, error) {
	epSlug := strings.TrimSpace(req.EndpointSlug)
	if epSlug == "" {
		epSlug = store.DefaultEndpointSlug
	}
	ep, err := e.store.GetEndpointBySlug(ctx, epSlug)
	if err != nil {
		return ApprovalCardView{}, store.Approval{}, err
	}
	clientName := strings.TrimSpace(req.ClientName)
	if clientName == "" {
		clientName = "mcp-client"
	}

	changeType := strings.ToLower(strings.TrimSpace(req.ChangeType))
	if changeType == "" {
		if req.TempBypassMinutes > 0 {
			changeType = "bypass"
		} else if req.TargetMode != "" {
			changeType = "mode_weakening"
		} else {
			changeType = "policy_change"
		}
	}

	g, _, gerr := e.EnsureClientGrant(ctx, clientName, ep.Slug)
	if gerr != nil {
		return ApprovalCardView{}, store.Approval{}, gerr
	}
	clientID := g.ID

	var changes []map[string]any
	env := gpp.EnvDev
	if epEnv := gpp.ParseEndpointEnv(ep.Env); epEnv != "" {
		env = epEnv
	}
	connID := ""
	connName := req.Connection
	if req.Connection != "" {
		if conn, cerr := e.resolveConnection(ctx, req.Connection); cerr == nil {
			connID = conn.ID
			connName = conn.Name
			env = gpp.ParseEnv(conn.Env)
			if req.ToolName != "" {
				if tp, terr := e.store.GetToolPair(ctx, ep.ID, conn.ID, req.ToolName); terr == nil && req.TargetMode != "" {
					changes = append(changes, map[string]any{
						"field": "mode (" + req.ToolName + ")",
						"from":  tp.Mode,
						"to":    strings.ToUpper(req.TargetMode),
					})
				}
			}
		}
	}
	if req.TempBypassMinutes > 0 {
		changes = append(changes, map[string]any{
			"field": "tempBypass",
			"to":    fmt.Sprintf("%d minutes", req.TempBypassMinutes),
		})
	}

	crDoc := map[string]any{
		"changeType":        changeType,
		"endpointSlug":      ep.Slug,
		"clientName":        clientName,
		"connection":        connName,
		"toolName":          req.ToolName,
		"targetMode":        strings.ToUpper(req.TargetMode),
		"tempBypassMinutes": req.TempBypassMinutes,
		"limitsOverride":    req.LimitsOverride,
		"reason":            req.Reason,
		"changes":           changes,
	}
	crBytes, _ := canonical.Marshal(crDoc)
	previewText, _ := json.MarshalIndent(crDoc, "", "  ")

	summary := req.Reason
	if summary == "" {
		summary = fmt.Sprintf("Policy change (%s) on %s/%s", changeType, connName, req.ToolName)
	}

	ticket, err := e.approvals.RequestOrReuse(ctx, approval.NewRequest{
		Kind:          store.ApprovalKindChangeRequest,
		EndpointID:    ep.ID,
		EndpointSlug:  ep.Slug,
		ClientID:      clientID,
		ClientLabel:   clientName,
		ConnectionID:  connID,
		Connection:    connName,
		Env:           env,
		ToolName:      req.ToolName,
		ToolKey:       changeType,
		ChangeRequest: json.RawMessage(crBytes),
		Preview: gpp.ActionPreview{
			Kind:     "change_request",
			Language: "json",
			Text:     string(previewText),
			Target:   connName,
			Summary:  summary,
		},
		RuleID: "core.change-request." + changeType,
	})
	if err != nil {
		return ApprovalCardView{}, store.Approval{}, err
	}
	_, _ = e.store.UpdateAuditHeadAnchor(ctx)
	return e.BuildApprovalCard(ctx, ticket.Approval), ticket.Approval, nil
}

// ── Internal Execution & Classification Helpers ─────────────────────────────────────────────────

func (e *Engine) checkExtMCPRugPull(ctx context.Context, ep store.Endpoint, conn store.Connection, tp *store.ToolPair, clientLabel string) (ToolCallResponse, bool) {
	// The generic wrappers must not give the model access to hidden app actions.
	if snap, ok := reviewedTool(*tp); !ok || !snap.UI.ModelVisible() {
		return ToolCallResponse{Status: "denied", RuleID: "core.unknown-tool", Reason: "Tool is not available to the model."}, true
	}
	fields, _ := e.store.ListSecretFields(ctx, conn.ID)
	cfg, err := parseExtMCPConfig(conn.Name, conn.ConfigJSON, fields)
	if err != nil {
		return ToolCallResponse{Status: "error", Reason: err.Error()}, true
	}
	cl, err := e.extmcp.GetOrConnect(ctx, conn.ID, fmt.Sprintf("v%d", conn.ConfigVersion), cfg, e.extMCPSecretResolver(conn.ID))
	if err != nil {
		return ToolCallResponse{Status: "error", Reason: err.Error()}, true
	}
	check, err := cl.VerifyBeforeCall(ctx, tp.ToolName, *tp)
	if err != nil {
		return ToolCallResponse{Status: "error", Reason: err.Error()}, true
	}
	if check.Allowed {
		return ToolCallResponse{}, false
	}

	// Rug-pull detected! Automatically reset tool mode to APPROVAL, audit, and refuse auto-allow!
	prevMode := tp.Mode
	tp.Mode = string(gpp.ModeApproval)
	tp.TempBypassUntil = nil
	_ = e.store.UpsertToolPair(ctx, tp)
	_ = e.store.AppendSetupChange(ctx, &audit.SetupChangeRow{
		What:           "rug-pull-reset",
		Subject:        conn.Name + "/" + tp.ToolName,
		ChangeFrom:     prevMode,
		ChangeTo:       string(gpp.ModeApproval),
		Reason:         check.Reason,
		ByActor:        "core:" + clientLabel,
		Env:            conn.Env,
		EndpointSlug:   ep.Slug,
		ConnectionName: conn.Name,
	})
	_, _ = e.store.UpdateAuditHeadAnchor(ctx)
	e.emitToolsChanged()

	return ToolCallResponse{
		Status: "denied",
		RuleID: "core.extmcp.rug-pull",
		Reason: fmt.Sprintf("Blocked %s on %s: %s. Tool mode has been automatically reset to APPROVAL for human re-review.", tp.ToolName, conn.Name, check.Reason),
	}, true
}

func (e *Engine) buildPairView(ctx context.Context, ep store.Endpoint, conn store.Connection, tp store.ToolPair) (policy.PairView, *gpp.ConnectionConfig, *ModuleInfo, error) {
	fields, _ := e.store.ListSecretFields(ctx, conn.ID)
	connCfg := &gpp.ConnectionConfig{
		ID:           conn.ID,
		Name:         conn.Name,
		Type:         conn.Type,
		Env:          gpp.ParseEnv(conn.Env),
		Version:      conn.ConfigVersion,
		Config:       conn.ConfigJSON,
		Metadata:     conn.MetadataJSON,
		SecretFields: fields,
	}

	var epLimits, pairOverrides map[string]any
	_ = json.Unmarshal(ep.LimitsJSON, &epLimits)
	_ = json.Unmarshal(tp.LimitsJSON, &pairOverrides)
	var bypass *time.Time
	if tp.TempBypassUntil != nil {
		t := time.UnixMilli(*tp.TempBypassUntil)
		bypass = &t
	}

	var modPtr *ModuleInfo
	var configSchema map[string]any
	var toolDef gpp.ToolDefinition
	if conn.Type == "mcp-server" {
		toolDef = gpp.ToolDefinition{
			Name:   tp.ToolName,
			Nature: gpp.NatureMixed,
		}
		if gpp.Mode(tp.Mode) == gpp.ModeReadOnly {
			toolDef.Nature = gpp.NatureRead
		}
	} else {
		m, ok := e.runtime.ByType[strings.ToLower(conn.Type)]
		if !ok {
			return policy.PairView{}, nil, nil, fmt.Errorf("connector module for type %q is not installed", conn.Type)
		}
		modPtr = &m
		configSchema = m.ConfigSchema
		toolDef = e.lookupToolDef(conn.Type, tp.ToolName)
	}

	pv := policy.PairView{
		EndpointID:       ep.ID,
		EndpointSlug:     ep.Slug,
		EndpointEnv:      gpp.ParseEndpointEnv(ep.Env),
		EndpointReadOnly: ep.ReadOnly,
		ConnectionID:     conn.ID,
		ConnectionName:   conn.Name,
		ConnectionEnv:    gpp.ParseEnv(conn.Env),
		ConnectorType:    conn.Type,
		ConfigSchema:     configSchema,
		Tool:             toolDef,
		ToolKey:          tp.ToolName,
		Mode:             gpp.Mode(tp.Mode),
		TempBypassUntil:  bypass,
		EndpointLimits:   epLimits,
		Overrides:        pairOverrides,
	}
	return pv, connCfg, modPtr, nil
}

func (e *Engine) classifyAndDescribe(
	ctx context.Context,
	conn store.Connection,
	connCfg *gpp.ConnectionConfig,
	pv policy.PairView,
	mod *ModuleInfo,
	callerScope, callID, toolName string,
	argsRaw json.RawMessage,
	prepare bool,
	recheck func() error,
) (*gpp.Classification, gpp.ActionPreview, json.RawMessage, error) {
	if conn.Type == "mcp-server" {
		kind := gpp.ClassificationMutation
		if pv.Tool.Nature == gpp.NatureRead && pv.Mode == gpp.ModeReadOnly {
			kind = gpp.ClassificationRead
		}
		cls := &gpp.Classification{Kind: kind}
		preview := gpp.ActionPreview{
			Kind:     "mcp_tool",
			Language: "json",
			Text:     string(argsRaw),
			Target:   conn.Name,
			Summary:  fmt.Sprintf("Call external MCP tool %s on %s", toolName, conn.Name),
		}
		return cls, preview, nil, nil
	}

	_, hp, err := e.getConnectorHost(ctx, conn.Type, localDBWriteDirs(*connCfg, e.homeDir)...)
	if err != nil {
		return nil, gpp.ActionPreview{}, nil, err
	}

	if recheck != nil {
		if err := recheck(); err != nil {
			return nil, gpp.ActionPreview{}, nil, err
		}
	}
	hashed, _ := connCfg.WithComputedHash()
	tc := gpp.ToolCall{
		CallID:     callID,
		Tool:       toolName,
		Connection: conn.Name,
		Arguments:  argsRaw,
	}
	view := e.policy.View(pv, &hashed)
	cls, err := hp.Classify(ctx, gpp.ClassifyParams{
		Generation: mod.Generation,
		Call:       tc,
		Connection: hashed,
		Policy:     view,
	})
	if err != nil {
		return nil, gpp.ActionPreview{}, nil, fmt.Errorf("classify %s: %w", toolName, err)
	}

	var preview gpp.ActionPreview
	var preparedState json.RawMessage
	if prepare || cls.Kind == gpp.ClassificationMutation || pv.Mode == gpp.ModeApproval {
		if prepare && hasCapability(mod.Capabilities, "prepare") {
			callTaint := newConnectionCallTaint(conn.Name, conn.Type, conn.ConfigJSON)
			defer callTaint.Clear()
			permit, perr := e.hosts.Registry().Open(
				hp.Instance, mod.Generation, conn.ID, callID, mergeFieldLists(connCfg.SecretFields, mod.SecretPointers),
				&connSecretProvider{store: e.store, connID: conn.ID}, e.vault, callTaint, e.callServices(callTaint, callerScope, conn.ConfigJSON), true,
			)
			if perr != nil && hp.Spec.Native {
				return nil, preview, nil, perr
			}
			if perr == nil {
				defer permit.Close()
				lim := *view.Limits
				var nativeView gpp.PolicyView
				if hp.Spec.Native {
					nativeView = view
				}
				prep, err := hp.Prepare(ctx, gpp.PrepareParams{
					Policy:     nativeView,
					Generation: mod.Generation, CallToken: permit.Token(), Call: tc, Connection: hashed,
					TimeoutMs: lim.ToolTimeoutMs, Limits: lim, Egress: e.egressGrantFor(hashed),
				})
				if hp.Spec.Native {
					if err != nil || permit.TaintOverLimit() {
						return nil, preview, nil, errors.New("Connector preparation failed.")
					}
					message := e.masker.Text(prep.Message, callTaint.taint, mask.SecretsOnly).Text
					switch prep.Outcome {
					case gpp.PreparedNoChange:
						return nil, preview, nil, noChange(message)
					case gpp.PreparedReject:
						return nil, preview, nil, fmt.Errorf("connector refused action: %s", message)
					case gpp.PreparedApproval:
						if prep.Preview == nil {
							return nil, preview, nil, errors.New("Missing approval preview.")
						}
					default:
						return nil, preview, nil, errors.New("Invalid preparation result.")
					}
				}
				if err == nil && prep.Preview != nil {
					preview = *prep.Preview
					preparedState = prep.PreparedState
				}
			}
		}
		if preview.Text == "" {
			if ap, err := hp.DescribeAction(ctx, gpp.DescribeActionParams{
				Generation: mod.Generation, Call: tc, Connection: hashed,
			}); err == nil {
				preview = ap
			}
		}
	}
	return &cls, preview, preparedState, nil
}

func (e *Engine) executeConnectorTool(
	ctx context.Context,
	conn store.Connection,
	connCfg gpp.ConnectionConfig,
	mod *ModuleInfo,
	callerScope, callID, toolName string,
	argsRaw json.RawMessage,
	approved bool,
	approvalID string,
	preparedState json.RawMessage,
	dec policy.Decision,
	recheck func() error,
) (gpp.ToolResult, int, error) {
	callTaint := newConnectionCallTaint(conn.Name, conn.Type, conn.ConfigJSON)
	defer callTaint.Clear()

	start := time.Now()
	var rawRes gpp.ToolResult

	if conn.Type == "mcp-server" {
		fields, _ := e.store.ListSecretFields(ctx, conn.ID)
		cfg, err := parseExtMCPConfig(conn.Name, conn.ConfigJSON, fields)
		if err != nil {
			return gpp.ToolResult{}, 0, err
		}
		cl, err := e.extmcp.GetOrConnect(ctx, conn.ID, fmt.Sprintf("v%d", conn.ConfigVersion), cfg, e.extMCPSecretResolver(conn.ID))
		if err != nil {
			return gpp.ToolResult{}, 0, err
		}
		rawRes, err = cl.CallTool(ctx, toolName, argsRaw)
		if err != nil {
			return gpp.ToolResult{}, 0, err
		}
	} else {
		var approvedPayload json.RawMessage
		if approved {
			var err error
			preparedState, approvedPayload, err = unpackNativeAction(mod, e.nativeModule(mod), preparedState)
			if err != nil {
				return gpp.ToolResult{}, 0, err
			}
		}
		m, hp, err := e.getConnectorHost(ctx, conn.Type, localDBWriteDirs(connCfg, e.homeDir)...)
		if err != nil {
			return gpp.ToolResult{}, 0, err
		}
		if mod == nil {
			mod = &m
		}
		if recheck != nil {
			if err := recheck(); err != nil {
				return gpp.ToolResult{}, 0, err
			}
		}
		permit, err := e.hosts.Registry().Open(
			hp.Instance, mod.Generation, conn.ID, callID, mergeFieldLists(connCfg.SecretFields, mod.SecretPointers),
			&connSecretProvider{store: e.store, connID: conn.ID}, e.vault, callTaint, e.callServices(callTaint, callerScope, connCfg.Config), true,
		)
		if err != nil {
			return gpp.ToolResult{}, 0, err
		}
		defer permit.Close()

		hashed, _ := connCfg.WithComputedHash()
		timeoutMs := dec.Limits.ToolTimeoutMs
		if timeoutMs <= 0 {
			timeoutMs = 30000
		}
		var nativeView gpp.PolicyView
		if hp.Spec.Native {
			nativeView = dec.View
		}
		rawRes, err = hp.Execute(ctx, gpp.ExecuteParams{
			Policy:          nativeView,
			Generation:      mod.Generation,
			CallID:          callID,
			CallToken:       permit.Token(),
			Tool:            toolName,
			Arguments:       argsRaw,
			Connection:      hashed,
			TimeoutMs:       timeoutMs,
			Approved:        approved,
			ApprovalID:      approvalID,
			PreparedState:   preparedState,
			ApprovedPayload: approvedPayload,
			Limits:          dec.Limits,
			Egress:          e.egressGrantFor(hashed),
		})
		if err != nil {
			return gpp.ToolResult{}, 0, errors.New(e.masker.Text(err.Error(), callTaint.taint, dec.Mask).Text)
		}
		// Fail closed if host exceeded taint limits!
		if permit.TaintOverLimit() {
			return gpp.ToolResult{}, 0, errors.New("tool output withheld by GRAI: connector exceeded per-call taint limit")
		}
	}

	masked := e.masker.Result(rawRes, callTaint.taint, dec.Mask)
	limited := limit.Limit(masked.Result, dec.Limits, time.Since(start).Milliseconds())
	limited.MaskedCount = masked.Outcome.Fields
	return limited, masked.Outcome.Fields, nil
}

func (e *Engine) getConnectorHost(ctx context.Context, connType string, rwPaths ...string) (ModuleInfo, *gpp.HostProcess, error) {
	mod, ok := e.runtime.ByType[strings.ToLower(strings.TrimSpace(connType))]
	if !ok {
		return ModuleInfo{}, nil, fmt.Errorf("no JVM module JAR discovered for connector type %q", connType)
	}
	spec := mod.HostSpec(e.homeDir)
	if err := e.configurePackagedHost(&spec, mod); err != nil {
		return ModuleInfo{}, nil, err
	}
	if len(rwPaths) > 0 {
		spec.ReadWritePaths = append(spec.ReadWritePaths, rwPaths...)
	}
	hp, err := e.hosts.GetOrStart(ctx, spec)
	if err != nil {
		return ModuleInfo{}, nil, err
	}
	return mod, hp, nil
}

// localDBWriteDirs allows approved writes outside GRAI's private directory.
// SQLite and DuckDB need sibling journal files. Access only needs the
// selected file, so never grant its entire parent directory.
func localDBWriteDirs(connCfg gpp.ConnectionConfig, graiHome string) []string {
	t := strings.ToLower(strings.TrimSpace(connCfg.Type))
	if t == "msaccess" {
		return accessWritePaths(connCfg.Config, graiHome)
	}
	if t != "sqlite" && t != "duckdb" {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(connCfg.Config, &m); err != nil {
		return nil
	}
	connObj, _ := m["connection"].(map[string]any)
	rawFile := ""
	for _, src := range []map[string]any{connObj, m} {
		if src == nil {
			continue
		}
		for _, k := range []string{"file", "path"} {
			if s, ok := src[k].(string); ok && strings.TrimSpace(s) != "" {
				rawFile = strings.TrimSpace(s)
				break
			}
		}
		if rawFile != "" {
			break
		}
	}
	if rawFile == "" {
		return nil
	}
	abs, err := filepath.Abs(rawFile)
	if err != nil {
		return nil
	}
	dir := filepath.Dir(abs)
	if graiHome != "" {
		if absHome, herr := filepath.Abs(graiHome); herr == nil {
			rel, rerr := filepath.Rel(absHome, abs)
			if rerr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return nil
			}
		}
	}
	return []string{dir}
}

func accessWritePaths(config json.RawMessage, graiHome string) []string {
	var cfg struct{ File string }
	if json.Unmarshal(config, &cfg) != nil {
		return nil
	}
	path := strings.TrimSpace(cfg.File)
	if strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil
		}
		path = filepath.Join(home, path[2:])
	}
	if !filepath.IsAbs(path) || strings.HasPrefix(path, "//") || strings.HasPrefix(path, "\\\\") {
		return nil
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil
	}
	info, err := os.Stat(real)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	home, err := filepath.EvalSymlinks(graiHome)
	if err != nil {
		return nil
	}
	rel, err := filepath.Rel(home, real)
	if err != nil || filepath.IsLocal(rel) {
		return nil
	}
	// Match the module's Jet/ACE file signature before allowing a write.
	db, err := os.Open(real)
	if err != nil {
		return nil
	}
	defer db.Close()
	var signature [len("Standard Jet DB")]byte
	if _, err = db.ReadAt(signature[:], 4); err != nil {
		return nil
	}
	switch string(signature[:]) {
	case "Standard Jet DB", "Standard ACE DB":
		return []string{real}
	}
	return nil
}

func (e *Engine) callServices(callTaint *taintWithFingerprints, callerScope string, configJSON json.RawMessage) *gpp.CallServices {
	return &gpp.CallServices{
		AcquireQuota: e.quotas.acquire,
		MaskPreview: func(tree json.RawMessage) (json.RawMessage, error) {
			masked, _, err := e.masker.TreeJSON(tree, callTaint.taint, mask.SecretsOnly)
			return masked, err
		},
		CallerScope: func() string { return callerScope },
		SignSSHCert: func(ctx context.Context, _ string, params gpp.SecretSSHCertParams) (gpp.SecretSSHCertResult, error) {
			return signVaultSSHCertificate(ctx, configJSON, params)
		},
	}
}

func (e *Engine) egressGrantFor(connCfg gpp.ConnectionConfig) gpp.EgressGrant {
	var hosts []string
	var tcp []string
	hostSeen := make(map[string]struct{})
	tcpSeen := make(map[string]struct{})
	addHost := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" {
			return
		}
		if _, ok := hostSeen[h]; !ok {
			hostSeen[h] = struct{}{}
			hosts = append(hosts, h)
		}
	}
	addTCP := func(host string, port int) {
		host = strings.TrimSpace(host)
		if host == "" || port <= 0 || port > 65535 {
			return
		}
		var entry string
		if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
			entry = fmt.Sprintf("[%s]:%d", host, port)
		} else {
			entry = fmt.Sprintf("%s:%d", host, port)
		}
		if _, ok := tcpSeen[entry]; !ok {
			tcpSeen[entry] = struct{}{}
			tcp = append(tcp, entry)
		}
	}
	extractFromSection := func(src map[string]any, defaultPort int) {
		if src == nil {
			return
		}
		host, _ := src["host"].(string)
		host = strings.TrimSpace(host)
		port := 0
		switch p := src["port"].(type) {
		case float64:
			port = int(p)
		case int:
			port = p
		}
		if port == 0 && host != "" && defaultPort > 0 {
			port = defaultPort
		}
		if host != "" {
			addHost(host)
			addTCP(host, port)
		}
		for _, ukey := range []string{"url", "baseUrl", "endpoint"} {
			if rawU, ok := src[ukey].(string); ok && strings.Contains(rawU, "://") {
				if idx := strings.Index(rawU, "://"); idx >= 0 {
					rest := rawU[idx+3:]
					if slash := strings.IndexAny(rest, "/?#"); slash >= 0 {
						rest = rest[:slash]
					}
					if at := strings.LastIndexByte(rest, '@'); at >= 0 {
						rest = rest[at+1:]
					}
					h := rest
					if colon := strings.LastIndexByte(rest, ':'); colon > 0 && !strings.Contains(rest, "]") {
						h = rest[:colon]
						if _, ok := tcpSeen[rest]; !ok {
							tcpSeen[rest] = struct{}{}
							tcp = append(tcp, rest)
						}
					}
					addHost(h)
				}
			}
		}
	}

	var m map[string]any
	if err := json.Unmarshal(connCfg.Config, &m); err == nil {
		connObj, _ := m["connection"].(map[string]any)
		extractFromSection(connObj, 0)
		extractFromSection(m, 0)
		if st, ok := m["sshTunnel"].(map[string]any); ok {
			extractFromSection(st, 22)
		}
		if jmp, ok := m["jump"].(map[string]any); ok {
			extractFromSection(jmp, 22)
		}
		if proxy, ok := m["proxy"].(map[string]any); ok {
			extractFromSection(proxy, 0)
		} else if proxyURL, ok := m["proxy"].(string); ok && strings.Contains(proxyURL, "://") {
			extractFromSection(map[string]any{"url": proxyURL}, 0)
		}
	}

	grantDBTargets(connCfg.Type, m, func(host string, port int) { addHost(host); addTCP(host, port) })
	if connCfg.Type == "firebase-rtdb" {
		var cfg struct {
			DatabaseURL string
			Advanced    struct{ Emulator string }
		}
		if json.Unmarshal(connCfg.Config, &cfg) == nil {
			if em := cfg.Advanced.Emulator; em != "" {
				if u, err := url.Parse(em); err == nil && connCfg.Env == gpp.EnvDev {
					switch u.Hostname() {
					case "localhost", "127.0.0.1", "::1":
						port, _ := strconv.Atoi(u.Port())
						addHost(u.Hostname())
						addTCP(u.Hostname(), port)
					}
				}
			} else if db, err := url.Parse(cfg.DatabaseURL); err == nil && db.Scheme == "https" {
				for _, h := range []string{db.Hostname(), "oauth2.googleapis.com", "iamcredentials.googleapis.com", "firebasedatabase.googleapis.com"} {
					addHost(h)
					addTCP(h, 443)
				}
			}
		}
	}
	kind := connCfg.Type
	if kind == "logs" {
		kind, _ = m["backend"].(string)
	}
	grantService := func(host string) { addHost(host); addTCP(host, 443) }
	switch kind {
	case "kubernetes":
		pin, _ := m["pinnedCluster"].(map[string]any)
		for _, value := range []any{m["server"], pin["serverUrl"], m["proxy"]} {
			raw, _ := value.(string)
			u, err := url.Parse(raw)
			if err != nil || u.User != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
				continue
			}
			port := 443
			if u.Scheme == "http" {
				port = 80
			}
			if u.Port() != "" {
				port, _ = strconv.Atoi(u.Port())
			}
			addHost(u.Hostname())
			addTCP(u.Hostname(), port)
		}
	case "http":
		bases, _ := m["baseUrls"].([]any)
		auth, _ := m["auth"].(map[string]any)
		if auth["type"] == "oauthClient" {
			bases = append(bases, auth["tokenUrl"])
		}
		for _, base := range bases {
			s, _ := base.(string)
			u, err := url.Parse(s)
			if err != nil || u.User != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
				continue
			}
			port := 443
			if u.Scheme == "http" {
				port = 80
			}
			if u.Port() != "" {
				port, _ = strconv.Atoi(u.Port())
			}
			addHost(u.Hostname())
			addTCP(u.Hostname(), port)
		}
	case "aws", "s3", "dynamodb", "athena", "redshift":
		region, _ := m["region"].(string)
		if regions, ok := m["regions"].([]any); kind == "aws" && ok && len(regions) > 0 {
			region, _ = regions[0].(string)
		}
		if (kind == "s3" || kind == "aws") && region == "" {
			region = "us-east-1"
		}
		if kind == "dynamodb" {
			advanced, _ := m["advanced"].(map[string]any)
			if endpoint, _ := advanced["endpoint"].(string); endpoint != "" {
				if u, err := url.Parse(endpoint); err == nil && connCfg.Env != gpp.EnvProd && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1") {
					port, _ := strconv.Atoi(u.Port())
					addHost(u.Hostname())
					addTCP(u.Hostname(), port)
				}
				break
			}
		}
		if len(region) > 0 && len(region) <= 32 && strings.Trim(region, "abcdefghijklmnopqrstuvwxyz0123456789-") == "" {
			domain := region + ".amazonaws.com"
			if strings.HasPrefix(region, "cn-") {
				domain += ".cn"
			}
			grantService("sts." + domain)
			switch kind {
			case "s3":
				if endpoint, _ := m["endpoint"].(string); endpoint == "" {
					grantService("s3." + domain)
				}
			case "dynamodb":
				grantService("dynamodb." + domain)
				grantService("streams.dynamodb." + domain)
			case "redshift":
				for _, service := range []string{"redshift-data", "redshift", "redshift-serverless", "secretsmanager"} {
					grantService(service + "." + domain)
				}
			case "athena":
				grantService("athena." + domain)
			}
		}
	case "cloudwatch":
		region, _ := m["region"].(string)
		if len(region) > 0 && len(region) <= 32 && strings.Trim(region, "abcdefghijklmnopqrstuvwxyz0123456789-") == "" {
			domain := region + ".amazonaws.com"
			if strings.HasPrefix(region, "cn-") {
				domain += ".cn"
			}
			grantService("logs." + domain)
			grantService("sts." + domain)
		}
	case "cloudflare":
		grantService("api.cloudflare.com")
	case "cosmosdb":
		endpoint, _ := m["endpoint"].(string)
		if u, err := url.Parse(endpoint); err == nil {
			switch host := strings.ToLower(u.Hostname()); {
			case strings.HasSuffix(host, ".documents.azure.com"):
				grantService("login.microsoftonline.com")
			case strings.HasSuffix(host, ".documents.azure.us"):
				grantService("login.microsoftonline.us")
			case strings.HasSuffix(host, ".documents.azure.cn"):
				grantService("login.chinacloudapi.cn")
			}
		}
	case "azure", "azure-monitor":
		cloud, _ := m["cloud"].(string)
		switch cloud {
		case "AzureUSGovernment":
			grantService("login.microsoftonline.us")
			grantService("management.usgovcloudapi.net")
			grantService("api.loganalytics.us")
		case "AzureChinaCloud":
			grantService("login.chinacloudapi.cn")
			grantService("management.chinacloudapi.cn")
			grantService("api.loganalytics.azure.cn")
		case "AzureCloud", "":
			grantService("login.microsoftonline.com")
			grantService("management.azure.com")
			grantService("api.loganalytics.io")
		}
	case "spanner", "firestore", "gcp", "bigquery", "gcp-logging":
		if kind == "spanner" || kind == "firestore" {
			advanced, _ := m["advanced"].(map[string]any)
			if em, _ := advanced["emulator"].(string); em != "" {
				if u, err := url.Parse(em); err == nil && connCfg.Env == gpp.EnvDev && u.User == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Port() != "" {
					port, _ := strconv.Atoi(u.Port())
					switch u.Hostname() {
					case "localhost":
						addHost("127.0.0.1")
						addTCP("127.0.0.1", port)
						fallthrough
					case "127.0.0.1", "::1":
						addHost(u.Hostname())
						addTCP(u.Hostname(), port)
					}
				}
				break
			}
		}
		switch kind {
		case "bigquery":
			grantService("bigquery.googleapis.com")
		case "spanner":
			grantService("spanner.googleapis.com")
		case "firestore":
			grantService("firestore.googleapis.com")
			grantService("firebaserules.googleapis.com")
		case "gcp", "gcp-logging":
			grantService("logging.googleapis.com")
		}
		for _, h := range []string{"cloudresourcemanager.googleapis.com", "oauth2.googleapis.com", "accounts.google.com", "www.googleapis.com", "iamcredentials.googleapis.com"} {
			grantService(h)
		}
	case "opensearch":
		auth, _ := m["auth"].(map[string]any)
		region, _ := auth["awsRegion"].(string)
		cred, _ := auth["awsCredentials"].(map[string]any)
		role, _ := cred["roleArn"].(string)
		if auth["mode"] == "awsSigV4" && role != "" && len(region) > 0 && len(region) <= 32 && strings.Trim(region, "abcdefghijklmnopqrstuvwxyz0123456789-") == "" {
			host := "sts." + region + ".amazonaws.com"
			if strings.HasPrefix(region, "cn-") {
				host += ".cn"
			}
			addHost(host)
			addTCP(host, 443)
		}
	case "algolia":
		id, _ := m["applicationId"].(string)
		id = strings.ToLower(id)
		if len(id) >= 6 && len(id) <= 32 && strings.Trim(id, "abcdefghijklmnopqrstuvwxyz0123456789") == "" {
			for _, host := range []string{id + ".algolia.net", id + "-dsn.algolia.net"} {
				addHost(host)
				addTCP(host, 443)
			}
		}
	case "azure-ai-search":
		for _, host := range []string{"login.microsoftonline.com", "login.microsoftonline.us", "login.chinacloudapi.cn"} {
			addHost(host)
			addTCP(host, 443)
		}
	case "clickhouse":
		if host, ok := m["host"].(string); ok && m["port"] == nil {
			addTCP(host, 8443)
		}
	}
	if connCfg.Type == "pinecone" {
		addHost("api.pinecone.io")
		addTCP("api.pinecone.io", 443)
	}
	allowPrivate := []string{
		"127.0.0.0/8",
		"::1/128",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"fc00::/7",
	}
	if connCfg.Env == gpp.EnvProd {
		// On prod, only allow explicit loopback/RFC1918 if targeted; still deny link-local/IMDS in host.
		allowPrivate = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	}
	switch kind {
	case "s3":
		if endpoint, _ := m["endpoint"].(string); endpoint == "" {
			allowPrivate = nil
		}
	case "dynamodb":
		adv, _ := m["advanced"].(map[string]any)
		allowPrivate = nil
		if endpoint, _ := adv["endpoint"].(string); endpoint != "" && connCfg.Env != gpp.EnvProd {
			allowPrivate = []string{"127.0.0.0/8", "::1/128"}
		}
	case "spanner", "firestore":
		allowPrivate = nil
		adv, _ := m["advanced"].(map[string]any)
		if em, _ := adv["emulator"].(string); em != "" && connCfg.Env == gpp.EnvDev {
			allowPrivate = []string{"127.0.0.0/8", "::1/128"}
		}
	case "cosmosdb":
		allowPrivate = nil
		endpoint, _ := m["endpoint"].(string)
		if u, err := url.Parse(endpoint); err == nil && connCfg.Env == gpp.EnvDev {
			switch u.Hostname() {
			case "127.0.0.1", "localhost", "::1":
				allowPrivate = []string{"127.0.0.0/8", "::1/128"}
			}
		}
	case "cloudflare", "azure", "bigquery", "gcp", "aws", "athena", "redshift", "azure-monitor", "cloudwatch", "gcp-logging", "algolia", "azure-ai-search", "pinecone":
		allowPrivate = nil
	}
	if connCfg.Type == "firebase-rtdb" {
		if adv, _ := m["advanced"].(map[string]any); adv == nil || adv["emulator"] == nil || adv["emulator"] == "" {
			allowPrivate = nil
		} else {
			allowPrivate = []string{"127.0.0.0/8", "::1/128"}
		}
	}
	return gpp.EgressGrant{
		Hosts:        hosts,
		AllowPrivate: allowPrivate,
		CorePorts:    e.corePorts(),
		TCP:          tcp,
	}
}

func mergeFieldLists(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	var out []string
	for _, list := range [][]string{a, b} {
		for _, item := range list {
			if item == "" {
				continue
			}
			if _, ok := seen[item]; !ok {
				seen[item] = struct{}{}
				out = append(out, item)
			}
		}
	}
	return out
}

func hasCapability(caps []string, want string) bool {
	for _, c := range caps {
		if strings.EqualFold(c, want) {
			return true
		}
	}
	return false
}
