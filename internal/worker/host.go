package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/localpath"
)

type host struct {
	drivers      map[string]Driver
	types        []gpp.TypeTools
	capabilities []string
	peer         *gpp.JsonRpcPeer

	mu               sync.Mutex
	hello            bool
	generation, home string
	// userHome and protected are set with home when the plugin loads.
	userHome  string
	protected localpath.Roots
}

// Serve accepts only the types compiled into this particular archive. A library
// may implement more types than the ones selected for this release.
func Serve(types string, drivers map[string]Driver) {
	LimitMemory()
	h, err := newHost([]byte(types), drivers)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// The frames own standard output. A driver that prints, as go-ora does
	// with each query's ID, writes to standard error instead.
	frames := os.Stdout
	os.Stdout = os.Stderr
	h.peer = gpp.NewPeer(os.Stdin, frames, h, gpp.PeerOptions{HostIDs: true, MaxIncoming: 16})
	<-h.peer.Start().Closed()
}

func newHost(raw []byte, drivers map[string]Driver) (*host, error) {
	var defs []struct {
		ID           string
		Tools        []gpp.ToolDefinition
		Capabilities []string
	}
	if json.Unmarshal(raw, &defs) != nil || len(defs) == 0 {
		return nil, errors.New("invalid native worker manifest")
	}
	h := &host{drivers: make(map[string]Driver)}
	for _, def := range defs {
		id := def.ID
		d := drivers[id]
		if _, dup := h.drivers[id]; dup || id == "" || len(def.Tools) == 0 || d.Execute == nil || d.Classify == nil || d.Preview == nil || d.Test == nil {
			return nil, fmt.Errorf("invalid driver for %q", id)
		}
		names := make(map[string]bool)
		for _, t := range def.Tools {
			if t.Name == "" || names[t.Name] {
				return nil, fmt.Errorf("invalid tool in %s", id)
			}
			names[t.Name] = true
		}
		for _, name := range d.Tools {
			if !names[name] {
				return nil, fmt.Errorf("unexpected driver tool %s.%s", id, name)
			}
			delete(names, name)
		}
		if len(names) != 0 {
			return nil, fmt.Errorf("incomplete tool set for %s", id)
		}
		implements := map[string]bool{"browseFiles": d.BrowseFiles != nil, "resources": d.Resources != nil && d.ReadResource != nil, "quota": d.Quota, "tools.endpoint": d.EndpointTools != nil, "discoverDatabases": d.DiscoverDatabases != nil, "supportsTool": d.Supports != nil, "masked": d.Masked, "discoverProjects": d.DiscoverProjects != nil, "prepare": d.Prepare != nil, "health": d.Health != nil, "describe": d.Describe != nil, "suggest": d.Suggest != nil}
		for _, c := range def.Capabilities {
			if !implements[c] {
				return nil, fmt.Errorf("%s missing capability %s", id, c)
			}
			if !slices.Contains(h.capabilities, c) {
				h.capabilities = append(h.capabilities, c)
			}
		}
		h.drivers[id] = d
		h.types = append(h.types, gpp.TypeTools{Type: id, Tools: def.Tools})
	}
	return h, nil
}

var badParams = &gpp.RPCError{Code: gpp.ErrCodeInvalidParams, Message: "Invalid connector request."}
var unknownMethod = &gpp.RPCError{Code: gpp.ErrCodeMethodNotFound, Message: "Unknown connector method."}

func (h *host) handshake(method string, raw json.RawMessage) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if method == gpp.MethodHostHello {
		var p gpp.HelloParams
		if json.Unmarshal(raw, &p) != nil || h.hello || p.Protocol != gpp.ProtocolVersion {
			return nil, badParams
		}
		major, err := gpp.ParseMajorSemver(p.Core.ConnectorAPI)
		if err != nil || major != gpp.ConnectorAPIMajor {
			return nil, badParams
		}
		h.hello = true
		return gpp.HelloResult{Protocol: gpp.ProtocolVersion, Host: gpp.HelloHost{Version: "1.0.0", ConnectorAPI: gpp.ConnectorAPIVersion}, PID: int64(os.Getpid()), Capabilities: h.capabilities}, nil
	}
	var p gpp.LoadParams
	if json.Unmarshal(raw, &p) != nil || !h.hello || p.Generation == "" || h.generation != "" || !filepath.IsAbs(p.DataDir) {
		return nil, badParams
	}
	h.generation = p.Generation
	h.home = filepath.Dir(filepath.Dir(p.DataDir))
	h.userHome = UserHome()
	h.protected = localpath.FromEnv(h.userHome, h.home)
	return gpp.LoadedResult{Generation: p.Generation, Type: h.types[0].Type, Tools: h.types[0].Tools, Types: h.types, ConnectorAPI: gpp.ConnectorAPIVersion}, nil
}

// No connection state is retained across calls. The peer handles cancellation.
func (h *host) HandleNotification(string, json.RawMessage) {}

func (h *host) HandleRequest(ctx context.Context, method string, raw json.RawMessage) (any, error) {
	switch method {
	case gpp.MethodHostHello, gpp.MethodPluginLoad:
		return h.handshake(method, raw)
	case gpp.MethodHostPing, gpp.MethodHostShutdown:
		return struct{}{}, nil
	}
	var p struct {
		Generation, Type, CallToken, Tool string
		Connection                        gpp.ConnectionConfig
		Call                              gpp.ToolCall
		Egress                            gpp.EgressGrant
		TimeoutMs                         int64
	}
	if json.Unmarshal(raw, &p) != nil {
		return nil, badParams
	}
	h.mu.Lock()
	ready := p.Generation != "" && h.generation == p.Generation
	h.mu.Unlock()
	if !ready {
		return nil, &gpp.RPCError{Code: gpp.ErrCodePluginNotLoaded, Message: "Connector generation not loaded."}
	}
	if method == gpp.MethodTemplateCompile || method == gpp.MethodTemplatePreview {
		var v gpp.TemplateParams
		if json.Unmarshal(raw, &v) != nil || v.Kind == "" || len(v.Definition) == 0 {
			return nil, badParams
		}
		driver, ok := h.drivers[v.RunsOn.Type]
		if !ok {
			return nil, badParams
		}
		if method == gpp.MethodTemplateCompile && driver.TemplateCompile != nil {
			return driver.TemplateCompile(v), nil
		}
		if method == gpp.MethodTemplatePreview && driver.TemplatePreview != nil {
			return driver.TemplatePreview(v), nil
		}
		return nil, unknownMethod
	}
	if method == gpp.MethodConnectorTools {
		for _, t := range h.types {
			if t.Type == p.Type || p.Type == "" && len(h.types) == 1 {
				if local := h.drivers[t.Type].EndpointTools; local != nil {
					var v gpp.ToolsParams
					if json.Unmarshal(raw, &v) != nil {
						return nil, badParams
					}
					definitions, err := local(v, slices.Clone(t.Tools))
					return safe(gpp.ToolsResult{Tools: definitions}, err)
				}
				return gpp.ToolsResult{Tools: t.Tools}, nil
			}
		}
		return nil, badParams
	}
	d, ok := h.drivers[p.Connection.Type]
	if !ok {
		return nil, badParams
	}
	switch method {
	case gpp.MethodConnectorSupportsTool:
		var v gpp.SupportsToolParams
		if json.Unmarshal(raw, &v) != nil {
			return nil, badParams
		}
		if d.Supports != nil {
			return d.Supports(v), nil
		}
		out := gpp.SupportsToolResult{Supported: []string{}}
		for _, name := range d.Tools {
			if slices.Contains(v.Tools, name) {
				out.Supported = append(out.Supported, name)
			}
		}
		return out, nil
	case gpp.MethodConnectorClassify:
		var v gpp.ClassifyParams
		if json.Unmarshal(raw, &v) != nil || !d.accepts(v.Call.Tool, v.Call.Template) {
			return nil, badParams
		}
		return d.Classify(v), nil
	case gpp.MethodConnectorDescribeAction:
		var v gpp.DescribeActionParams
		if json.Unmarshal(raw, &v) != nil || !d.accepts(v.Call.Tool, v.Call.Template) {
			return nil, badParams
		}
		return d.Preview(v), nil
	}
	if p.CallToken == "" || p.TimeoutMs < 0 || p.TimeoutMs > int64((1<<63-1)/time.Millisecond) {
		return nil, badParams
	}
	if p.TimeoutMs > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(p.TimeoutMs)*time.Millisecond)
		defer cancel()
	}
	s := Session{Home: h.home, UserHome: h.userHome, Protected: h.protected, Secret: func(ctx context.Context, field string) (string, error) {
		data, err := h.peer.Call(ctx, gpp.MethodSecretsGet, gpp.SecretFieldParams{CallToken: p.CallToken, Field: field})
		var v gpp.SecretResult
		if err != nil || json.Unmarshal(data, &v) != nil || v.Encoding != "utf8" {
			return "", PublicError("Secret unavailable.")
		}
		return v.Value, nil
	}}
	s.Login = func(ctx context.Context, username string) (string, string, error) {
		return databaseLogin(ctx, h.peer.Call, p.CallToken, p.Connection.SecretFields, username)
	}
	s.SignSSH = func(ctx context.Context, req gpp.SecretSSHCertParams) (gpp.SecretSSHCertResult, error) {
		req.CallToken = p.CallToken
		raw, err := h.peer.Call(ctx, gpp.MethodSecretsSSHCertificate, req)
		var cert gpp.SecretSSHCertResult
		if err != nil || json.Unmarshal(raw, &cert) != nil || cert.Certificate == "" {
			return cert, PublicError("SSH certificate unavailable.")
		}
		return cert, nil
	}
	s.Acquire = func(ctx context.Context, key string, n int) (bool, error) {
		raw, err := h.peer.Call(ctx, gpp.MethodQuotaAcquire, gpp.QuotaAcquireParams{CallToken: p.CallToken, Key: key, PermitsPerMinute: n})
		var v gpp.QuotaAcquireResult
		if err != nil || json.Unmarshal(raw, &v) != nil {
			return false, PublicError("Could not acquire service quota.")
		}
		return v.Granted, nil
	}
	s.CallerScope = func(ctx context.Context) (string, error) {
		raw, err := h.peer.Call(ctx, gpp.MethodCallerScope, map[string]string{"callToken": p.CallToken})
		var v struct{ Scope string }
		if err != nil || json.Unmarshal(raw, &v) != nil || v.Scope == "" {
			return "", PublicError("Caller identity is unavailable.")
		}
		return v.Scope, nil
	}
	s.Seal = func(ctx context.Context, purpose string, payload json.RawMessage, ttl int64) (string, error) {
		raw, err := h.peer.Call(ctx, gpp.MethodHandlesSeal, gpp.HandlesSealParams{CallToken: p.CallToken, Purpose: purpose, Payload: payload, TTLSeconds: ttl})
		var v gpp.HandlesSealResult
		if err != nil || json.Unmarshal(raw, &v) != nil || v.Handle == "" {
			return "", PublicError("Unable to issue a connection handle.")
		}
		return v.Handle, nil
	}
	s.Open = func(ctx context.Context, purpose, handle string) (json.RawMessage, error) {
		raw, err := h.peer.Call(ctx, gpp.MethodHandlesOpen, gpp.HandlesOpenParams{CallToken: p.CallToken, Purpose: purpose, Handle: handle})
		var v gpp.HandlesOpenResult
		if err != nil || json.Unmarshal(raw, &v) != nil || len(v.Payload) == 0 {
			return nil, PublicError("Invalid or expired connection handle.")
		}
		return v.Payload, nil
	}
	s.Mask = func(ctx context.Context, tree json.RawMessage) (json.RawMessage, error) {
		raw, err := h.peer.Call(ctx, gpp.MethodMaskPreview, gpp.MaskPreviewParams{CallToken: p.CallToken, Tree: tree})
		var v gpp.MaskPreviewResult
		if err != nil || json.Unmarshal(raw, &v) != nil || len(v.Tree) == 0 {
			return nil, PublicError("Unable to mask result.")
		}
		return v.Tree, nil
	}
	s.Taint = func(value string) error {
		if len(value) > gpp.MaxTaintChars {
			return PublicError("Derived credential exceeds masking limit.")
		}
		return h.peer.Notify(gpp.MethodTaintAdd, gpp.TaintAddParams{CallToken: p.CallToken, Value: value})
	}
	// Several drivers collapse dial failures into a generic test error.
	// Preserve the SSH trust challenge at the transport boundary, only for
	// an explicit connection test. Concurrent dial attempts share one slot.
	var tunnelKey chan gpp.TestConfirmation
	if method == gpp.MethodConnectorTest {
		tunnelKey = make(chan gpp.TestConfirmation, 1)
		s.confirmTunnel = func(challenge gpp.TestConfirmation) {
			var host gpp.AutoTrustedHostKey
			if json.Unmarshal(challenge.Data, &host) != nil || !json.Valid(challenge.ConfigPatch) {
				return
			}
			host.Tunnel = true
			challenge.Data, _ = json.Marshal(host)
			challenge.ConfigPatch, _ = json.Marshal(map[string]json.RawMessage{"sshTunnel": challenge.ConfigPatch})
			select {
			case tunnelKey <- challenge:
			default:
			}
		}
	}
	s.Do = transport(ctx, p.Connection, p.Egress, s)
	s.Dial = databaseDial(p.Connection, p.Egress, s)
	switch p.Connection.Type {
	case "opensearch", "logs", "cloudwatch", "athena", "redshift", "aws", "s3", "dynamodb":
		s.DoAWS = awsTransport(ctx, p.Egress, s)
	}
	switch method {
	case gpp.MethodConnectorBrowseFiles:
		var v gpp.BrowseFilesParams
		if json.Unmarshal(raw, &v) != nil {
			return nil, badParams
		}
		if d.BrowseFiles != nil {
			return d.BrowseFiles(ctx, s, v), nil
		}
	case gpp.MethodConnectorResources:
		var v gpp.TestParams
		if json.Unmarshal(raw, &v) != nil {
			return nil, badParams
		}
		if d.Resources != nil {
			return safe(d.Resources(ctx, s, v))
		}
	case gpp.MethodConnectorReadResource:
		var v gpp.ReadResourceParams
		if json.Unmarshal(raw, &v) != nil {
			return nil, badParams
		}
		if d.ReadResource != nil {
			return safe(d.ReadResource(ctx, s, v))
		}
	case gpp.MethodConnectorExecute:
		var v gpp.ExecuteParams
		if json.Unmarshal(raw, &v) != nil || !d.accepts(v.Tool, v.Template) {
			return nil, badParams
		}
		return safe(d.Execute(ctx, s, v))
	case gpp.MethodConnectorTest, gpp.MethodConnectorHealth, gpp.MethodConnectorDiscoverDatabases, gpp.MethodConnectorDiscoverProjects:
		var v gpp.TestParams
		if json.Unmarshal(raw, &v) != nil {
			return nil, badParams
		}
		if method == gpp.MethodConnectorTest {
			result := d.Test(ctx, s, v)
			select {
			case challenge := <-tunnelKey:
				return gpp.TestResult{NeedsConfirmation: &challenge}, nil
			default:
				return result, nil
			}
		}
		if method == gpp.MethodConnectorDiscoverDatabases {
			if d.DiscoverDatabases == nil {
				return nil, unknownMethod
			}
			return d.DiscoverDatabases(ctx, s, v), nil
		}
		if method == gpp.MethodConnectorDiscoverProjects {
			if d.DiscoverProjects == nil {
				return nil, unknownMethod
			}
			return d.DiscoverProjects(ctx, s, v), nil
		}
		if d.Health != nil {
			return d.Health(ctx, s, v), nil
		}
	case gpp.MethodConnectorPrepare:
		var v gpp.PrepareParams
		if json.Unmarshal(raw, &v) != nil || !d.accepts(v.Call.Tool, v.Call.Template) {
			return nil, badParams
		}
		if d.Prepare != nil {
			return safe(d.Prepare(ctx, s, v))
		}
	case gpp.MethodConnectorDescribe:
		var v gpp.DescribeConnectionParams
		if json.Unmarshal(raw, &v) != nil {
			return nil, badParams
		}
		if d.Describe != nil {
			return safe(d.Describe(ctx, s, v))
		}
	case gpp.MethodConnectorSuggest:
		var v gpp.SuggestParams
		if json.Unmarshal(raw, &v) != nil {
			return nil, badParams
		}
		if d.Suggest != nil {
			return d.Suggest(ctx, s, v), nil
		}
	}
	return nil, unknownMethod
}

func safe(v any, err error) (any, error) {
	if err == nil {
		return v, nil
	}
	var public PublicError
	msg := "Connector operation failed."
	code := gpp.ErrCodeConnectorError
	switch {
	case errors.Is(err, context.Canceled):
		code = gpp.ErrCodeCancelled
		msg = "Operation cancelled."
	case errors.Is(err, context.DeadlineExceeded):
		code = gpp.ErrCodeDeadlineExceeded
		msg = "Operation timed out."
	case errors.As(err, &public):
		msg = string(public)
	}
	return nil, &gpp.RPCError{Code: code, Message: msg}
}

// A binding is supplied by the trusted core, never by tool arguments. Keep
// dynamic operations separate from the static contract and require the
// driver to revalidate its binding against the connection before use.
func (d Driver) accepts(name string, b *gpp.TemplateBinding) bool {
	if b == nil {
		return slices.Contains(d.Tools, name)
	}
	return d.TemplateCompile != nil && name != "" && !slices.Contains(d.Tools, name) && b.TemplateID != "" && b.Version > 0 && len(b.Binding) > 0 && string(b.Binding) != "null"
}
