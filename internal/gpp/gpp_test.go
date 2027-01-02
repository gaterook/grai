package gpp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/canonical"
)

func TestAll55GoldenFilesRoundTrip(t *testing.T) {
	goldenDir := filepath.Join("..", "..", "testdata", "gpp")
	entries, err := os.ReadDir(goldenDir)
	if err != nil {
		t.Fatalf("read testdata/gpp: %v", err)
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			files = append(files, e.Name())
		}
	}
	if len(files) != 55 {
		t.Fatalf("expected 55 golden files, found %d", len(files))
	}

	for _, name := range files {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(goldenDir, name))
			if err != nil {
				t.Fatal(err)
			}
			var env Envelope
			if err := json.Unmarshal(raw, &env); err != nil {
				t.Fatalf("unmarshal envelope: %v", err)
			}
			if env.JSONRPC != "2.0" {
				t.Fatalf("jsonrpc = %q, want 2.0", env.JSONRPC)
			}

			// Round-trip typed inner payload for every single one of the 55 golden files!
			var reEncoded Envelope
			reEncoded.JSONRPC = env.JSONRPC
			reEncoded.ID = env.ID
			reEncoded.Method = env.Method
			reEncoded.Error = env.Error

			if len(env.Params) > 0 {
				reEncoded.Params = roundTripPayload(t, name, env.Params)
			} else if len(env.Result) > 0 {
				reEncoded.Result = roundTripPayload(t, name, env.Result)
			}

			outBytes, err := json.Marshal(reEncoded)
			if err != nil {
				t.Fatalf("marshal envelope: %v", err)
			}
			gotCanon, err := canonical.MarshalJSONRaw(outBytes)
			if err != nil {
				t.Fatalf("canonical actual: %v", err)
			}
			wantCanon, err := canonical.MarshalJSONRaw(raw)
			if err != nil {
				t.Fatalf("canonical expected: %v", err)
			}
			if string(gotCanon) != string(wantCanon) {
				t.Fatalf("canonical round-trip mismatch for %s:\ngot:  %s\nwant: %s", name, gotCanon, wantCanon)
			}
		})
	}
}

func roundTripPayload(t *testing.T, name string, raw json.RawMessage) json.RawMessage {
	t.Helper()
	var target any
	switch name {
	case "host-hello.request.json":
		target = &HelloParams{}
	case "host-hello.result.json":
		target = &HelloResult{}
	case "plugin-load.request.json":
		target = &LoadParams{}
	case "plugin-load.result.json", "plugin-load.module-result.json":
		target = &LoadedResult{}
	case "connector-execute.request.json", "connector-execute.approved-request.json", "connector-execute.module-request.json":
		target = &ExecuteParams{}
	case "connector-execute.result.json", "connector-execute.table-result.json":
		target = &ToolResult{}
	case "connector-test.request.json":
		target = &TestParams{}
	case "connector-test.result.json":
		target = &TestResult{}
	case "connector-suggest.request.json":
		target = &SuggestParams{}
	case "connector-suggest.result.json":
		target = &Suggestions{}
	case "connector-classify.request.json":
		target = &ClassifyParams{}
	case "connector-classify.result.json":
		target = &Classification{}
	case "connector-describeAction.request.json":
		target = &DescribeActionParams{}
	case "connector-describeAction.result.json":
		target = &ActionPreview{}
	case "connector-tools.request.json", "connector-tools.module-request.json":
		target = &ToolsParams{}
	case "connector-tools.result.json":
		target = &ToolsResult{}
	case "connector-toolsChanged.notification.json":
		target = &map[string]any{}
	case "connector-prepare.request.json":
		target = &PrepareParams{}
	case "connector-prepare.result.json", "connector-prepare.rejected.json":
		target = &PreparedAction{}
	case "connector-describe.request.json":
		target = &DescribeConnectionParams{}
	case "connector-describe.result.json":
		target = &DescribeConnectionResult{}
	case "connector-supportsTool.request.json":
		target = &SupportsToolParams{}
	case "connector-supportsTool.result.json":
		target = &SupportsToolResult{}
	case "template-compile.request.json", "template-preview.request.json":
		target = &TemplateParams{}
	case "template-compile.result.json":
		target = &CompileResult{}
	case "secrets-get.request.json":
		target = &SecretFieldParams{}
	case "secrets-get.result.json", "secrets-get.binary-result.json":
		target = &SecretResult{}
	case "secrets-login.result.json":
		target = &SecretLoginResult{}
	case "secrets-meta.result.json":
		target = &SecretMetaResult{}
	case "secrets-sshCertificate.request.json":
		target = &SecretSSHCertParams{}
	case "taint-add.notification.json":
		target = &TaintAddParams{}
	case "handles-seal.request.json":
		target = &HandlesSealParams{}
	case "log.notification.json":
		target = &LogParams{}
	case "quota-acquire.request.json":
		target = &QuotaAcquireParams{}
	case "quota-acquire.result.json":
		target = &QuotaAcquireResult{}
	case "mask-preview.request.json":
		target = &MaskPreviewParams{}
	case "mask-preview.result.json":
		target = &MaskPreviewResult{}
	case "call-progress.notification.json":
		target = &ProgressParams{}
	case "call-clientLog.notification.json":
		target = &ClientLogParams{}
	case "cancel.notification.json":
		target = &CancelParams{}
	case "connection-invalidate.notification.json":
		target = &InvalidateParams{}
	default:
		t.Fatalf("unhandled golden file %s", name)
	}
	if err := json.Unmarshal(raw, target); err != nil {
		t.Fatalf("unmarshal %s into %T: %v", name, target, err)
	}
	out, err := json.Marshal(target)
	if err != nil {
		t.Fatalf("marshal %s from %T: %v", name, target, err)
	}
	return out
}

// ── Mock Pipe Bidirectional RPC Tests ───────────────────────────────────────────────────────────

type mockSecretProvider struct {
	secrets map[string]string
}

func (m *mockSecretProvider) GetSecret(_ context.Context, _, field string) (ResolvedSecret, error) {
	v, ok := m.secrets[field]
	if !ok {
		return ResolvedSecret{}, errors.New("missing secret")
	}
	return ResolvedSecret{Text: []byte(v), Version: "v1"}, nil
}

func (m *mockSecretProvider) GetLogin(_ context.Context, _, field string) (ResolvedLogin, error) {
	v, ok := m.secrets[field]
	if !ok {
		return ResolvedLogin{}, errors.New("missing login")
	}
	return ResolvedLogin{Username: "svc", Password: []byte(v), Version: "v1"}, nil
}

func (m *mockSecretProvider) GetMeta(_ context.Context, _, field string) (SecretMetaResult, error) {
	_, ok := m.secrets[field]
	return SecretMetaResult{Set: ok, Source: "local", Version: "v1"}, nil
}

type recordingTaint struct {
	mu     sync.Mutex
	values []string
}

func (t *recordingTaint) Add(v string) {
	t.mu.Lock()
	t.values = append(t.values, v)
	t.mu.Unlock()
}
func (t *recordingTaint) AddBytes(b []byte)         { t.Add(string(b)) }
func (t *recordingTaint) AddLogin(_, p string)      { t.Add(p) }
func (t *recordingTaint) list() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]string, len(t.values))
	copy(out, t.values)
	return out
}

type funcHandler struct {
	req   func(ctx context.Context, method string, params json.RawMessage) (any, error)
	notif func(method string, params json.RawMessage)
}

func (f funcHandler) HandleRequest(ctx context.Context, m string, p json.RawMessage) (any, error) {
	return f.req(ctx, m, p)
}
func (f funcHandler) HandleNotification(m string, p json.RawMessage) {
	if f.notif != nil {
		f.notif(m, p)
	}
}

func TestBidirectionalSecretsAndTaintOrderingAndOverflow(t *testing.T) {
	coreToHostR, coreToHostW := io.Pipe()
	hostToCoreR, hostToCoreW := io.Pipe()

	reg := NewSecretCallbackRegistry()
	var strayLines []string
	var strayMu sync.Mutex

	corePeer := NewPeer(hostToCoreR, coreToHostW, reg.HandlerForHost(1, nil, nil), PeerOptions{
		HostIDs: false,
		OnStrayLine: func(line string) {
			strayMu.Lock()
			strayLines = append(strayLines, line)
			strayMu.Unlock()
		},
	}).Start()
	defer corePeer.Close()

	var hostPeer *JsonRpcPeer
	hostPeer = NewPeer(coreToHostR, hostToCoreW, funcHandler{
		req: func(ctx context.Context, method string, params json.RawMessage) (any, error) {
			switch method {
			case MethodConnectorExecute:
				var ep ExecuteParams
				if err := json.Unmarshal(params, &ep); err != nil {
					return nil, err
				}
				switch ep.Tool {
				case "test_order":
					// Write stray stdout line first to verify resilience.
					_, _ = hostToCoreW.Write([]byte("native library warning: hello\n"))
					// Fetch secret back from core!
					rawSec, err := hostPeer.Call(ctx, MethodSecretsGet, SecretFieldParams{
						CallToken: ep.CallToken,
						Field:     "/apiToken",
					})
					if err != nil {
						return nil, err
					}
					var sr SecretResult
					_ = json.Unmarshal(rawSec, &sr)
					// Try unauthorized field -> must fail with SECRET_DENIED.
					_, err = hostPeer.Call(ctx, MethodSecretsGet, SecretFieldParams{
						CallToken: ep.CallToken,
						Field:     "/otherField",
					})
					var rpcErr *RPCError
					if !errors.As(err, &rpcErr) || rpcErr.Code != ErrCodeSecretDenied {
						return nil, errors.New("expected SECRET_DENIED for undeclared field")
					}
					// Send taint/add IMMEDIATELY before returning response.
					_ = hostPeer.Notify(MethodTaintAdd, TaintAddParams{
						CallToken: ep.CallToken,
						Value:     "derived-oauth-token-" + sr.Value,
					})
					return ToolResult{Content: []Content{TextContent("ok")}}, nil

				case "test_taint_overflow":
					for i := 0; i <= MaxTaints; i++ {
						_ = hostPeer.Notify(MethodTaintAdd, TaintAddParams{
							CallToken: ep.CallToken,
							Value:     "derived-secret-value",
						})
					}
					return ToolResult{Content: []Content{TextContent("should be rejected")}}, nil

				case "test_cancel":
					<-ctx.Done()
					return nil, &RPCError{Code: ErrCodeCancelled, Message: "Cancelled"}
				}
			}
			return nil, &RPCError{Code: ErrCodeMethodNotFound, Message: "unknown"}
		},
	}, PeerOptions{HostIDs: true}).Start()
	defer hostPeer.Close()

	// 1. Test secrets/get + taint/add strict ordering BEFORE response delivery.
	taint := &recordingTaint{}
	permit, err := reg.Open(1, "mod@1.0.0", "c1", "call1", []string{"/apiToken"},
		&mockSecretProvider{secrets: map[string]string{"/apiToken": "tok-xyz"}}, nil, taint, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	rawRes, err := corePeer.Call(context.Background(), MethodConnectorExecute, ExecuteParams{
		Generation: "mod@1.0.0",
		CallID:     "call1",
		CallToken:  permit.Token(),
		Tool:       "test_order",
		Arguments:  json.RawMessage(`{}`),
		Connection: ConnectionConfig{ID: "c1", Name: "db", Type: "http", Env: EnvDev},
	})
	if err != nil {
		t.Fatalf("execute test_order: %v", err)
	}
	// Immediately upon return (no sleep!), derived token MUST already be in taint!
	gotTaints := taint.list()
	foundDerived := false
	for _, tv := range gotTaints {
		if tv == "derived-oauth-token-tok-xyz" {
			foundDerived = true
		}
	}
	if !foundDerived {
		t.Fatalf("taint/add did not complete before response delivery: got %v", gotTaints)
	}
	if permit.TaintOverLimit() {
		t.Fatal("unexpected taint overflow")
	}
	if len(rawRes) == 0 {
		t.Fatal("empty result")
	}
	permit.Close()

	// Stray stdout line captured without breaking conversation.
	strayMu.Lock()
	if len(strayLines) != 1 || !strings.Contains(strayLines[0], "native library warning") {
		t.Fatalf("expected stray line captured, got %v", strayLines)
	}
	strayMu.Unlock()

	// 2. Test taint overflow fail-closed flag.
	taint2 := &recordingTaint{}
	permit2, err := reg.Open(1, "mod@1.0.0", "c1", "call2", nil, nil, nil, taint2, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	_, err = corePeer.Call(context.Background(), MethodConnectorExecute, ExecuteParams{
		Generation: "mod@1.0.0",
		CallID:     "call2",
		CallToken:  permit2.Token(),
		Tool:       "test_taint_overflow",
		Arguments:  json.RawMessage(`{}`),
		Connection: ConnectionConfig{ID: "c1", Name: "db", Type: "http", Env: EnvDev},
	})
	if err != nil {
		t.Fatalf("execute test_taint_overflow: %v", err)
	}
	if !permit2.TaintOverLimit() {
		t.Fatal("expected TaintOverLimit() == true after 65 taint/add notifications")
	}
	permit2.Close()

	// 3. Test $/cancel propagation.
	cancelCtx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	_, err = corePeer.Call(cancelCtx, MethodConnectorExecute, ExecuteParams{
		Generation: "mod@1.0.0",
		CallID:     "call3",
		CallToken:  "ct_none",
		Tool:       "test_cancel",
		Arguments:  json.RawMessage(`{}`),
		Connection: ConnectionConfig{ID: "c1", Name: "db", Type: "http", Env: EnvDev},
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on cancelled call, got %v", err)
	}
}

func TestSecretReadBudgetLimit(t *testing.T) {
	reg := NewSecretCallbackRegistry()
	permit, err := reg.Open(1, "p@1", "c1", "tc1", []string{"/pw"},
		&mockSecretProvider{secrets: map[string]string{"/pw": "secret-val"}}, nil, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer permit.Close()

	h := reg.HandlerForHost(1, nil, nil)
	params, _ := json.Marshal(SecretFieldParams{CallToken: permit.Token(), Field: "/pw"})
	for i := 0; i < MaxSecretReads; i++ {
		if _, err := h.HandleRequest(context.Background(), MethodSecretsGet, params); err != nil {
			t.Fatalf("read %d failed: %v", i+1, err)
		}
	}
	// 17th read must fail with SECRET_DENIED.
	_, err = h.HandleRequest(context.Background(), MethodSecretsGet, params)
	var rpcErr *RPCError
	if !errors.As(err, &rpcErr) || rpcErr.Code != ErrCodeSecretDenied {
		t.Fatalf("expected SECRET_DENIED on 17th read, got %v", err)
	}

	// Wrong hostInstance must fail with SECRET_DENIED.
	h2 := reg.HandlerForHost(2, nil, nil)
	_, err = h2.HandleRequest(context.Background(), MethodSecretsGet, params)
	if !errors.As(err, &rpcErr) || rpcErr.Code != ErrCodeSecretDenied {
		t.Fatalf("expected SECRET_DENIED for foreign host instance, got %v", err)
	}
}

func TestMacSandboxProfileAlwaysDeniesVault(t *testing.T) {
	for _, mode := range []SandboxProfileMode{SandboxStandard, SandboxTrustedFirstParty} {
		profile := BuildMacSandboxProfile("/Users/test/.grai", "/Users/test", "/Users/test/.grai/plugin-data/sql",
			HostSpec{
				ID:            "sql",
				JarPath:       "/Users/test/.grai/plugins/sql/sql.jar",
				SandboxMode:   mode,
				ReadOnlyPaths: []string{"/Users/test/.grai/vault"}, // even if maliciously requested!
			}, []int{7465, 7466})

		vaultDenyIdx := strings.LastIndex(profile, "(deny file-read* file-write*\n  (subpath \"/Users/test/.grai/vault\")")
		allowIdx := strings.LastIndex(profile, "(allow file-read* (subpath \"/Users/test/.grai/vault\")")
		if vaultDenyIdx < 0 {
			t.Fatalf("mode %s: missing final vault denial in SBPL:\n%s", mode, profile)
		}
		if allowIdx > vaultDenyIdx {
			t.Fatalf("mode %s: vault allow appeared after vault deny!", mode)
		}
		for _, settings := range []string{"/Users/test/.codex", "/Users/test/.gemini", "/Users/test/Library/Application Support/Antigravity"} {
			if !strings.Contains(profile, "  (subpath \""+settings+"\")\n") {
				t.Errorf("mode %s: connectors can read the settings of an AI app in %s", mode, settings)
			}
		}
		if !strings.Contains(profile, `(remote ip "*:7465")`) || !strings.Contains(profile, `(local ip "*:7466")`) {
			t.Fatalf("mode %s: missing core port denials", mode)
		}
	}
}

func TestTaint24KiBCapAndSSHCertVaultFieldValidation(t *testing.T) {
	if MaxTaintChars != 24*1024 {
		t.Fatalf("expected MaxTaintChars=24576, got %d", MaxTaintChars)
	}
	reg := NewSecretCallbackRegistry()
	taint := &recordingTaint{}
	var gotParams SecretSSHCertParams
	services := &CallServices{
		SignSSHCert: func(_ context.Context, _ string, p SecretSSHCertParams) (SecretSSHCertResult, error) {
			gotParams = p
			return SecretSSHCertResult{Certificate: "ssh-ed25519-cert-v01@openssh.com AAAA", Serial: "42"}, nil
		},
	}
	permit, err := reg.Open(1, "ssh@2.1.1", "c1", "call1", []string{"/credentials/privateKey"}, nil, nil, taint, services, true)
	if err != nil {
		t.Fatal(err)
	}
	defer permit.Close()

	h := reg.HandlerForHost(1, nil, nil)

	// 20 KiB PEM key taint must NOT trip TaintOverLimit().
	pem20K := strings.Repeat("K", 20*1024)
	taintRaw, _ := json.Marshal(TaintAddParams{CallToken: permit.Token(), Value: pem20K})
	h.HandleNotification(MethodTaintAdd, taintRaw)
	if permit.TaintOverLimit() {
		t.Fatalf("20 KiB taint must NOT trip TaintOverLimit()")
	}

	// Vault SSH CA allowed fields succeed even when not in secretFields (they are non-secret vault config objects).
	for _, field := range []string{"/credentials/vault", "/jump/credentials/vault", "/sshTunnel/credentials/vault"} {
		reqRaw, _ := json.Marshal(SecretSSHCertParams{
			CallToken:  permit.Token(),
			Field:      field,
			PublicKey:  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5",
			Algorithm:  "Ed25519",
			Principal:  "deploy",
			TTLSeconds: 300,
			KeyID:      "gw:prod-vm:call1",
			Extensions: map[string]string{"permit-port-forwarding": ""},
		})
		res, err := h.HandleRequest(context.Background(), MethodSecretsSSHCertificate, reqRaw)
		if err != nil {
			t.Fatalf("expected %s to be allowed for secrets/sshCertificate, got %v", field, err)
		}
		certRes := res.(SecretSSHCertResult)
		if certRes.Serial != "42" || gotParams.KeyID != "gw:prod-vm:call1" {
			t.Fatalf("unexpected cert result=%+v params=%+v", certRes, gotParams)
		}
	}

	// Disallowed field must fail with ErrCodeSecretDenied.
	badRaw, _ := json.Marshal(SecretSSHCertParams{
		CallToken: permit.Token(),
		Field:     "/credentials/privateKey",
		PublicKey: "ssh-ed25519 AAAA",
		Algorithm: "Ed25519",
	})
	_, err = h.HandleRequest(context.Background(), MethodSecretsSSHCertificate, badRaw)
	var rpcErr *RPCError
	if !errors.As(err, &rpcErr) || rpcErr.Code != ErrCodeSecretDenied {
		t.Fatalf("expected SECRET_DENIED for non-vault field, got %v", err)
	}

	// Over 24 KiB taint MUST trip TaintOverLimit().
	overRaw, _ := json.Marshal(TaintAddParams{CallToken: permit.Token(), Value: strings.Repeat("Z", 25*1024)})
	h.HandleNotification(MethodTaintAdd, overRaw)
	if !permit.TaintOverLimit() {
		t.Fatalf("expected 25 KiB taint to trip TaintOverLimit()")
	}
}

// Q-04: a request or notification that makes the handler panic fails alone; the peer and
// the process keep serving.
func TestPeerSurvivesAPanickingHandler(t *testing.T) {
	var logged bytes.Buffer
	var logMu sync.Mutex
	log.SetOutput(writerFunc(func(p []byte) (int, error) {
		logMu.Lock()
		defer logMu.Unlock()
		return logged.Write(p)
	}))
	defer log.SetOutput(os.Stderr)
	aToB, aToBW := io.Pipe()
	bToA, bToAW := io.Pipe()
	caller := NewPeer(bToA, aToBW, funcHandler{req: func(context.Context, string, json.RawMessage) (any, error) { return nil, nil }}, PeerOptions{}).Start()
	defer caller.Close()
	server := NewPeer(aToB, bToAW, funcHandler{
		req: func(_ context.Context, method string, _ json.RawMessage) (any, error) {
			if method == "boom" {
				var s []int
				_ = s[len(method)]
			}
			return map[string]string{"ok": method}, nil
		},
		notif: func(string, json.RawMessage) { panic("hostile notification") },
	}, PeerOptions{}).Start()
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := caller.Call(ctx, "boom", map[string]any{})
	var rpcErr *RPCError
	if !errors.As(err, &rpcErr) || rpcErr.Code != ErrCodeInternalError || strings.Contains(rpcErr.Message, "index out of range") {
		t.Fatalf("panicking request: %v", err)
	}
	_ = caller.Notify("anything", map[string]any{})
	raw, err := caller.Call(ctx, "fine", map[string]any{})
	if err != nil || !strings.Contains(string(raw), "fine") {
		t.Fatalf("the peer stopped serving: %s %v", raw, err)
	}
	logMu.Lock()
	defer logMu.Unlock()
	if out := logged.String(); !strings.Contains(out, `the handler for "boom" panicked (runtime.boundsError)`) || !strings.Contains(out, `the handler for "anything" panicked (string)`) || strings.Contains(out, "hostile notification") {
		t.Fatalf("panic log: %s", out)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
