package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/vault"
)

func TestMCPInitializeResourcesPromptsAndZeroSecretFlow(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	eng, err := ops.Open(ops.Config{HomeDir: t.TempDir(), DisableSandbox: true})
	if err != nil {
		t.Fatalf("ops.Open: %v", err)
	}
	defer eng.Close(ctx)

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()

	errCh := make(chan error, 1)
	go func() {
		errCh <- ServeSession(ctx, eng, nil, c2sR, s2cW, SessionOptions{
			ClientName:   "codex",
			EndpointSlug: "default",
		})
	}()

	reader := bufio.NewReader(s2cR)
	rpc := func(id int, method string, params any) map[string]any {
		t.Helper()
		b, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  method,
			"params":  params,
		})
		if _, err := c2sW.Write(append(b, '\n')); err != nil {
			t.Fatalf("write %s: %v", method, err)
		}
		line, err := reader.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read %s: %v", method, err)
		}
		var resp map[string]any
		if err := json.Unmarshal(line, &resp); err != nil {
			t.Fatalf("decode %s: %v", method, err)
		}
		if resp["error"] != nil {
			t.Fatalf("rpc error on %s: %v", method, resp["error"])
		}
		return resp["result"].(map[string]any)
	}

	// 1. Initialize negotiates 2026-07-28 and returns clear repo-onboarding instructions.
	initRes := rpc(1, "initialize", map[string]any{
		"protocolVersion": "2026-07-28",
		"clientInfo":      map[string]any{"name": "codex", "version": "1.0.0"},
		"capabilities": map[string]any{
			"extensions": map[string]any{UIExtensionKey: map[string]any{}},
		},
	})
	if initRes["protocolVersion"] != "2026-07-28" {
		t.Fatalf("unexpected protocolVersion: %v", initRes["protocolVersion"])
	}
	instr, _ := initRes["instructions"].(string)
	if !strings.Contains(instr, "scan_repo_connectors") || !strings.Contains(instr, "‹masked›") {
		t.Fatalf("expected onboarding & masking instructions, got %q", instr)
	}

	// 2. resources/read returns CSP-strict MCP App HTML with sha256 hashes.
	resRead := rpc(2, "resources/read", map[string]any{"uri": URIApprovalCard})
	contents := resRead["contents"].([]any)
	first := contents[0].(map[string]any)
	if first["mimeType"] != MCPAppMimeType {
		t.Fatalf("unexpected mimeType: %v", first["mimeType"])
	}
	if !strings.Contains(first["text"].(string), "approval-card") {
		t.Fatalf("expected approval-card HTML")
	}

	// 3. prompts/get returns grai_setup_repo prompt.
	promptRes := rpc(3, "prompts/get", map[string]any{"name": "grai_setup_repo", "arguments": map[string]string{"path": "/tmp/myrepo"}})
	if len(promptRes["messages"].([]any)) == 0 {
		t.Fatalf("expected prompt messages")
	}

	// 4. tools/list lists model-visible & app-only tools.
	toolsRes := rpc(4, "tools/list", map[string]any{})
	tools := toolsRes["tools"].([]any)
	if len(tools) < 25 {
		t.Fatalf("expected >= 25 tools, got %d", len(tools))
	}

	// 5. scan_repo_connectors discovers postgres without leaking secret.
	repo := t.TempDir()
	_ = os.WriteFile(filepath.Join(repo, ".env"), []byte("DATABASE_URL=postgres://u:TopSecretMCP99@127.0.0.1:5432/db\n"), 0o600)
	scanCall := rpc(5, "tools/call", map[string]any{
		"name":      "scan_repo_connectors",
		"arguments": map[string]any{"path": repo},
	})
	rawScan, _ := json.Marshal(scanCall)
	if strings.Contains(string(rawScan), "TopSecretMCP99") {
		t.Fatalf("scan_repo_connectors leaked secret!")
	}

	// 6. connection_form_save widget tool rejects plaintext loopback_value but accepts WebCrypto envelope!
	ftRes := rpc(6, "tools/call", map[string]any{
		"name":      "connection_form_ticket",
		"arguments": map[string]any{"type": "postgres"},
	})
	ftSC := ftRes["structuredContent"].(map[string]any)
	ticketID := ftSC["ticket"].(string)
	rawJWK := ftSC["ephemeralPublicKey"].(map[string]any)
	jwk := map[string]string{}
	for k, v := range rawJWK {
		jwk[k] = v.(string)
	}

	// Plaintext must fail in widget mode:
	plainSave := rpc(7, "tools/call", map[string]any{
		"name": "connection_form_save",
		"arguments": map[string]any{
			"name": "bad-pg", "type": "postgres", "env": "dev",
			"config": map[string]any{"connection": map[string]any{"host": "127.0.0.1", "port": 5432, "database": "d"}},
			"secrets": map[string]any{
				"/credentials/password": map[string]any{"source": "loopback_value", "value": "plain"},
			},
		},
	})
	if plainSave["isError"] != true {
		t.Fatalf("expected connection_form_save to reject plaintext loopback_value in widget mode")
	}

	// WebCrypto envelope succeeds:
	env, err := vault.EncryptWidgetEnvelopeJWK(jwk, ticketID, "/credentials/password", []byte("WidgetSecret42!"))
	if err != nil {
		t.Fatal(err)
	}
	okSave := rpc(8, "tools/call", map[string]any{
		"name": "connection_form_save",
		"arguments": map[string]any{
			"name": "good-pg", "type": "postgres", "env": "dev", "ticket": ticketID,
			"config": map[string]any{"connection": map[string]any{"host": "127.0.0.1", "port": 5432, "database": "d"}},
			"secrets": map[string]any{
				"/credentials/password": map[string]any{"source": "encrypted_envelope", "envelope": env},
			},
		},
	})
	if okSave["isError"] == true {
		t.Fatalf("expected WebCrypto connection_form_save to succeed, got %v", okSave)
	}

	_ = c2sW.Close()
	if err := <-errCh; err != nil {
		t.Fatalf("ServeSession returned error: %v", err)
	}
}
