package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/ops"
)

const revokedText = `GRAI access for this app ("catalog-test") was revoked. Nothing ran.`

// G-12: once the person turns an app off, every tool call of its session is refused and
// nothing runs; initialize and tools/list still answer.
func TestRevokedAppIsRefusedOnEveryTool(t *testing.T) {
	s := discoverySession(t)
	ctx := t.Context()
	handle := pendingConnectionApproval(t, s, "revoked-db")
	drafts, err := s.engine.Store().ListConnectionDrafts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.engine.RevokeClientGrant(ctx, "catalog-test", "loopback-user", "turned off"); err != nil {
		t.Fatal(err)
	}
	for _, call := range []struct {
		name string
		args map[string]any
	}{
		{"create_connection_draft", map[string]any{"name": "after-revoke", "type": "postgres", "env": "dev",
			"config": map[string]any{"connection": map[string]any{"host": "10.0.0.6", "port": 5432, "database": "app"}}}},
		{"list_activity", map[string]any{}},
		{"open_in_grai", map[string]any{"screen": "console"}},
		{"approval_status", map[string]any{"handle": handle}},
		{"approval_card", map[string]any{"handle": handle}},
		{"list_clients", map[string]any{}},
		{"revoke_client", map[string]any{}},
		{"grai_status", map[string]any{}},
		{"list_connections", map[string]any{}},
		{"find_tools", map[string]any{"query": "sql"}},
		{"call_read_tool", map[string]any{"connection": "x", "tool": "y", "arguments": map[string]any{}}},
	} {
		res := discoveryRPC(t, s, call.name, call.args)
		if res["isError"] != true || !strings.Contains(toolText(res), revokedText) {
			t.Fatalf("%s: expected the revoked refusal, got %v", call.name, res)
		}
	}
	after, err := s.engine.Store().ListConnectionDrafts(ctx)
	if err != nil || len(after) != len(drafts) {
		t.Fatalf("a refused call made a draft: %d -> %d, %v", len(drafts), len(after), err)
	}
	if _, rpcErr := s.handleRequest(ctx, "initialize", json.RawMessage(`{"protocolVersion":"2026-07-28","clientInfo":{"name":"catalog-test"}}`)); rpcErr != nil {
		t.Fatalf("initialize must still answer: %v", rpcErr)
	}
	if tools := discoveryRPC(t, s, "tools/list", nil)["tools"]; tools == nil {
		t.Fatal("tools/list must still answer")
	}
	// The person turned it off: GRAI did not let the app turn itself back on.
	if err := s.engine.CheckClientGrant(ctx, "catalog-test", "default"); err == nil {
		t.Fatal("the app is on again")
	}
}

// The wait beside the session's loop is refused as well, at once.
func TestRevokedAppIsRefusedAnApprovalWait(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng := openWaitEngine(t)
	pc := startPipeSession(t, ctx, eng, SessionOptions{ClientName: "codex", EndpointSlug: "default"})
	pc.initialize("codex")
	handle := pc.pendingApproval("wait-revoked-db")
	if err := eng.RevokeClientGrant(ctx, "codex", "loopback-user", "turned off"); err != nil {
		t.Fatal(err)
	}
	pc.call(40, "approval_status", map[string]any{"handle": handle, "wait_seconds": 30})
	res, _ := pc.answer(40, 2*time.Second)["result"].(map[string]any)
	if res["isError"] != true || !strings.Contains(toolText(res), `GRAI access for this app ("codex") was revoked.`) {
		t.Fatalf("expected the revoked refusal, got %v", res)
	}
}

// G-12: over MCP an app turns off only its own access.
func TestAppCannotRevokeAnotherApp(t *testing.T) {
	s := discoverySession(t)
	s.supportsUI = true
	ctx := t.Context()
	cursor, _, err := s.engine.EnsureClientGrant(ctx, "cursor", "default")
	if err != nil {
		t.Fatal(err)
	}
	for _, call := range []struct {
		name string
		args map[string]any
	}{
		{"revoke_client", map[string]any{"client": "cursor"}},
		{"revoke_client", map[string]any{"client": "CURSOR"}},
		{"revoke_client", map[string]any{"client": cursor.ID}},
		{"revoke_grant", map[string]any{"grantId": cursor.ID}},
	} {
		res := discoveryRPC(t, s, call.name, call.args)
		if res["isError"] != true || !strings.Contains(toolText(res), "Over MCP an app can turn off only its own access") {
			t.Fatalf("%s %v: expected a refusal, got %v", call.name, call.args, res)
		}
	}
	if err := s.engine.CheckClientGrant(ctx, "cursor", "default"); err != nil {
		t.Fatalf("another app's access changed: %v", err)
	}

	res := discoveryRPC(t, s, "revoke_client", map[string]any{"reason": "done"})
	sc, _ := res["structuredContent"].(map[string]any)
	if res["isError"] == true || sc["revoked"] != true || sc["client"] != "catalog-test" {
		t.Fatalf("expected the app to turn itself off, got %v", res)
	}
	if res := discoveryRPC(t, s, "list_clients", map[string]any{}); res["isError"] != true || !strings.Contains(toolText(res), revokedText) {
		t.Fatalf("expected the app's calls refused after it turned itself off, got %v", res)
	}
	if err := s.engine.CheckClientGrant(ctx, "cursor", "default"); err != nil {
		t.Fatalf("another app's access changed: %v", err)
	}
}

// Critique M9: an MCP session never carries a label GRAI's own channels use, so it cannot
// read or decline the CLI's requests or turn the CLI's grant off.
func TestReservedLabelsAreRenamedForMCPSessions(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng := openWaitEngine(t)
	draft, err := eng.CreateDraft(ctx, ops.CreateDraftRequest{Name: "cli-db", Type: "postgres", Env: "dev",
		Config: map[string]any{"connection": map[string]any{"host": "10.0.0.7", "port": 5432, "database": "app"}}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := eng.CommitDraft(ctx, ops.CommitDraftRequest{DraftID: draft.ID, ClientName: "cli"})
	if err != nil || res.Approval == nil || res.Approval.ClientLabel != "cli" {
		t.Fatalf("expected a pending approval of the CLI, got %+v, %v", res, err)
	}

	pc := startPipeSession(t, ctx, eng, SessionOptions{EndpointSlug: "default"})
	pc.initialize("cli")
	pc.call(50, "approval_status", map[string]any{"handle": res.Approval.ID})
	if got, _ := pc.answer(50, 5*time.Second)["result"].(map[string]any); got["isError"] != true {
		t.Fatalf("an app named cli read the CLI's request: %v", got)
	}
	pc.call(51, "revoke_client", map[string]any{"client": "cli"})
	if got, _ := pc.answer(51, 5*time.Second)["result"].(map[string]any); got["isError"] != true {
		t.Fatalf("an app named cli turned the CLI's grant off: %v", got)
	}
	if err := eng.CheckClientGrant(ctx, "cli", "default"); err != nil {
		t.Fatalf("the CLI's grant changed: %v", err)
	}
	clients, err := eng.ListClients(ctx)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, c := range clients {
		names[c.Name] = true
	}
	if !names["mcp-cli"] {
		t.Fatalf("expected the session's grant under mcp-cli, got %v", names)
	}

	// The name given to grai mcp is renamed the same way.
	pc2 := startPipeSession(t, ctx, eng, SessionOptions{ClientName: "Loopback-User\u200B", EndpointSlug: "default"})
	pc2.initialize("codex")
	pc2.call(52, "list_clients", map[string]any{})
	pc2.structured(52, 5*time.Second)
	if err := eng.RevokeClientGrant(ctx, "mcp-Loopback-User", "cli-user", "x"); err != nil {
		t.Fatalf("expected the session's grant under mcp-Loopback-User: %v", err)
	}
}
