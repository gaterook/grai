package mcp

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/internal/vault"
)

// approveAsPerson approves a request the way GRAI's own signed-in page does: the
// person, not the MCP client, makes the decision.
func approveAsPerson(t *testing.T, ctx context.Context, eng *ops.Engine, handle, digest, comment string) store.Approval {
	t.Helper()
	ap, err := eng.DecideApproval(ctx, ops.DecideApprovalRequest{
		IDOrHandle:   handle,
		Decision:     "approve",
		DigestPrefix: digest,
		Comment:      comment,
		Via:          "app",
		Actor:        "loopback-user",
	})
	if err != nil {
		t.Fatalf("approve %s in GRAI: %v", handle, err)
	}
	return ap
}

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
	// The card cannot prove a person pressed Save: the connection waits for approval in GRAI.
	if okSC, _ := okSave["structuredContent"].(map[string]any); okSC["status"] != "pending_approval" || okSC["actionRequired"] != true {
		t.Fatalf("expected connection_form_save over MCP to wait for the person's approval, got %v", okSave)
	}
	if _, err := eng.GetConnectionDetail(ctx, "good-pg"); err == nil {
		t.Fatalf("connection_form_save over MCP must not create the connection before approval")
	}

	// A local file, an environment variable or a secret store is never read for an MCP caller.
	for i, src := range []map[string]any{
		{"source": "file", "path": "/etc/hosts"},
		{"source": "env", "envVar": "HOME"},
		{"source": "store", "ref": "vault://kv/data/app#password"},
	} {
		localSave := rpc(80+i, "tools/call", map[string]any{
			"name": "connection_form_save",
			"arguments": map[string]any{
				"name": "local-src-pg", "type": "postgres", "env": "dev", "ticket": ticketID,
				"config":  map[string]any{"connection": map[string]any{"host": "127.0.0.1", "port": 5432, "database": "d"}},
				"secrets": map[string]any{"/credentials/password": src},
			},
		})
		if localSave["isError"] != true {
			t.Fatalf("expected connection_form_save to refuse the %v secret source over MCP, got %v", src["source"], localSave)
		}
	}

	// 7. Codex regression: commit_connection_draft returns actionRequired, handle, approvalHandle,
	//    whatToConfirm, approvalsUrl, pendingCount, and userInstructions; approval_card works with BOTH
	//    canonical ap_... handle AND ah_... approvalHandle, and approval_card_action approves cleanly!
	eng.SetApprovalsURLFunc(func() (string, error) {
		return "http://127.0.0.1:41234/approvals", nil
	})

	draftRes := rpc(9, "tools/call", map[string]any{
		"name": "create_connection_draft",
		"arguments": map[string]any{
			"name": "pb-mongodb-dev",
			"type": "mongodb",
			"env":  "dev",
			"config": map[string]any{
				"advanced": map[string]any{"namespaceAllowlist": []string{"pb.*"}},
				"connection": map[string]any{
					"databases": []string{"pb"},
					"host":      "10.128.0.2",
					"mode":      "host",
					"port":      27017,
				},
			},
		},
	})
	draftID := draftRes["structuredContent"].(map[string]any)["id"].(string)

	commitRes := rpc(10, "tools/call", map[string]any{
		"name":      "commit_connection_draft",
		"arguments": map[string]any{"draft_id": draftID},
	})
	commitSC := commitRes["structuredContent"].(map[string]any)
	apID, _ := commitSC["handle"].(string)
	ahHandle, _ := commitSC["approvalHandle"].(string)
	if !strings.HasPrefix(apID, "ap_") || !strings.HasPrefix(ahHandle, "ah_") {
		t.Fatalf("expected ap_ handle and ah_ approvalHandle in commit_connection_draft, got %+v", commitSC)
	}
	if commitSC["actionRequired"] != true || commitSC["approvalsUrl"] == "" || commitSC["reviewUrl"] == "" || commitSC["whatToConfirm"] == "" || commitSC["userInstructions"] == "" {
		t.Fatalf("missing confirmation UX fields in commit_connection_draft: %+v", commitSC)
	}
	// Page addresses that reach the model carry no credentials and no one-time links.
	if commitSC["reviewUrl"] != "http://127.0.0.1:41234/approvals?id="+apID {
		t.Fatalf("expected the clean review address, got %v", commitSC["reviewUrl"])
	}
	if raw, _ := json.Marshal(commitRes); strings.Contains(string(raw), "token") || strings.Contains(string(raw), "/t/") {
		t.Fatalf("commit_connection_draft must not return a sign-in link: %s", raw)
	}

	// Simulate Codex calling approval_card using ah_... approvalHandle (exact live failure mode!).
	cardByAH := rpc(11, "tools/call", map[string]any{
		"name":      "approval_card",
		"arguments": map[string]any{"handle": ahHandle},
	})
	cardSC := cardByAH["structuredContent"].(map[string]any)
	if cardSC["handle"] != apID || cardSC["approvalHandle"] != ahHandle {
		t.Fatalf("approval_card by ah_ handle must return canonical ap_ handle AND matching approvalHandle: %+v", cardSC)
	}
	if cardSC["actionRequired"] != true || cardSC["approvalsUrl"] == "" || cardSC["whatToConfirm"] == "" || cardSC["userInstructions"] == "" {
		t.Fatalf("approval_card missing confirmation UX fields: %+v", cardSC)
	}

	// list_approvals and approval_status also include actionRequired, approvalsUrl, pendingCount, userInstructions.
	listAp := rpc(12, "tools/call", map[string]any{
		"name":      "list_approvals",
		"arguments": map[string]any{"status": "PENDING"},
	})
	listSC := listAp["structuredContent"].(map[string]any)
	if listSC["actionRequired"] != true || listSC["approvalsUrl"] == "" || listSC["userInstructions"] == "" {
		t.Fatalf("list_approvals missing confirmation UX fields: %+v", listSC)
	}

	statusAp := rpc(13, "tools/call", map[string]any{
		"name":      "approval_status",
		"arguments": map[string]any{"handle": ahHandle},
	})
	statusSC := statusAp["structuredContent"].(map[string]any)
	if statusSC["actionRequired"] != true || statusSC["approvalsUrl"] == "" || statusSC["whatToConfirm"] == "" || statusSC["userInstructions"] == "" {
		t.Fatalf("approval_status missing confirmation UX fields: %+v", statusSC)
	}

	// The card cannot approve: MCP carries the model's calls too. Only the person approves, in GRAI.
	digest := cardSC["digest"].(string)
	approveRes := rpc(14, "tools/call", map[string]any{
		"name": "approval_card_action",
		"arguments": map[string]any{
			"handle": apID,
			"action": "approve",
			"digest": digest[:12],
		},
	})
	if approveRes["isError"] != true {
		t.Fatalf("expected approval_card_action approve to be refused over MCP, got %+v", approveRes)
	}
	if ap, err := eng.GetApproval(ctx, apID); err != nil || ap.Status != store.ApprovalStatusPending {
		t.Fatalf("a refused approve must leave the request pending, got %+v, %v", ap, err)
	}
	approveAsPerson(t, ctx, eng, apID, digest[:12], "")
	doneStatus := rpc(15, "tools/call", map[string]any{
		"name":      "approval_status",
		"arguments": map[string]any{"handle": apID},
	})
	if sc := doneStatus["structuredContent"].(map[string]any); sc["status"] != "completed" {
		t.Fatalf("expected the person's approval in GRAI to complete the request, got %+v", sc)
	}

	_ = c2sW.Close()
	if err := <-errCh; err != nil {
		t.Fatalf("ServeSession returned error: %v", err)
	}
}

func TestMCPSingleEndpointProdAndDevFlow(t *testing.T) {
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
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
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

	// 1. Initialize instructions document GRAI's single unified endpoint model.
	initRes := rpc(1, "initialize", map[string]any{
		"protocolVersion": "2026-07-28",
		"clientInfo":      map[string]any{"name": "codex", "version": "1.0.0"},
	})
	instr, _ := initRes["instructions"].(string)
	if !strings.Contains(instr, "ONE single unified endpoint") {
		t.Fatalf("expected single-endpoint guidance in instructions, got %q", instr)
	}

	// 2. Stage & approve a PROD SQLite connection on the single default endpoint!
	prodDB := filepath.Join(t.TempDir(), "prod.sqlite")
	db, err := sql.Open("sqlite", prodDB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE prod_events (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL)`); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	_ = db.Close()
	draftRes := rpc(2, "tools/call", map[string]any{
		"name": "create_connection_draft",
		"arguments": map[string]any{
			"name":   "pb-sqlite-prod",
			"type":   "sqlite",
			"env":    "prod",
			"config": map[string]any{"connection": map[string]any{"file": prodDB}},
		},
	})
	draftID := draftRes["structuredContent"].(map[string]any)["id"].(string)

	commitRes := rpc(3, "tools/call", map[string]any{
		"name":      "commit_connection_draft",
		"arguments": map[string]any{"draft_id": draftID},
	})
	commitSC := commitRes["structuredContent"].(map[string]any)
	apID := commitSC["handle"].(string)

	cardRes := rpc(4, "tools/call", map[string]any{
		"name":      "approval_card",
		"arguments": map[string]any{"handle": apID},
	})
	cardSC := cardRes["structuredContent"].(map[string]any)
	if cardSC["environment"] != "prod" || cardSC["commentRequired"] != true {
		t.Fatalf("expected prod approval card with commentRequired=true, got %+v", cardSC)
	}
	digest := cardSC["digest"].(string)
	if ap := approveAsPerson(t, ctx, eng, apID, digest[:12], "approve prod connection"); ap.Status != store.ApprovalStatusCompleted {
		t.Fatalf("expected prod connection approval completed, got %+v", ap)
	}

	// 3. find_tools returns PROD connection tools on default endpoint.
	findRes := rpc(6, "tools/call", map[string]any{
		"name":      "find_tools",
		"arguments": map[string]any{"connection": "pb-sqlite-prod"},
	})
	findSC := findRes["structuredContent"].(map[string]any)
	if int(findSC["count"].(float64)) == 0 {
		t.Fatalf("expected prod tools from find_tools, got %+v", findSC)
	}

	// 4. call_read_tool executes cleanly on PROD connection through default (NO prod-isolation error!).
	if eng.Runtime().PluginHostJar != "" {
		readRes := rpc(7, "tools/call", map[string]any{
			"name": "call_read_tool",
			"arguments": map[string]any{
				"connection": "pb-sqlite-prod",
				"tool":       "sql_query",
				"arguments":  map[string]any{"connection": "pb-sqlite-prod", "sql": "SELECT 101 AS ok"},
			},
		})
		if readRes["isError"] == true {
			t.Fatalf("call_read_tool on PROD connection through default failed: %+v", readRes)
		}

		// A small catalog also advertises the native name and accepts the same SQL directly.
		list := rpc(20, "tools/list", map[string]any{})
		listRaw, _ := json.Marshal(list)
		if !strings.Contains(string(listRaw), `"name":"sql_query"`) {
			t.Fatal("missing direct sql_query on the small endpoint")
		}
		direct := rpc(21, "tools/call", map[string]any{
			"name": "sql_query", "arguments": map[string]any{"connection": "pb-sqlite-prod", "sql": "SELECT 802 AS marker"},
		})
		raw, _ := json.Marshal(direct)
		if direct["isError"] == true || !strings.Contains(string(raw), "802") {
			t.Fatalf("direct SQL read failed: %s", raw)
		}

		// 5. call_tool DML mutation on PROD returns pending approval with PROD environment, and completes after approve!
		mutRes := rpc(8, "tools/call", map[string]any{
			"name": "call_tool",
			"arguments": map[string]any{
				"connection": "pb-sqlite-prod",
				"tool":       "sql_execute",
				"arguments":  map[string]any{"connection": "pb-sqlite-prod", "sql": "INSERT INTO prod_events (body) VALUES ('ok')"},
			},
		})
		if mutRes["isError"] == true {
			t.Fatalf("unexpected error on PROD DML mutation: %+v", mutRes)
		}
		mutSC := mutRes["structuredContent"].(map[string]any)
		if mutSC["status"] != "pending_approval" {
			t.Fatalf("expected pending_approval for PROD mutation, got %+v", mutSC)
		}
		mutHandle := mutSC["handle"].(string)
		mutDigest := mutSC["digest"].(string)
		mutCard := rpc(9, "tools/call", map[string]any{
			"name":      "approval_card",
			"arguments": map[string]any{"handle": mutHandle},
		})["structuredContent"].(map[string]any)
		if mutCard["environment"] != "prod" || mutCard["commentRequired"] != true {
			t.Fatalf("expected PROD approval card on mutation, got %+v", mutCard)
		}
		approveAsPerson(t, ctx, eng, mutHandle, mutDigest[:12], "authorized prod migration")
		mutDone := rpc(10, "tools/call", map[string]any{
			"name":      "approval_status",
			"arguments": map[string]any{"handle": mutHandle},
		})["structuredContent"].(map[string]any)
		if mutDone["status"] != "completed" {
			t.Fatalf("expected PROD mutation completed on default endpoint, got %+v", mutDone)
		}
	}

	_ = c2sW.Close()
	if err := <-errCh; err != nil {
		t.Fatalf("ServeSession returned error: %v", err)
	}
}

func TestMCPInlineApprovalCardPrimaryInstructionsAndActivityDetail(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	eng, err := ops.Open(ops.Config{HomeDir: t.TempDir(), DisableSandbox: true})
	if err != nil {
		t.Fatalf("ops.Open: %v", err)
	}
	defer eng.Close(ctx)
	eng.SetApprovalsURLFunc(func() (string, error) {
		return "http://127.0.0.1:41999/approvals", nil
	})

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
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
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

	// 1. Initialize instructions prioritize inline approval_card and forbid shelling out to grai mcp.
	initRes := rpc(1, "initialize", map[string]any{
		"protocolVersion": "2026-07-28",
		"clientInfo":      map[string]any{"name": "codex", "version": "1.0.0"},
		"capabilities": map[string]any{
			"extensions": map[string]any{UIExtensionKey: map[string]any{}},
		},
	})
	instr, _ := initRes["instructions"].(string)
	if !strings.Contains(instr, "Private backend text and its digest appear only on the signed-in page") {
		t.Errorf("instructions omit the private preview boundary")
	}
	if !strings.Contains(instr, "ONLY THE PERSON APPROVES, IN GRAI") || !strings.Contains(instr, "open_in_grai") || !strings.Contains(instr, "NEVER shell out to 'grai mcp'") {
		t.Fatalf("expected person-approves-in-GRAI & no-shell-out instructions, got %q", instr)
	}

	// 2. Stage & commit a dev SQLite connection directly for live call_tool approval test.
	dbPath := filepath.Join(t.TempDir(), "inline.sqlite")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL); INSERT INTO users (id, email) VALUES (469, 'user_469@example.com');`); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	_ = db.Close()

	d, err := eng.CreateDraft(ctx, ops.CreateDraftRequest{
		Name:   "pb-sqlite-dev",
		Type:   "sqlite",
		Env:    "dev",
		Config: map[string]any{"connection": map[string]any{"file": dbPath}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.CommitDraft(ctx, ops.CommitDraftRequest{DraftID: d.ID, DirectHuman: true, Actor: "test"}); err != nil {
		t.Fatal(err)
	}

	if eng.Runtime().PluginHostJar != "" {
		// 3. Mutating call_tool returns pending_approval instructing IMMEDIATE inline approval_card(handle)!
		mutSC := rpc(2, "tools/call", map[string]any{
			"name": "call_tool",
			"arguments": map[string]any{
				"connection": "pb-sqlite-dev",
				"tool":       "sql_execute",
				"arguments": map[string]any{
					"connection": "pb-sqlite-dev",
					"sql":        "UPDATE users SET email = 'user_469_UPD@example.com' WHERE id = 469",
				},
			},
		})["structuredContent"].(map[string]any)

		handle, _ := mutSC["handle"].(string)
		userInstr, _ := mutSC["userInstructions"].(string)
		nextStep, _ := mutSC["nextStep"].(string)
		if !strings.Contains(userInstr, `IMMEDIATELY call the MCP tool approval_card(handle: "`+handle+`") ONCE right now`) {
			t.Fatalf("expected immediate inline approval_card instruction in userInstructions, got %q", userInstr)
		}
		if nextStep != userInstr || mutSC["fallbackReviewUrl"] == "" || mutSC["supportsInlineUi"] != true {
			t.Fatalf("unexpected inline approval metadata: %+v", mutSC)
		}

		// 4. approval_card -> the person approves in GRAI -> approval_card_action(status) end-to-end!
		cardSC := rpc(3, "tools/call", map[string]any{
			"name":      "approval_card",
			"arguments": map[string]any{"handle": handle},
		})["structuredContent"].(map[string]any)
		digest, _ := cardSC["digest"].(string)
		if cardSC["fallbackReviewUrl"] == "" || !strings.Contains(cardSC["request"].(map[string]any)["text"].(string), "UPDATE users SET email") {
			t.Fatalf("unexpected approval_card payload: %+v", cardSC)
		}

		approveAsPerson(t, ctx, eng, handle, digest[:12], "")
		doneSC := rpc(4, "tools/call", map[string]any{
			"name":      "approval_card_action",
			"arguments": map[string]any{"handle": handle, "action": "status"},
		})["structuredContent"].(map[string]any)
		if doneSC["status"] != "completed" {
			t.Fatalf("expected completed after the person approved in GRAI, got %+v", doneSC)
		}

		// 5. Verify list_activity + app-only activity_detail return exact query & iconDataUri!
		actSC := rpc(5, "tools/call", map[string]any{
			"name":      "list_activity",
			"arguments": map[string]any{"limit": 10, "verify_chain": true},
		})["structuredContent"].(map[string]any)
		items := actSC["items"].([]any)
		var toolCallID float64
		for _, it := range items {
			m := it.(map[string]any)
			if m["kind"] == "tool_call" {
				toolCallID = m["id"].(float64)
				break
			}
		}
		if toolCallID == 0 {
			t.Fatalf("expected at least one tool_call in list_activity: %+v", actSC)
		}
		detSC := rpc(6, "tools/call", map[string]any{
			"name":      "activity_detail",
			"arguments": map[string]any{"id": int(toolCallID), "kind": "tool_call"},
		})["structuredContent"].(map[string]any)
		if !strings.Contains(detSC["actionText"].(string), "UPDATE users SET email") || !strings.HasPrefix(detSC["iconDataUri"].(string), "data:image/") {
			t.Fatalf("unexpected activity_detail response: %+v", detSC)
		}
	}

	_ = c2sW.Close()
	if err := <-errCh; err != nil {
		t.Fatalf("ServeSession returned error: %v", err)
	}
}

func TestMCPUpdateDraftRepoDeltaAndQuickActions(t *testing.T) {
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
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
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

	initRes := rpc(1, "initialize", map[string]any{
		"protocolVersion": "2026-07-28",
		"clientInfo":      map[string]any{"name": "codex", "version": "1.0.0"},
	})
	instr, _ := initRes["instructions"].(string)
	if !strings.Contains(instr, "TOFU") || !strings.Contains(instr, "Quick Actions") {
		t.Fatalf("expected TOFU and Quick Actions guidance in serverInstructions, got %q", instr)
	}

	// 1. grai_status with 0 connections includes proactive scan/connect quickActions.
	stSC := rpc(2, "tools/call", map[string]any{"name": "grai_status", "arguments": map[string]any{}})["structuredContent"].(map[string]any)
	if qa, ok := stSC["quickActions"].([]any); !ok || len(qa) == 0 {
		t.Fatalf("expected quickActions on grai_status, got %+v", stSC)
	}

	// 2. find_tools with 0 connections returns discovery quickActions.
	findSC := rpc(3, "tools/call", map[string]any{"name": "find_tools", "arguments": map[string]any{"query": "redis"}})["structuredContent"].(map[string]any)
	if qa, ok := findSC["quickActions"].([]any); !ok || len(qa) == 0 {
		t.Fatalf("expected discovery quickActions on empty find_tools, got %+v", findSC)
	}

	// 3. call_read_tool on missing connection returns error with structured quickActions.
	missCall := rpc(4, "tools/call", map[string]any{
		"name":      "call_read_tool",
		"arguments": map[string]any{"connection": "nonexistent-db", "tool": "sql_query", "arguments": map[string]any{}},
	})
	if missCall["isError"] != true {
		t.Fatalf("expected isError on missing connection, got %+v", missCall)
	}
	if missSC, ok := missCall["structuredContent"].(map[string]any); !ok || len(missSC["quickActions"].([]any)) == 0 {
		t.Fatalf("expected quickActions in structuredContent on missing connection error, got %+v", missCall)
	}

	// 4. create_connection_draft -> update_connection_draft adds sshTunnel cleanly!
	drSC := rpc(5, "tools/call", map[string]any{
		"name": "create_connection_draft",
		"arguments": map[string]any{
			"name":   "priv-redis-dev",
			"type":   "redis",
			"env":    "dev",
			"config": map[string]any{"connection": map[string]any{"host": "10.128.0.5", "port": 6379}},
		},
	})["structuredContent"].(map[string]any)
	draftID := drSC["id"].(string)

	updSC := rpc(6, "tools/call", map[string]any{
		"name": "update_connection_draft",
		"arguments": map[string]any{
			"draft_id": draftID,
			"config_patch": map[string]any{
				"sshTunnel": map[string]any{
					"host":        "bastion.internal",
					"port":        22,
					"username":    "ops",
					"credentials": map[string]any{"method": "privateKey"},
				},
			},
		},
	})["structuredContent"].(map[string]any)
	updCfg := updSC["config"].(map[string]any)
	if _, ok := updCfg["sshTunnel"].(map[string]any); !ok {
		t.Fatalf("expected sshTunnel merged into draft via update_connection_draft, got %+v", updSC)
	}

	// 5. Commit & approve in GRAI -> approval_card AND approval_status return tailored Redis whatYouCanDoNow quick actions!
	commitSC := rpc(7, "tools/call", map[string]any{
		"name":      "commit_connection_draft",
		"arguments": map[string]any{"draft_id": draftID},
	})["structuredContent"].(map[string]any)
	apID := commitSC["handle"].(string)
	cardSC := rpc(8, "tools/call", map[string]any{
		"name":      "approval_card",
		"arguments": map[string]any{"handle": apID},
	})["structuredContent"].(map[string]any)
	digest := cardSC["digest"].(string)

	approveAsPerson(t, ctx, eng, apID, digest[:12], "")
	doneCard := rpc(9, "tools/call", map[string]any{
		"name":      "approval_card",
		"arguments": map[string]any{"handle": apID},
	})["structuredContent"].(map[string]any)
	if w, ok := doneCard["whatYouCanDoNow"].([]any); !ok || len(w) == 0 {
		t.Fatalf("expected tailored whatYouCanDoNow on completed create_connection approval_card, got %+v", doneCard)
	}

	stApSC := rpc(10, "tools/call", map[string]any{
		"name":      "approval_status",
		"arguments": map[string]any{"handle": apID},
	})["structuredContent"].(map[string]any)
	if w, ok := stApSC["whatYouCanDoNow"].([]any); !ok || len(w) == 0 {
		t.Fatalf("expected tailored whatYouCanDoNow on completed create_connection approval_status, got %+v", stApSC)
	}

	// 6. scan_repo_connectors shows delta: redis already configured, postgres missing!
	repo := t.TempDir()
	_ = os.WriteFile(filepath.Join(repo, ".env"), []byte("REDIS_URL=redis://:SecRed1!@10.128.0.5:6379/0\nDATABASE_URL=postgres://u:SecPg2!@10.128.0.6:5432/app\n"), 0o600)
	scanSC := rpc(11, "tools/call", map[string]any{
		"name":      "scan_repo_connectors",
		"arguments": map[string]any{"path": repo},
	})["structuredContent"].(map[string]any)
	if int(scanSC["configuredCount"].(float64)) != 1 || int(scanSC["unconfiguredCount"].(float64)) != 1 {
		t.Fatalf("expected 1 configured + 1 unconfigured in scan_repo_connectors, got %+v", scanSC)
	}
	if qa, ok := scanSC["quickActions"].([]any); !ok || len(qa) == 0 {
		t.Fatalf("expected quickActions on scan_repo_connectors, got %+v", scanSC)
	}

	_ = c2sW.Close()
	if err := <-errCh; err != nil {
		t.Fatalf("ServeSession returned error: %v", err)
	}
}

// X-09: the client can cancel the request that runs (a long approval wait) and one that
// waits behind it; neither is answered, and the session goes on at once.
func TestClientCancelsRequestsWithNotificationsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng, err := ops.Open(ops.Config{HomeDir: t.TempDir(), DisableSandbox: true})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	defer c2sW.Close()
	go func() {
		_ = ServeSession(ctx, eng, nil, c2sR, s2cW, SessionOptions{ClientName: "codex", EndpointSlug: "default"})
	}()
	lines := make(chan map[string]any, 16)
	go func() {
		reader := bufio.NewReader(s2cR)
		for {
			line, err := reader.ReadBytes('\n')
			if err != nil {
				close(lines)
				return
			}
			var msg map[string]any
			_ = json.Unmarshal(line, &msg)
			lines <- msg
		}
	}()
	write := func(msg map[string]any) {
		t.Helper()
		msg["jsonrpc"] = "2.0"
		b, _ := json.Marshal(msg)
		if _, err := c2sW.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	next := func() map[string]any {
		t.Helper()
		select {
		case msg, ok := <-lines:
			if !ok {
				t.Fatal("the session ended")
			}
			return msg
		case <-time.After(10 * time.Second):
			t.Fatal("no answer within 10 s")
		}
		return nil
	}
	call := func(id int, tool string, args map[string]any) map[string]any {
		t.Helper()
		write(map[string]any{"id": id, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}})
		msg := next()
		if msg["id"] != float64(id) || msg["error"] != nil {
			t.Fatalf("answer to %d: %v", id, msg)
		}
		return msg["result"].(map[string]any)["structuredContent"].(map[string]any)
	}
	write(map[string]any{"id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": "2026-07-28", "clientInfo": map[string]any{"name": "codex", "version": "1"}}})
	next()
	write(map[string]any{"method": "notifications/initialized"})
	draft := call(2, "create_connection_draft", map[string]any{"name": "cancel-db", "type": "postgres", "env": "dev",
		"config": map[string]any{"connection": map[string]any{"host": "10.0.0.5", "port": 5432, "database": "app"}}})
	handle, _ := call(3, "commit_connection_draft", map[string]any{"draft_id": draft["id"]})["handle"].(string)
	if handle == "" {
		t.Fatal("no pending approval")
	}

	wait := map[string]any{"name": "approval_status", "arguments": map[string]any{"handle": handle, "waitSeconds": 60}}
	write(map[string]any{"id": 4, "method": "tools/call", "params": wait})
	write(map[string]any{"id": "five", "method": "tools/call", "params": wait})
	write(map[string]any{"method": "notifications/cancelled", "params": map[string]any{"requestId": "five", "reason": "user pressed Esc"}})
	time.Sleep(200 * time.Millisecond) // request 4 is waiting on the approval now
	write(map[string]any{"method": "notifications/cancelled", "params": map[string]any{"requestId": 4}})
	start := time.Now()
	write(map[string]any{"id": 6, "method": "ping"})
	if msg := next(); msg["id"] != float64(6) || time.Since(start) > 5*time.Second {
		t.Fatalf("after the cancellations the session answered %v after %s", msg, time.Since(start))
	}
	write(map[string]any{"id": 7, "method": "ping"})
	if msg := next(); msg["id"] != float64(7) {
		t.Fatalf("a cancelled request was answered: %v", msg)
	}
}
