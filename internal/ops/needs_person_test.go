package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/store"
)

// G-08: a refusal of what only the person decides is ErrNeedsPerson and ErrAccessDenied,
// wrapped or not, with its own text.
func TestNeedsPersonIsAnAccessDenial(t *testing.T) {
	err := NeedsPersonf("GRAI did not approve %s: only the person approves, in GRAI's page.", "ap_1")
	if err.Error() != "GRAI did not approve ap_1: only the person approves, in GRAI's page." {
		t.Fatalf("text = %q", err.Error())
	}
	wrapped := fmt.Errorf("approvals/approve: %w", err)
	for _, e := range []error{err, wrapped} {
		if !errors.Is(e, ErrNeedsPerson) || !errors.Is(e, ErrAccessDenied) {
			t.Fatalf("%v: expected ErrNeedsPerson and ErrAccessDenied", e)
		}
	}
	if errors.Is(ErrAccessDenied, ErrNeedsPerson) || errors.Is(fmt.Errorf("%w: x", ErrAccessDenied), ErrNeedsPerson) {
		t.Fatal("an access denial is not by itself a refusal that needs the person")
	}
}

// A request that tries to set a person-only setting is refused as needing the person, and
// the text sends them to GRAI's page only.
func TestPersonOnlySettingsNeedThePersonInThePage(t *testing.T) {
	eng := newTestEngine(t)
	_, err := eng.CreateDraft(context.Background(), CreateDraftRequest{Name: "pinned", Type: "postgres", Env: "dev",
		Config: map[string]any{"connection": map[string]any{"host": "10.0.0.5", "port": 5432, "database": "app"},
			"sshTunnel": map[string]any{"host": "bastion.example.com", "username": "ops", "credentials": map[string]any{"method": "password"},
				"hostKeys": map[string]any{"pinned": []any{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"}}}}})
	if !errors.Is(err, ErrNeedsPerson) || !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("expected a refusal that needs the person, got %v", err)
	}
	if !strings.Contains(err.Error(), "in GRAI's page.") || strings.Contains(err.Error(), "CLI") {
		t.Fatalf("the refusal must send the person to GRAI's page only: %v", err)
	}
}

// Critique M5: a caller that already has this computer (the CLI) tests a draft that uses
// it, but decides nothing: it does not test past an open approval, which stays open.
func TestUsesThisComputerTestsALocalDraftButDecidesNothing(t *testing.T) {
	eng := newTestEngine(t)
	ctx := context.Background()
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	script := filepath.Join(dir, "server.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ntouch '"+marker+"'\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	d, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "local-stdio", Type: "mcp-server", Env: "dev",
		Config: map[string]any{"connection": map[string]any{"transport": "stdio", "command": script}}})
	if err != nil {
		t.Fatal(err)
	}
	var local *LocalAccessError
	if _, err := eng.TestDraftWithOptions(ctx, d.ID, DraftTestOptions{}); !errors.As(err, &local) {
		t.Fatalf("expected the MCP caller to be refused, got %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("SECURITY FAILURE: the draft's program ran for an MCP caller")
	}
	if _, err := eng.TestDraftWithOptions(ctx, d.ID, DraftTestOptions{UsesThisComputer: true}); errors.As(err, &local) {
		t.Fatalf("a caller with this computer must be able to test it, got %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the test did not start the draft's program")
		}
		time.Sleep(20 * time.Millisecond)
	}

	res, err := eng.CommitDraft(ctx, CommitDraftRequest{DraftID: d.ID, ClientName: "codex"})
	if err != nil || res.Approval == nil {
		t.Fatalf("expected a pending approval, got %+v, %v", res, err)
	}
	if _, err := eng.TestDraftWithOptions(ctx, d.ID, DraftTestOptions{UsesThisComputer: true, ForceTrust: true}); !errors.Is(err, ErrDraftAwaitingApproval) {
		t.Fatalf("expected the test to wait for the person's decision, got %v", err)
	}
	if ap, err := eng.GetApproval(ctx, res.Approval.ID); err != nil || ap.Status != store.ApprovalStatusPending {
		t.Fatalf("the approval must stay open, got %s, %v", ap.Status, err)
	}
}

// G-08: no JSON caller sets DirectHuman.
func TestCommitDraftRequestNeverReadsDirectHumanFromJSON(t *testing.T) {
	var req CommitDraftRequest
	if err := json.Unmarshal([]byte(`{"draftId":"dr_1","directHuman":true,"DirectHuman":true,"clientName":"cli"}`), &req); err != nil {
		t.Fatal(err)
	}
	if req.DirectHuman || req.DraftID != "dr_1" || req.ClientName != "cli" {
		t.Fatalf("decoded %+v", req)
	}
	b, _ := json.Marshal(CommitDraftRequest{DraftID: "dr_1", DirectHuman: true})
	if strings.Contains(strings.ToLower(string(b)), "directhuman") {
		t.Fatalf("encoded %s", b)
	}
}

// Critique M1: the CLI reads the activity of every client as a model reads it: the
// model's version of an action, and no audit hashes. The person's view keeps both.
func TestCLIActivityIsTheModelsView(t *testing.T) {
	ctx := context.Background()
	eng := newTestEngine(t)
	const (
		path    = "/etc/cli.conf"
		oldText = "backend hidden-7f2.internal.example;\n"
		newText = "backend app.example;\n"
	)
	bench := newApprovalBench(t, eng, "cli-files", func(map[string]any) (map[string]any, string) {
		return sshWriteResult(path, newText), ""
	})
	args, _ := json.Marshal(map[string]any{"connection": bench.conn.Name, "path": path, "mode": "replace", "content": newText})
	resp := bench.ask(t, "call-cli-view", args, sshWritePreview(path, oldText, newText))
	done := bench.approve(t, *resp.Approval)
	if done.Status != store.ApprovalStatusCompleted {
		t.Fatalf("the approved write: %s %q", done.Status, done.ErrorText)
	}
	if err := eng.Store().AppendToolCall(ctx, &audit.ToolCallRow{CallID: "other-client-call", Phase: "completed", Decision: "allowed",
		EndpointSlug: "default", ConnectionName: "elsewhere", ToolName: "read", Client: "cursor"}); err != nil {
		t.Fatal(err)
	}

	row := func(rep ActivityReport, approvalID string) ActivityEntry {
		t.Helper()
		for _, it := range rep.Items {
			if it.Kind == "tool_call" && it.ApprovalID == approvalID && it.quotesAction {
				return it
			}
		}
		t.Fatalf("no row quotes the action of %s: %+v", approvalID, rep.Items)
		return ActivityEntry{}
	}
	person, err := eng.ListActivity(ctx, 100, true)
	if err != nil {
		t.Fatal(err)
	}
	if it := row(person, done.ID); !strings.Contains(it.SummaryReason, "hidden-7f2") || it.Hash == "" || person.Chain == nil || person.Chain.HeadHash == "" {
		t.Fatalf("the person's view must quote the action with its hashes: %+v %+v", it, person.Chain)
	}
	cli, err := eng.ListActivityModelView(ctx, 100, true)
	if err != nil {
		t.Fatal(err)
	}
	it := row(cli, done.ID)
	if strings.Contains(it.SummaryReason, "hidden-7f2") || !strings.Contains(it.SummaryReason, "shown to the person only") {
		t.Fatalf("the CLI must read the model's version of the action: %q", it.SummaryReason)
	}
	other := false
	for _, it := range cli.Items {
		if it.Hash != "" {
			t.Fatalf("the CLI's view holds an audit hash: %+v", it)
		}
		other = other || it.CallID == "other-client-call"
	}
	if !other || cli.Chain == nil || cli.Chain.HeadHash != "" || !cli.Chain.Valid {
		t.Fatalf("the CLI's view lists every client and checks the chain without its hash: other=%v chain=%+v", other, cli.Chain)
	}
	if own, err := eng.ListActivityForClient(ctx, bench.grant.ClientName, 100, false); err != nil {
		t.Fatal(err)
	} else {
		for _, it := range own.Items {
			if it.CallID == "other-client-call" {
				t.Fatal("a model's session lists another client's tool call")
			}
		}
	}
}

// The quick action for a changed host key sends the person to the connection's page, never
// to a terminal command that would trust the key.
func TestHostKeyQuickActionOpensTheConnectionsPage(t *testing.T) {
	actions := BuildConnectionQuickActions([]ConnectionSummary{{Name: "prod-db", Enabled: true,
		Health: &ConnectionHealth{State: "unhealthy", Message: "SSH host key changed: needs confirmation"}}}, 0, "")
	var trust *QuickAction
	for i := range actions {
		if actions[i].Action == "trust_host_key" {
			trust = &actions[i]
		}
	}
	if trust == nil {
		t.Fatalf("no trust action in %+v", actions)
	}
	if trust.Command != "" || strings.Contains(trust.Prompt, "--trust") || trust.Tool != "open_in_grai" ||
		!strings.Contains(trust.Prompt, `screen "connection", id "prod-db"`) {
		t.Fatalf("the trust action must open the connection's page in GRAI: %+v", *trust)
	}
}
