package daemon

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/store"
)

func TestCLIApprovalOnlyOpensThePage(t *testing.T) {
	home := testHome(t)
	opened := make(chan string, 4)
	d := launchTestDaemon(t, home, RunConfig{BrowserOpener: func(u string) error { opened <- u; return nil }}).daemon(t)
	ctx := t.Context()
	draft, err := d.engine.CreateDraft(ctx, ops.CreateDraftRequest{Type: "postgres", Name: "pending"})
	if err != nil {
		t.Fatal(err)
	}
	request, err := d.engine.CommitDraft(ctx, ops.CommitDraftRequest{DraftID: draft.ID, ClientName: "cli"})
	if err != nil {
		t.Fatal(err)
	}
	id := request.ChangeRequestHandle
	err = CallCLIIfRunning(ctx, home, "approvals/approve", map[string]string{"id": id, "digest": request.Approval.Digest, "via": "app", "actor": "loopback-user"}, nil)
	if !errors.Is(err, ops.ErrNeedsPerson) || strings.Contains(err.Error(), "/t/") {
		t.Fatalf("approval was not refused: %v", err)
	}
	select {
	case link := <-opened:
		if !strings.Contains(link, "/t/") {
			t.Fatal("expected sign-in link in browser")
		}
	default:
		t.Fatal("no browser opened")
	}
	if a, err := d.engine.GetApproval(ctx, id); err != nil || a.Status != store.ApprovalStatusPending {
		t.Fatalf("status after CLI approval: %v %v", a.Status, err)
	}
	if err := CallCLIIfRunning(ctx, home, "approvals/reject", map[string]string{"id": id}, nil); err != nil {
		t.Fatal(err)
	}
	if err := CallCLIIfRunning(ctx, home, "approvals/approve", map[string]string{"id": id}, nil); err == nil || errors.Is(err, ops.ErrNeedsPerson) {
		t.Fatalf("reopened finished request: %v", err)
	}
	legacy := d.meta
	legacy.PageApproval = false
	if !needsRestart(legacy) {
		t.Fatal("would reuse an older daemon that lets the CLI approve")
	}
}

func TestCLIOpenNeverEchoesLauncherErrors(t *testing.T) {
	home := testHome(t)
	launch := func(link string) error { return fmt.Errorf("launcher failed on %s", link) }
	launchTestDaemon(t, home, RunConfig{BrowserOpener: launch}).daemon(t)
	var reply OpenPageResult
	err := CallCLIIfRunning(t.Context(), home, "open", map[string]string{"screen": "approvals"}, &reply)
	if runtime.GOOS == "linux" {
		if err != nil || !strings.Contains(reply.TerminalMessage, "ssh -L ") || !strings.Contains(reply.TerminalMessage, "/t/") || strings.Contains(reply.TerminalMessage, "launcher failed") {
			t.Fatalf("headless fallback: %v", err)
		}
	} else if err == nil || strings.Contains(err.Error(), "/t/") || reply.TerminalMessage != "" {
		t.Fatalf("browser error leaked a sign-in link: %v", err)
	}
}

func TestCLIDraftsCannotSetPersonFieldsOrCommitDirectly(t *testing.T) {
	home := testHome(t)
	opened := make(chan string, 4)
	d := launchTestDaemon(t, home, RunConfig{BrowserOpener: func(u string) error { opened <- u; return nil }}).daemon(t)
	ctx := t.Context()
	call := func(method string, p any, out any) error { return CallCLIIfRunning(ctx, home, method, p, out) }
	pinned := map[string]any{"hostKeys": map[string]any{"knownHosts": "h.example.com ssh-ed25519 AAAA"}}
	err := call("connections/draft", map[string]any{"name": "x", "type": "ssh", "config": pinned, "byPerson": true}, nil)
	if !errors.Is(err, ops.ErrNeedsPerson) {
		t.Fatalf("CLI forged a person-only setting: %v", err)
	}
	var draft ops.DraftSummary
	if err := call("connections/draft", map[string]string{"name": "pending", "type": "ssh"}, &draft); err != nil {
		t.Fatal(err)
	}
	err = call("drafts/patch", map[string]any{"draftId": draft.ID, "configPatch": pinned, "byPerson": true}, nil)
	if !errors.Is(err, ops.ErrNeedsPerson) {
		t.Fatalf("CLI patched a person-only setting: %v", err)
	}
	var result struct {
		ChangeRequestHandle string
		Opened              bool
		Approval            any
	}
	err = call("drafts/commit", map[string]any{"draftId": draft.ID, "directHuman": true, "actor": "loopback-user", "clientName": "codex"}, &result)
	if err != nil || result.ChangeRequestHandle == "" || !result.Opened || result.Approval != nil || len(opened) != 1 {
		t.Fatalf("CLI draft result: %+v %v", result, err)
	}
	a, err := d.engine.GetApproval(ctx, result.ChangeRequestHandle)
	if err != nil || a.Status != store.ApprovalStatusPending || a.ClientLabel != "cli" {
		t.Fatalf("request status=%q label=%q error=%v", a.Status, a.ClientLabel, err)
	}
	if rows, err := d.engine.ListConnections(ctx); err != nil || len(rows) != 0 {
		t.Fatalf("draft committed: %v %v", rows, err)
	}
}
