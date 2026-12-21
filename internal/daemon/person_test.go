package daemon

import (
	"errors"
	"fmt"
	"io"
	"net/http"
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

func TestCLISharingOnlyOpensSettings(t *testing.T) {
	home := testHome(t)
	opened := make(chan string, 1)
	launchTestDaemon(t, home, RunConfig{BrowserOpener: func(u string) error { opened <- u; return nil }}).daemon(t)
	var reply OpenPageResult
	if err := CallCLIIfRunning(t.Context(), home, "open", map[string]string{"screen": "sharing"}, &reply); err != nil {
		t.Fatal(err)
	}
	if !reply.Opened || !strings.HasSuffix(reply.URL, "/sharing") || strings.Contains(reply.URL, "/t/") || reply.TerminalMessage != "" {
		t.Fatal("CLI should only receive the public page address")
	}
	select {
	case link := <-opened:
		if !strings.Contains(link, "/t/") {
			t.Fatal("expected sign-in link in browser")
		}
	default:
		t.Fatal("no browser opened")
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

func savedCLIConnection(t *testing.T, d *Daemon) ops.ConnectionDetail {
	t.Helper()
	ctx := t.Context()
	draft, err := d.engine.CreateDraft(ctx, ops.CreateDraftRequest{
		Type: "postgres", Name: "saved", Env: "dev",
		Config: map[string]any{"connection": map[string]any{"host": "127.0.0.1", "port": 1, "database": "app"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.engine.CommitDraft(ctx, ops.CommitDraftRequest{DraftID: draft.ID, DirectHuman: true, Actor: "loopback-user"}); err != nil {
		t.Fatal(err)
	}
	conn, err := d.engine.DescribeConnection(ctx, "saved")
	if err != nil || !conn.Enabled {
		t.Fatalf("fixture enabled=%v err=%v", conn.Enabled, err)
	}
	return conn
}

func TestCLITrustAndEnableNeedPersonAndDeleteOnlyDisables(t *testing.T) {
	home := testHome(t)
	opened := make(chan string, 4)
	d := launchTestDaemon(t, home, RunConfig{BrowserOpener: func(u string) error { opened <- u; return nil }}).daemon(t)
	ctx := t.Context()
	call := func(method string, p any, out any) error { return CallCLIIfRunning(ctx, home, method, p, out) }
	draft, err := d.engine.CreateDraft(ctx, ops.CreateDraftRequest{Type: "ssh", Name: "test"})
	if err != nil {
		t.Fatal(err)
	}
	for method, key := range map[string]string{"drafts/test": "draftId", "connections/test": "name"} {
		err := call(method, map[string]any{key: draft.ID, "trust": true, "byPerson": true}, nil)
		if !errors.Is(err, ops.ErrNeedsPerson) || len(opened) != 0 {
			t.Fatalf("draft trust via %s: %v", method, err)
		}
	}
	conn := savedCLIConnection(t, d)
	args := map[string]any{"name": conn.Name, "trust": true}
	if err := call("connections/test", args, nil); !errors.Is(err, ops.ErrNeedsPerson) || len(opened) != 1 {
		t.Fatalf("saved connection trust: %v", err)
	}
	<-opened // Edit page
	if after, err := d.engine.DescribeConnection(ctx, conn.Name); err != nil || after.ConfigVersion != conn.ConfigVersion {
		t.Fatalf("trust changed the connection version to %d, err=%v", after.ConfigVersion, err)
	}
	var result map[string]any
	if err := call("connections/delete", args, &result); err != nil || result["disabled"] != true || result["deleted"] != false || result["opened"] != true || len(opened) != 1 {
		t.Fatalf("delete result=%v error=%v", result, err)
	}
	link := <-opened
	if !strings.HasPrefix(link, "http://127.0.0.1:") {
		t.Fatal("expected loopback URL")
	}
	resp, err := http.Get(link)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || !strings.Contains(string(body), "/connections/"+conn.ID+"?delete=1") {
		t.Fatalf("missing delete confirmation, HTTP %d", resp.StatusCode)
	}
	disabled, err := d.engine.DescribeConnection(ctx, conn.Name)
	if err != nil || disabled.Enabled {
		t.Fatalf("after delete enabled=%v err=%v", disabled.Enabled, err)
	}
	if err := call("connections/enable", args, nil); !errors.Is(err, ops.ErrNeedsPerson) {
		t.Fatalf("enable: %v", err)
	}
	saved, err := d.engine.DescribeConnection(ctx, conn.Name)
	if err != nil || saved.Enabled || saved.ID != conn.ID || saved.ConfigVersion != disabled.ConfigVersion {
		t.Fatalf("saved connection enabled=%v configVersion=%d err=%v", saved.Enabled, saved.ConfigVersion, err)
	}
}

func TestCLIToolModeOpensOnlyRequestsForMoreAccess(t *testing.T) {
	home := testHome(t)
	opened := make(chan string, 2)
	d := launchTestDaemon(t, home, RunConfig{BrowserOpener: func(u string) error { opened <- u; return nil }}).daemon(t)
	ctx := t.Context()
	conn := savedCLIConnection(t, d)
	change := func(mode string) map[string]any {
		t.Helper()
		args := map[string]string{"connection": conn.Name, "tool": "sql_query", "mode": mode}
		var out map[string]any
		if err := CallCLIIfRunning(ctx, home, "tools/mode", args, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if out := change("OFF"); out["status"] != "updated" || len(opened) != 0 {
		t.Fatalf("restricting access: %+v", out)
	}
	out := change("READ_ONLY")
	id, _ := out["changeRequestHandle"].(string)
	if out["status"] != "pending_approval" || out["approval"] != nil || out["card"] == nil || id == "" || out["opened"] != true || len(opened) != 1 {
		t.Fatalf("requesting access: %+v", out)
	}
	if a, err := d.engine.GetApproval(ctx, id); err != nil || a.Status != store.ApprovalStatusPending || a.ClientLabel != "cli" {
		t.Fatalf("request status=%q label=%q error=%v", a.Status, a.ClientLabel, err)
	}
	detail, err := d.engine.DescribeConnection(ctx, conn.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range detail.Tools {
		if tool.ToolName == "sql_query" && tool.Mode == "OFF" {
			return
		}
	}
	t.Fatal("sql_query must stay off until the request is approved")
}
