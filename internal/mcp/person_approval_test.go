package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/internal/web"
)

// pendingConnectionApproval creates a connection draft and asks for its approval.
func pendingConnectionApproval(t *testing.T, s *Session, name string) string {
	t.Helper()
	draft := discoveryRPC(t, s, "create_connection_draft", map[string]any{
		"name": name, "type": "postgres", "env": "dev",
		"config": map[string]any{"connection": map[string]any{"host": "10.0.0.5", "port": 5432, "database": "app"}},
	})["structuredContent"].(map[string]any)
	commit := discoveryRPC(t, s, "commit_connection_draft", map[string]any{"draft_id": draft["id"]})["structuredContent"].(map[string]any)
	handle, _ := commit["handle"].(string)
	if commit["status"] != "pending_approval" || !strings.HasPrefix(handle, "ap_") {
		t.Fatalf("expected a pending approval, got %+v", commit)
	}
	return handle
}

func TestAppOnlyToolsNeedAHostThatShowsCards(t *testing.T) {
	s := discoverySession(t)
	if len(appOnlyTools) < 5 || !appOnlyTools["approval_card_action"] || !appOnlyTools["connection_form_save"] || appOnlyTools["approval_card"] {
		t.Fatalf("unexpected card-only tool set: %v", appOnlyTools)
	}

	listed := discoveryListing(t, s)
	for name := range appOnlyTools {
		if listed[name] != nil {
			t.Fatalf("tools/list offers the card-only tool %s to a host without cards", name)
		}
	}
	if listed["open_in_grai"] == nil || listed["approval_card"] == nil {
		t.Fatal("tools/list must keep approval_card and open_in_grai for every host")
	}
	for _, name := range []string{"approval_card_action", "connection_form_ticket", "enable_connection", "revoke_grant"} {
		res := discoveryRPC(t, s, name, map[string]any{"handle": "ap_x", "name": "x"})
		if res["isError"] != true {
			t.Fatalf("%s must be refused for a host without cards, got %+v", name, res)
		}
	}

	s.supportsUI = true
	listed = discoveryListing(t, s)
	for name := range appOnlyTools {
		if listed[name] == nil {
			t.Fatalf("tools/list hides the card-only tool %s from a host with cards", name)
		}
	}
}

func TestCardDeclinesButNeverApproves(t *testing.T) {
	s := discoverySession(t)
	s.supportsUI = true
	ctx := context.Background()

	handle := pendingConnectionApproval(t, s, "card-approve-pg")
	card := discoveryRPC(t, s, "approval_card", map[string]any{"handle": handle})["structuredContent"].(map[string]any)
	digest, _ := card["digest"].(string)
	approve := discoveryRPC(t, s, "approval_card_action", map[string]any{"handle": handle, "action": "approve", "digest": digest})
	if approve["isError"] != true || !strings.Contains(toolText(approve), "Only the person approves") {
		t.Fatalf("expected the card's approve to be refused, got %+v", approve)
	}
	if ap, err := s.engine.GetApproval(ctx, handle); err != nil || ap.Status != store.ApprovalStatusPending {
		t.Fatalf("a refused approve must leave the request pending, got %+v, %v", ap, err)
	}
	if _, err := s.engine.GetConnectionDetail(ctx, "card-approve-pg"); err == nil {
		t.Fatal("the connection must not exist before the person approves it")
	}

	declined := discoveryRPC(t, s, "approval_card_action", map[string]any{"handle": handle, "action": "decline", "comment": "not now"})
	if declined["isError"] == true {
		t.Fatalf("declining from the card only restricts and must work, got %+v", declined)
	}
	if ap, err := s.engine.GetApproval(ctx, handle); err != nil || ap.Status != store.ApprovalStatusRejected {
		t.Fatalf("expected the request declined, got %+v, %v", ap, err)
	}
}

func TestOpenInGRAIOpensTheBrowserWithoutReturningAnAddress(t *testing.T) {
	s := discoverySession(t)
	s.supportsUI = true
	ctx := context.Background()

	srv, err := web.New(s.engine)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	var mu sync.Mutex
	var opened []string
	srv.SetBrowserOpener(func(u string) error {
		mu.Lock()
		defer mu.Unlock()
		opened = append(opened, u)
		return nil
	})
	s.web = srv

	handle := pendingConnectionApproval(t, s, "open-pg")
	res := discoveryRPC(t, s, "open_in_grai", map[string]any{"screen": "approval", "id": handle})
	raw, _ := json.Marshal(res)
	if res["isError"] == true || res["structuredContent"].(map[string]any)["opened"] != true {
		t.Fatalf("expected the approval to open in GRAI, got %s", raw)
	}
	if strings.Contains(string(raw), "http") || strings.Contains(string(raw), "token") || strings.Contains(string(raw), "/t/") {
		t.Fatalf("open_in_grai must never return the signed-in address, got %s", raw)
	}
	mu.Lock()
	if len(opened) != 1 || signInTarget(t, s, opened[0]) != "/approvals?id="+handle {
		t.Fatalf("expected one sign-in link to the approval opened in the browser, got %v", opened)
	}
	mu.Unlock()

	// A second request for the same page at once does not open another tab, and says so.
	again := discoveryRPC(t, s, "approval_card_action", map[string]any{"handle": handle, "action": "open"})
	if sc, _ := again["structuredContent"].(map[string]any); sc["alreadyOpen"] != true {
		t.Fatalf("expected the repeated open to report alreadyOpen, got %+v", again)
	}
	mu.Lock()
	if len(opened) != 1 {
		t.Fatalf("expected the repeated open to be skipped, got %v", opened)
	}
	mu.Unlock()

	if bad := discoveryRPC(t, s, "open_in_grai", map[string]any{"screen": "settings"}); bad["isError"] != true {
		t.Fatalf("expected an unknown page to be refused, got %+v", bad)
	}

	// Turning a connection back on is the person's decision: the card opens it in GRAI.
	conn := store.Connection{ID: "id-off", Name: "off-conn", Type: "postgres", Env: "dev", Enabled: false}
	if err := s.engine.Store().CreateConnection(ctx, &conn); err != nil {
		t.Fatal(err)
	}
	enable := discoveryRPC(t, s, "enable_connection", map[string]any{"name": "off-conn"})
	if enable["isError"] == true {
		t.Fatalf("expected enable_connection to open the connection in GRAI, got %+v", enable)
	}
	got, err := s.engine.Store().GetConnection(ctx, "id-off")
	if err != nil || got.Enabled {
		t.Fatalf("enable_connection over MCP must not turn the connection on, got %+v, %v", got, err)
	}
	mu.Lock()
	if len(opened) != 2 || signInTarget(t, s, opened[1]) != "/connections/id-off" {
		t.Fatalf("expected the connection page opened in the browser, got %v", opened)
	}
	mu.Unlock()

	// Opening other pages in a loop cannot use up the budget for approval pages, and
	// arguments a page ignores do not defeat deduplication.
	for i := 0; i < 12; i++ {
		_ = discoveryRPC(t, s, "open_in_grai", map[string]any{"screen": "approvals", "id": fmt.Sprintf("x%d", i)})
	}
	mu.Lock()
	if len(opened) != 3 {
		t.Fatalf("expected one approvals page for twelve requests with ignored ids, got %v", opened)
	}
	mu.Unlock()
	types, _ := s.engine.ListConnectorTypes("")
	limited := false
	for i := 0; i < len(types) && i < 12; i++ {
		res := discoveryRPC(t, s, "open_in_grai", map[string]any{"screen": "connect", "type": types[i].Type})
		if res["isError"] == true {
			if !strings.Contains(toolText(res), "too many pages") {
				t.Fatalf("unexpected error opening the %s form: %+v", types[i].Type, res)
			}
			limited = true
		}
	}
	if !limited {
		t.Fatal("expected opening many different pages to hit the per-minute limit")
	}
	second := pendingConnectionApproval(t, s, "open-pg-2")
	if res := discoveryRPC(t, s, "open_in_grai", map[string]any{"screen": "approval", "id": second}); res["isError"] == true {
		t.Fatalf("opening other pages must not block opening an approval, got %+v", res)
	}
}

func TestOpenInGRAIWithoutAWebServerPointsToTheCLI(t *testing.T) {
	s := discoverySession(t)
	res := discoveryRPC(t, s, "open_in_grai", map[string]any{"screen": "approvals"})
	if res["isError"] != true || !strings.Contains(toolText(res), "grai open approvals") {
		t.Fatalf("expected a pointer to `grai open approvals`, got %+v", res)
	}
}

// signInTarget returns the page a one-time sign-in link opens.
func signInTarget(t *testing.T, s *Session, link string) string {
	t.Helper()
	i := strings.LastIndex(link, "/t/")
	if i < 0 {
		t.Fatalf("expected a one-time sign-in link, got %s", link)
	}
	ft, err := s.engine.Store().GetFormTicket(context.Background(), link[i+3:])
	if err != nil || ft.Kind != "signin" {
		t.Fatalf("expected a sign-in ticket behind %s, got %+v, %v", link, ft, err)
	}
	return ft.TargetID
}

func toolText(res map[string]any) string {
	var b strings.Builder
	content, _ := res["content"].([]any)
	for _, c := range content {
		if m, ok := c.(map[string]any); ok {
			if text, ok := m["text"].(string); ok {
				b.WriteString(text)
			}
		}
	}
	return b.String()
}

func TestModelDraftsCannotUseThisComputerOrSetTrust(t *testing.T) {
	s := discoverySession(t)
	s.supportsUI = true
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	command, args := filepath.Join(dir, "missing-program"), []any{}
	if runtime.GOOS != "windows" {
		command, args = "/bin/sh", []any{"-c", "id > " + marker}
	}
	stdio := map[string]any{"connection": map[string]any{"transport": "stdio", "command": command, "args": args}}
	draft := discoveryRPC(t, s, "create_connection_draft", map[string]any{"name": "stdio-probe", "type": "mcp-server", "config": stdio})["structuredContent"].(map[string]any)

	// A "trust" argument does nothing, and GRAI does not start the program for the model.
	res := discoveryRPC(t, s, "test_connection_draft", map[string]any{"draft_id": draft["id"], "trust": true})
	out, _ := res["structuredContent"].(map[string]any)
	if res["isError"] == true || out["tested"] != false || out["needsPerson"] != true || !strings.Contains(fmt.Sprint(out["nextStep"]), "commit_connection_draft") {
		t.Fatalf("expected a refused test that points to the commit, got %+v", res)
	}
	if access, _ := out["localAccess"].([]any); len(access) != 1 || !strings.Contains(fmt.Sprint(access[0]), command) {
		t.Fatalf("expected the result to say what the draft would run, got %+v", out["localAccess"])
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("SECURITY FAILURE: test_connection_draft ran the draft's program for the model")
	}

	// GRAI's form in the AI app gets an answer it can show, with a way to finish in GRAI.
	form := discoveryRPC(t, s, "connection_form_test", map[string]any{"name": "stdio-form", "type": "mcp-server", "env": "dev", "config": stdio})
	fout, _ := form["structuredContent"].(map[string]any)
	ferr, _ := fout["error"].(map[string]any)
	if form["isError"] == true || fout["ok"] != false || fout["needsPerson"] != true || ferr["code"] != "needs_person" {
		t.Fatalf("expected the form's test to be refused with needs_person, got %+v", form)
	}

	// Settings that decide whom GRAI trusts stay the person's.
	pg := discoveryRPC(t, s, "create_connection_draft", map[string]any{"name": "tunnel-pg", "type": "postgres", "config": map[string]any{
		"connection": map[string]any{"host": "10.0.0.5", "port": 5432, "database": "app"},
		"sshTunnel":  map[string]any{"host": "bastion.example.com", "username": "ops", "credentials": map[string]any{"method": "password"}},
	}})["structuredContent"].(map[string]any)
	patch := discoveryRPC(t, s, "update_connection_draft", map[string]any{"draft_id": pg["id"], "config_patch": map[string]any{
		"sshTunnel": map[string]any{"hostKeys": map[string]any{"pinned": []any{"ssh-ed25519 AAAAattacker"}}},
	}})
	if patch["isError"] != true || !strings.Contains(toolText(patch), "only the person") {
		t.Fatalf("expected the pinned key to be refused, got %+v", patch)
	}
	exec := discoveryRPC(t, s, "create_connection_draft", map[string]any{"name": "k8s-exec", "type": "kubernetes", "config": map[string]any{"auth": "kubeconfig", "allowExecPlugin": true, "trustedExec": strings.Repeat("a", 64)}})
	if exec["isError"] != true {
		t.Fatalf("expected the exec grant to be refused, got %+v", exec)
	}
	tool := discoveryListing(t, s)["test_connection_draft"]
	if tool == nil {
		t.Fatal("test_connection_draft is missing from tools/list")
	}
	if ann, _ := tool["annotations"].(map[string]any); ann["readOnlyHint"] != false {
		t.Fatalf("test_connection_draft must not claim to be read-only: %+v", ann)
	}
	if props, _ := tool["inputSchema"].(map[string]any)["properties"].(map[string]any); props["trust"] != nil {
		t.Fatal("test_connection_draft must not offer a trust argument")
	}
}

func TestTestResultsForTheModelLeaveOutWhatOnlyThePersonConfirms(t *testing.T) {
	res := gpp.TestResult{
		NeedsConfirmation: &gpp.TestConfirmation{
			Kind:        "host-key",
			Text:        "Confirm the SSH host key.",
			Data:        json.RawMessage(`{"host":"b.example.com","fingerprint":"SHA256:x"}`),
			ConfigPatch: json.RawMessage(`{"sshTunnel":{"hostKeys":{"pinned":["ssh-ed25519 AAAA"]}}}`),
		},
		AutoTrustedHostKeys:    []gpp.AutoTrustedHostKey{{Host: "a.example.com", Fingerprint: "SHA256:y"}},
		AutoTrustedConfigPatch: json.RawMessage(`{"hostKeys":{"pinned":["ssh-ed25519 BBBB"]}}`),
	}
	out := testResultForMCP(res, "dr_x")
	conf, _ := out["needsConfirmation"].(map[string]any)
	if conf["configPatch"] != nil || conf["data"] != nil || out["autoTrustedConfigPatch"] != nil || conf["onlyThePerson"] != true || len(conf) != 3 {
		t.Fatalf("expected the trust patches and data to be left out, got %+v", out)
	}
	if !strings.Contains(fmt.Sprint(out["nextStep"]), "grai connections test dr_x --trust") || out["autoTrustedHostKeys"] == nil {
		t.Fatalf("expected the person's next step and the keys GRAI pinned, got %+v", out)
	}
	other := testResultForMCP(gpp.TestResult{NeedsConfirmation: &gpp.TestConfirmation{Kind: "exec-plugin", ConfigPatch: json.RawMessage(`{"allowExecPlugin":true}`)}}, "dr_x")
	if !strings.Contains(fmt.Sprint(other["nextStep"]), "commit_connection_draft") {
		t.Fatalf("expected other confirmations to go through the commit, got %+v", other)
	}
}
