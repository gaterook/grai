package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/approval"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/ops"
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

func TestOpenInGRAISettings(t *testing.T) {
	s := discoverySession(t)
	srv, err := web.New(s.engine)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	s.web = srv
	open := func(screen string) map[string]any {
		t.Helper()
		res := discoveryRPC(t, s, "open_in_grai", map[string]any{"screen": screen})
		raw, _ := json.Marshal(res)
		if bytes.Contains(raw, []byte("http")) || bytes.Contains(raw, []byte("/t/")) {
			t.Fatal("browser sign-in address leaked to MCP")
		}
		return res
	}
	srv.SetBrowserOpener(func(u string) error { return fmt.Errorf("cannot open %s", u) })
	if failed := open("ui"); failed["isError"] != true || !strings.Contains(toolText(failed), "grai ui") {
		t.Fatalf("expected a private CLI fallback, got %+v", failed)
	}
	var links []string
	srv.SetBrowserOpener(func(u string) error { links = append(links, u); return nil })
	for _, name := range []string{"ui", "console"} {
		sc, _ := open(name)["structuredContent"].(map[string]any)
		if sc["opened"] != true || sc["alreadyOpen"] != (name == "console") || sc["screen"] != "console" {
			t.Fatalf("open %s: %+v", name, sc)
		}
	}
	if len(links) != 1 || signInTarget(t, s, links[0]) != "/console" {
		t.Fatal("ui and console must open the same signed-in settings page once")
	}
}

func TestEndpointSharingOnlyOpensSettings(t *testing.T) {
	s := discoverySession(t)
	srv, err := web.New(s.engine)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	s.web = srv
	open := func(args map[string]any) map[string]any {
		t.Helper()
		response := discoveryRPC(t, s, "open_in_grai", args)
		raw, _ := json.Marshal(response)
		for _, private := range []string{"http", "/t/", "private-input"} {
			if bytes.Contains(raw, []byte(private)) {
				t.Fatalf("private data in open_in_grai response")
			}
		}
		return response
	}
	srv.SetBrowserOpener(func(u string) error { return fmt.Errorf("cannot open %s", u) })
	if failed := open(map[string]any{"screen": "sharing"}); failed["isError"] != true || !strings.Contains(toolText(failed), "grai open sharing") {
		t.Fatalf("expected a private fallback, got %+v", failed)
	}
	var links []string
	srv.SetBrowserOpener(func(u string) error { links = append(links, u); return nil })
	for _, key := range []string{"id", "type", "action", "company", "recipient", "permissions"} {
		if res := open(map[string]any{"screen": "Sharing", key: "private-input"}); res["isError"] != true || len(links) != 0 {
			t.Fatalf("accepted sharing argument %q", key)
		}
	}
	for call, cards := range []bool{false, true} {
		s.supportsUI = cards
		listed := discoveryListing(t, s)
		schema, _ := json.Marshal(listed["open_in_grai"]["inputSchema"])
		if !bytes.Contains(schema, []byte("sharing")) || !strings.Contains(serverInstructions, `open_in_grai(screen: "sharing")`) {
			t.Fatal("missing guidance for opening endpoint sharing")
		}
		for name := range listed {
			if strings.Contains(name, "share") || strings.Contains(name, "sharing") {
				t.Fatalf("unexpected sharing action %q in tools/list", name)
			}
		}
		sc, _ := open(map[string]any{"screen": "sharing"})["structuredContent"].(map[string]any)
		if sc["screen"] != "sharing" || sc["opened"] != true || sc["alreadyOpen"] != (call > 0) {
			t.Fatalf("unexpected result from opening endpoint sharing: %+v", sc)
		}
	}
	if len(links) != 1 || signInTarget(t, s, links[0]) != "/sharing" {
		t.Fatal("the browser must receive a single link to the settings page without parameters")
	}
}

func TestOpenInGRAIWithoutAWebServerPointsToTheCLI(t *testing.T) {
	s := discoverySession(t)
	res := discoveryRPC(t, s, "open_in_grai", map[string]any{"screen": "approvals"})
	if res["isError"] != true || !strings.Contains(toolText(res), "grai open approvals") {
		t.Fatalf("expected a pointer to `grai open approvals`, got %+v", res)
	}
}

// signInTarget returns the page a one-time sign-in link opens. Sign-in links live only
// in the web server's memory, so the test opens the link and reads the sign-in page.
func signInTarget(t *testing.T, _ *Session, link string) string {
	t.Helper()
	if !strings.Contains(link, "/t/") {
		t.Fatalf("expected a one-time sign-in link, got %s", link)
	}
	resp, err := http.Get(link)
	if err != nil {
		t.Fatalf("open %s: %v", link, err)
	}
	page, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	const open = `<script id="grai-signin" type="application/json">`
	var data struct {
		Target string `json:"target"`
	}
	i := bytes.Index(page, []byte(open))
	j := bytes.Index(page[max(i, 0):], []byte("</script>"))
	if resp.StatusCode != http.StatusOK || i < 0 || j < 0 || json.Unmarshal(page[i+len(open):i+j], &data) != nil || data.Target == "" {
		t.Fatalf("expected a sign-in page behind %s, got status %d", link, resp.StatusCode)
	}
	return data.Target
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
	if next := fmt.Sprint(out["nextStep"]); !strings.Contains(next, "the person trusts the key on the connection's page in GRAI") ||
		!strings.Contains(next, "commit_connection_draft") || strings.Contains(next, "--trust") || out["autoTrustedHostKeys"] == nil {
		t.Fatalf("expected the person's next step and the keys GRAI pinned, got %+v", out)
	}
	other := testResultForMCP(gpp.TestResult{NeedsConfirmation: &gpp.TestConfirmation{Kind: "exec-plugin", ConfigPatch: json.RawMessage(`{"allowExecPlugin":true}`)}}, "dr_x")
	if !strings.Contains(fmt.Sprint(other["nextStep"]), "commit_connection_draft") {
		t.Fatalf("expected other confirmations to go through the commit, got %+v", other)
	}
}

// X-04: a model's session reads and declines only its own client's approvals, and lists
// only its own client's tool calls: another client's results are not its to read.
func TestSessionsReadOnlyTheirOwnApprovalsAndActivity(t *testing.T) {
	a := discoverySession(t)
	a.clientName, a.supportsUI = "client-a", true
	sameClient := &Session{engine: a.engine, clientName: "CLIENT-A", endpointSlug: "default", supportsUI: true}
	b := &Session{engine: a.engine, clientName: "client-b", endpointSlug: "default", supportsUI: true}
	ctx := context.Background()

	done := pendingConnectionApproval(t, a, "scope-pg")
	ap, err := a.engine.GetApproval(ctx, done)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.engine.DecideApproval(ctx, ops.DecideApprovalRequest{IDOrHandle: done, Decision: "approve", DigestPrefix: ap.Digest[:10], Via: "app"}); err != nil {
		t.Fatal(err)
	}
	pending := pendingConnectionApproval(t, a, "scope-pg-2")

	for _, s := range []*Session{a, sameClient} {
		if res := discoveryRPC(t, s, "approval_status", map[string]any{"handle": done}); res["isError"] == true || res["structuredContent"].(map[string]any)["result"] == nil {
			t.Fatalf("%s cannot read its own approval: %v", s.clientName, res)
		}
	}
	for name, args := range map[string]map[string]any{
		"approval_status":      {"handle": done},
		"approval_card":        {"handle": done},
		"approval_card_action": {"handle": done, "action": "status"},
	} {
		if res := discoveryRPC(t, b, name, args); res["isError"] != true || strings.Contains(toolText(res), "scope-pg") {
			t.Errorf("%s gave client-b another client's approval: %v", name, res)
		}
	}
	if res := discoveryRPC(t, b, "approval_card_action", map[string]any{"handle": pending, "action": "decline"}); res["isError"] != true {
		t.Fatalf("client-b declined client-a's request: %v", res)
	}
	for _, s := range []*Session{a, b} {
		res := discoveryRPC(t, s, "open_in_grai", map[string]any{"screen": "Approval", "id": pending})
		// This session has no page server: its own request gets that far, another's does not.
		if mine := s == a; strings.Contains(toolText(res), "cannot open a browser") != mine {
			t.Fatalf("open_in_grai by %s: %v", s.clientName, res)
		}
	}
	if ap, _ := a.engine.GetApproval(ctx, pending); ap.Status != store.ApprovalStatusPending {
		t.Fatalf("client-a's request is %s", ap.Status)
	}

	count := func(s *Session) (float64, float64) {
		res := discoveryRPC(t, s, "list_approvals", map[string]any{})["structuredContent"].(map[string]any)
		return res["count"].(float64), res["pendingCount"].(float64)
	}
	if all, waiting := count(a); all != 2 || waiting != 1 {
		t.Fatalf("list_approvals for client-a: %v, %v pending", all, waiting)
	}
	if all, waiting := count(b); all != 0 || waiting != 0 {
		t.Fatalf("list_approvals for client-b: %v, %v pending", all, waiting)
	}
	for _, s := range []*Session{a, b} {
		text := toolText(discoveryRPC(t, s, "list_connections", map[string]any{})) + fmt.Sprint(discoveryRPC(t, s, "list_connections", map[string]any{})["structuredContent"])
		if mine := s == a; strings.Contains(text, "Review 1 pending approval") != mine {
			t.Fatalf("list_connections for %s counts another client's approvals: %s", s.clientName, text)
		}
	}
	snap := discoveryRPC(t, b, "grai_console_snapshot", map[string]any{})["structuredContent"].(map[string]any)
	if approvals, _ := snap["approvals"].([]any); len(approvals) != 0 {
		t.Fatalf("client-b's console shows %d approvals of client-a", len(approvals))
	}

	// A tool call of client-a: it fails, but GRAI records it.
	discoveryConnection(t, a, "scope-logs", fixtureDefinitions(1))
	discoveryRPC(t, a, "call_read_tool", map[string]any{"connection": "scope-logs", "tool": "read_00", "arguments": map[string]any{"connection": "scope-logs", "traceId": "secret-trace-7"}})
	callID := func(s *Session) float64 {
		res := discoveryRPC(t, s, "list_activity", map[string]any{})
		items, _ := res["structuredContent"].(map[string]any)["items"].([]any)
		for _, it := range items {
			if m := it.(map[string]any); m["kind"] == "tool_call" {
				return m["id"].(float64)
			}
		}
		return 0
	}
	id := callID(a)
	if id == 0 || callID(b) != 0 {
		t.Fatalf("list_activity: client-a sees call %v, client-b sees call %v", id, callID(b))
	}
	if res := discoveryRPC(t, a, "activity_detail", map[string]any{"id": id, "kind": "tool_call"}); res["isError"] == true {
		t.Fatalf("client-a cannot read its own call: %v", res)
	}
	if res := discoveryRPC(t, b, "activity_detail", map[string]any{"id": id, "kind": "tool_call"}); res["isError"] != true {
		t.Fatalf("client-b read client-a's call: %v", res)
	}
}

// K-06: every tool that shows the model an approval or the activity shows the version of an
// action its connector wrote for the model, never the action, which holds a line of the file
// the write replaces, and masks that version even when it was stored as it came. The person's
// log keeps the action.
func TestModelToolsShowTheConnectorsVersionOfAnAction(t *testing.T) {
	s := discoverySession(t)
	s.supportsUI = true
	ctx := context.Background()
	const (
		oldLine = "server_name billing-7f2.internal.example;"
		version = "Replace site.conf with:\n+server_name app.example;\n"
		key     = "AKIAIOSFODNN7EXAMPLE"
	)
	grant, ep, err := s.engine.EnsureClientGrant(ctx, s.clientName, s.endpointSlug)
	if err != nil {
		t.Fatal(err)
	}
	request := func(callID string, preview gpp.ActionPreview) store.Approval {
		t.Helper()
		ticket, err := s.engine.Approvals().RequestOrReuse(ctx, approval.NewRequest{
			Kind: store.ApprovalKindToolCall, EndpointID: ep.ID, EndpointSlug: ep.Slug, ClientID: grant.ID, ClientLabel: grant.ClientName,
			Connection: "box", Env: gpp.EnvDev, CallID: callID, ToolName: "ssh_write_file", ToolKey: "ssh_write_file",
			Arguments: json.RawMessage(`{"path":"/srv/app/site.conf","content":"server_name app.example;\n","call":"` + callID + `"}`),
			Preview:   preview,
		})
		if err != nil {
			t.Fatal(err)
		}
		return ticket.Approval
	}
	const oldDigest = "9b74c9897bac770ffc029102a200c5de4f1a7b2c3d4e5f60718293a4b5c6d7e8"
	written := request("call-k06", gpp.ActionPreview{Kind: "TEXT", Language: "diff", Text: "-" + oldLine + "\n+server_name app.example;\n",
		ModelText: version + "# aws_access_key_id " + key + "\n", Summary: "replace /srv/app/site.conf",
		ModelHidden: []string{"sha256Before"}, Payload: json.RawMessage(`{"path":"/srv/app/site.conf","sha256Before":"` + oldDigest + `"}`)})
	// A connector may hide payload values without writing a version for the model.
	hidden := request("call-k06-hidden", gpp.ActionPreview{Kind: "TEXT", Language: "text", Text: "put /srv/data/report.csv (12 bytes)", Summary: "put report.csv",
		ModelHidden: []string{"before"}, Payload: json.RawMessage(`{"before":{"etag":"0x8DCB91A2F3E4D5C6"}}`)})
	handle := written.ID
	// The digest binds the whole action, so the model could test guesses of the old line
	// or the hidden values against it: no model tool shows it, whole or as the short form
	// in summaries. The person's lists show it.
	digests := []string{written.Digest[:12], hidden.Digest[:12]}
	for _, ap := range []store.Approval{written, hidden} {
		if c := s.engine.BuildApprovalCardForPerson(ctx, ap); c.Digest != ap.Digest {
			t.Fatalf("the person's list card of %s has digest %q", ap.ID, c.Digest)
		}
	}
	check := func(stage string) {
		t.Helper()
		for name, args := range map[string]map[string]any{
			"approval_card":          {"handle": handle},
			"approval_status":        {"handle": handle},
			"approval_card_action":   {"handle": handle, "action": "status"},
			"approval_card/hidden":   {"handle": hidden.ID},
			"approval_status/hidden": {"handle": hidden.ID},
			"list_approvals":         {},
			"list_activity":          {},
			"grai_console_snapshot":  {},
		} {
			res := discoveryRPC(t, s, strings.TrimSuffix(name, "/hidden"), args)
			b, _ := json.Marshal(res)
			if res["isError"] == true || strings.Contains(string(b), oldLine) || strings.Contains(string(b), key) || strings.Contains(string(b), oldDigest) || strings.Contains(string(b), "0x8DCB91A2F3E4D5C6") {
				t.Fatalf("%s: %s shows the model the action: %s", stage, name, b)
			}
			for _, digest := range digests {
				if strings.Contains(string(b), digest) {
					t.Fatalf("%s: %s shows the model a digest: %s", stage, name, b)
				}
			}
		}
		snapshot := discoveryRPC(t, s, "grai_console_snapshot", map[string]any{})
		if b, _ := json.Marshal(snapshot); !strings.Contains(string(b), "Replace site.conf with:") {
			t.Fatalf("%s: the model's console lacks the model's version: %s", stage, b)
		}
		items, _ := discoveryRPC(t, s, "list_activity", map[string]any{})["structuredContent"].(map[string]any)["items"].([]any)
		shown, kept := false, false
		for _, it := range items {
			m := it.(map[string]any)
			if m["kind"] != "tool_call" {
				continue
			}
			res := discoveryRPC(t, s, "activity_detail", map[string]any{"id": m["id"], "kind": "tool_call"})
			b, _ := json.Marshal(res)
			if res["isError"] == true || strings.Contains(string(b), oldLine) || strings.Contains(string(b), key) {
				t.Fatalf("%s: activity_detail shows the model the action: %s", stage, b)
			}
			shown = shown || strings.Contains(string(b), "Replace site.conf with:")
			det, err := s.engine.GetActivityDetail(ctx, "tool_call", int64(m["id"].(float64)))
			if err != nil {
				t.Fatal(err)
			}
			kept = kept || strings.Contains(det.ActionText, oldLine)
		}
		if !shown || !kept {
			t.Fatalf("%s: the model's detail shows its version: %v, the person's log keeps the action: %v", stage, shown, kept)
		}
	}
	check("pending")
	card := discoveryRPC(t, s, "approval_card", map[string]any{"handle": handle})["structuredContent"].(map[string]any)
	if req := card["request"].(map[string]any); !strings.HasPrefix(fmt.Sprint(req["text"]), version) || req["shownInFull"] == true || card["canApprove"] == true {
		t.Fatalf("the model's card: %v", card)
	}
	if res := discoveryRPC(t, s, "approval_card_action", map[string]any{"handle": handle, "action": "decline"}); res["isError"] == true {
		t.Fatalf("decline: %v", res)
	}
	check("declined")
}
