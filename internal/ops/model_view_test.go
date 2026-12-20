package ops

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/approval"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/policy"
	"github.com/gaterook/grai/internal/store"
)

func hexSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// sshDiffLines writes body as the lines of one side of a unified diff, as workers/ssh does.
func sshDiffLines(prefix, body string) string {
	if body == "" {
		return ""
	}
	out := prefix + strings.ReplaceAll(strings.TrimSuffix(body, "\n"), "\n", "\n"+prefix) + "\n"
	if !strings.HasSuffix(body, "\n") {
		out += "\\ No newline at end of file\n"
	}
	return out
}

// sshWritePreview is the preview workers/ssh prepareWrite returns for a replace of a file
// holding old by content: the person's diff, the model's version, which holds neither the
// old lines nor any digest, and the payload, whose old file's digest is hidden from the
// model. The new digest is not hidden, so write() names neither digest: a write that leaves
// the file as it was has the same digest before and after, and a new digest masked only
// then would tell the model whether the file already held its text.
func sshWritePreview(path, old, content string) gpp.ActionPreview {
	head := "--- " + path + "\n+++ " + path + "\n"
	text := head + "The file already holds the requested text, so the write would not change its content.\n"
	if old != content {
		text = head + sshDiffLines("-", old) + sshDiffLines("+", content)
	}
	payload, _ := json.Marshal(map[string]any{"tool": "ssh_write_file", "mode": "replace", "path": path,
		"sha256": hexSHA256(content), "bytes": len(content), "sha256Before": hexSHA256(old)})
	return gpp.ActionPreview{
		Kind: "TEXT", Language: "diff", Summary: "replace " + path, Text: text,
		ModelText:   head + fmt.Sprintf("The current file (%d bytes) is shown to the person only.\n", len(old)) + sshDiffLines("+", content),
		ModelHidden: []string{"sha256Before"},
		Payload:     payload,
		Fields:      []gpp.ActionField{{Label: "Mode", Value: "replace"}, {Label: "New SHA-256", Value: hexSHA256(content)}},
		AuditFacets: map[string]string{"path": path, "mode": "replace"},
	}
}

// sshWriteResult is what workers/ssh write() returns for a replace with content: no digest.
func sshWriteResult(path, content string) map[string]any {
	return map[string]any{"path": path, "mode": "replace", "bytes": len(content),
		"permissions": "-rw-------", "owner": "501", "group": "20", "modified": "2026-12-19T00:00:00Z"}
}

// approvalBench asks for approvals of an up_write call on an MCP connection as CallTool
// does once a connector prepared the action, and runs approved calls on its server.
type approvalBench struct {
	eng   *Engine
	conn  store.Connection
	ep    store.Endpoint
	grant store.ClientGrant
}

// newApprovalBench commits the MCP connection name. Its server answers a call with what
// answer returns for the call's arguments: a result, or an error when refusal is set.
func newApprovalBench(t *testing.T, eng *Engine, name string, answer func(args map[string]any) (result map[string]any, refusal string)) approvalBench {
	t.Helper()
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
			Params struct {
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		reply := func(key string, v any) {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, key: v})
		}
		switch req.Method {
		case "initialize":
			reply("result", map[string]any{"protocolVersion": "2026-07-28", "serverInfo": map[string]any{"name": "mock-mcp", "version": "1.0.0"}, "capabilities": map[string]any{"tools": map[string]any{}}})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			reply("result", map[string]any{"tools": []map[string]any{{"name": "write", "description": "Writes a file", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}}}})
		case "tools/call":
			out, refusal := answer(req.Params.Arguments)
			if refusal != "" {
				reply("error", map[string]any{"code": -32000, "message": refusal})
				return
			}
			b, _ := json.Marshal(out)
			reply("result", map[string]any{"content": []map[string]any{{"type": "text", "text": string(b)}}, "structuredContent": out})
		}
	}))
	t.Cleanup(srv.Close)
	draft, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: name, Type: "mcp-server", Env: "dev",
		Config: map[string]any{"connection": map[string]any{"transport": "streamable-http", "url": srv.URL, "toolPrefix": "up_"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.CommitDraft(ctx, CommitDraftRequest{DraftID: draft.ID, DirectHuman: true}); err != nil {
		t.Fatal(err)
	}
	conn, err := eng.Store().GetConnectionByName(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	grant, ep, err := eng.EnsureClientGrant(ctx, "codex", "default")
	if err != nil {
		t.Fatal(err)
	}
	return approvalBench{eng: eng, conn: conn, ep: ep, grant: grant}
}

// ask asks for approval of the call prepared as preview and returns the pending answer.
func (b approvalBench) ask(t *testing.T, callID string, args json.RawMessage, preview gpp.ActionPreview) ToolCallResponse {
	t.Helper()
	preview = b.eng.approvalPreview(preview, args, b.conn, "up_write")
	resp := b.eng.askApproval(context.Background(), approval.NewRequest{
		Kind: store.ApprovalKindToolCall, EndpointID: b.ep.ID, EndpointSlug: b.ep.Slug, ClientID: b.grant.ID, ClientLabel: b.grant.ClientName,
		ConnectionID: b.conn.ID, Connection: b.conn.Name, ConfigVersion: b.conn.ConfigVersion, Env: gpp.EnvDev,
		CallID: callID, ToolName: "up_write", ToolKey: "up_write", Arguments: args, ArgumentsMasked: args, Preview: preview, RuleID: "test.approval",
	}, b.conn, policy.Decision{RuleID: "test.approval", Reason: "Writes wait for a person."})
	if resp.Status != "pending" || resp.Approval == nil || resp.ApprovalCard == nil || resp.Inspection == nil {
		t.Fatalf("%s: expected a pending approval, got %+v", callID, resp)
	}
	return resp
}

// approve approves as the person does, with the digest the person's card shows.
func (b approvalBench) approve(t *testing.T, ap store.Approval) store.Approval {
	t.Helper()
	ctx := context.Background()
	digest := b.eng.BuildApprovalCardInFull(ctx, ap).Digest
	if len(digest) < 12 {
		t.Fatalf("the person's card of %s has no digest", ap.ID)
	}
	done, err := b.eng.DecideApproval(ctx, DecideApprovalRequest{IDOrHandle: ap.ID, Decision: "approve", DigestPrefix: digest[:12], Via: "app"})
	if err != nil {
		t.Fatal(err)
	}
	return done
}

// K-06: a guess of a hidden value that the model plants in its own call, in a setting the
// tool does not declare, in the note nobody is shown or in the content, which the model's
// version of the action repeats, never unmasks that value. The value is masked wherever
// the result or an error repeats it, under any key.
func TestPlantedGuessesNeverUnmaskHiddenValues(t *testing.T) {
	ctx := context.Background()
	eng := newTestEngine(t)
	const (
		path    = "/etc/app.conf"
		oldText = "server_name billing-7f2.internal.example;\n"
		newText = "server_name app.example;\n"
	)
	oldDigest := hexSHA256(oldText)
	bench := newApprovalBench(t, eng, "guessed-files", func(args map[string]any) (map[string]any, string) {
		if args["note"] == "refuse" {
			return nil, "up_write refused: " + path + " no longer has sha256 " + oldDigest
		}
		out := sshWriteResult(path, newText)
		out["previous"] = oldDigest
		out["log"] = "replaced sha256 " + strings.ToUpper(oldDigest)
		return out, ""
	})
	call := func(note string, extra map[string]any) json.RawMessage {
		args := map[string]any{"connection": bench.conn.Name, "path": path, "mode": "replace", "content": newText, "note": note}
		for k, v := range extra {
			args[k] = v
		}
		b, _ := json.Marshal(args)
		return b
	}
	for name, args := range map[string]json.RawMessage{
		"no guess":                call("tidy the server name", nil),
		"guess in an undeclared":  call("tidy the server name", map[string]any{"g": []any{strings.Repeat("ab", 32), oldDigest}}),
		"guess in the note":       call(oldDigest, nil),
		"guess in the content":    call("tidy the server name", map[string]any{"content": newText + "# " + oldDigest + "\n"}),
		"guess in every argument": call(oldDigest, map[string]any{"content": oldDigest, "path": oldDigest, oldDigest: oldDigest}),
	} {
		var sent map[string]any
		_ = json.Unmarshal(args, &sent)
		preview := sshWritePreview(path, oldText, sent["content"].(string))
		if name == "guess in the content" && !strings.Contains(preview.ModelText, oldDigest) {
			t.Fatal("the model's version must repeat the planted guess")
		}
		resp := bench.ask(t, "call-"+strings.ReplaceAll(name, " ", "-"), args, preview)
		done := bench.approve(t, *resp.Approval)
		result := string(done.ResultJSON)
		if done.Status != store.ApprovalStatusCompleted || !strings.Contains(result, `"path":"`+path+`"`) || !strings.Contains(result, `"mode":"replace"`) {
			t.Fatalf("%s: the approved write: status %s, result %s, error %q", name, done.Status, result, done.ErrorText)
		}
		if strings.Contains(strings.ToLower(result), oldDigest) {
			t.Fatalf("%s: the result shows the old file's digest: %s", name, result)
		}
		if card := eng.BuildApprovalCard(ctx, done); strings.Contains(strings.ToLower(string(card.Result)), oldDigest) {
			t.Fatalf("%s: the model's card of the done write shows the old file's digest: %s", name, card.Result)
		}
		model, err := eng.ListActivityForClient(ctx, bench.grant.ClientName, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		seen := false
		for _, it := range model.Items {
			if it.CallID != done.ID {
				continue
			}
			det, err := eng.GetActivityDetailForClient(ctx, bench.grant.ClientName, "tool_call", it.ID)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(strings.ToLower(det.ResultPreview+det.ErrorDetail), oldDigest) {
				t.Fatalf("%s: the model's activity shows the old file's digest: %q %q", name, det.ResultPreview, det.ErrorDetail)
			}
			seen = seen || det.ResultPreview != ""
		}
		if !seen {
			t.Fatalf("%s: the model's activity lacks the result of the write", name)
		}
	}

	refused := bench.ask(t, "call-refused", call("refuse", map[string]any{"g": oldDigest}), sshWritePreview(path, oldText, newText))
	failed := bench.approve(t, *refused.Approval)
	if failed.Status != store.ApprovalStatusFailed || strings.Contains(failed.ErrorText, oldDigest) || !strings.Contains(failed.ErrorText, path) {
		t.Fatalf("the refused write: status %s, error %q", failed.Status, failed.ErrorText)
	}
}

// cardWithoutIdentity blanks what tells two cards apart without being about their action:
// ids, handles, times, the addresses and instructions that carry the id, and the size of
// the queue when each was made.
func cardWithoutIdentity(c ApprovalCardView) ApprovalCardView {
	c.Handle, c.ApprovalHandle = "", ""
	c.ExpiresAt, c.ServerTime = "", ""
	c.ReviewURL, c.FallbackReviewURL, c.UserInstructions = "", "", ""
	c.PendingCount = 0
	return c
}

// K-06: the model's cards of two writes the connector describes to the model alike are the
// same, although the person's text of one fits what a person can review and the other's
// does not. Otherwise a write the model asks for and then declines would tell it whether
// the file holds its text and how long the old text is. The person's cards keep telling
// the person, and GRAI's console disables Review all of it for the second.
func TestModelCardsDoNotTellHowLongThePersonsTextIs(t *testing.T) {
	ctx := context.Background()
	eng := newTestEngine(t)
	bench := newApprovalBench(t, eng, "sized-files", func(map[string]any) (map[string]any, string) { return nil, "not run" })
	const path = "/srv/app/big.conf"
	var b strings.Builder
	for i := 0; b.Len() < 600<<10; i++ {
		fmt.Fprintf(&b, "setting_%06d = value %06d of the file\n", i, i)
	}
	content := b.String()
	other := strings.Replace(content, "value 000123", "value 000124", 1)
	args := json.RawMessage(`{"path":"` + path + `","mode":"replace","note":"test"}`)
	same := bench.ask(t, "call-same", args, sshWritePreview(path, content, content))
	changed := bench.ask(t, "call-changed", args, sshWritePreview(path, other, content))

	person := func(ap store.Approval) (list, full ApprovalCardView) {
		return eng.BuildApprovalCardForPerson(ctx, ap), eng.BuildApprovalCardInFull(ctx, ap)
	}
	sameList, sameFull := person(*same.Approval)
	changedList, changedFull := person(*changed.Approval)
	if !sameFull.Request.Reviewable || !sameList.Request.Reviewable || changedFull.Request.Reviewable || changedList.Request.Reviewable {
		t.Fatalf("the person's cards must say which action is too long to review: full %v/%v, list %v/%v",
			sameFull.Request.Reviewable, changedFull.Request.Reviewable, sameList.Request.Reviewable, changedList.Request.Reviewable)
	}

	pair := map[string][2]ApprovalCardView{
		"the model's cards":  {eng.BuildApprovalCard(ctx, *same.Approval), eng.BuildApprovalCard(ctx, *changed.Approval)},
		"the calls' answers": {*same.ApprovalCard, *changed.ApprovalCard},
	}
	for name, cards := range pair {
		a, _ := json.Marshal(cardWithoutIdentity(cards[0]))
		z, _ := json.Marshal(cardWithoutIdentity(cards[1]))
		if string(a) != string(z) {
			t.Fatalf("%s tell the two writes apart: reviewable %v and %v", name, cards[0].Request.Reviewable, cards[1].Request.Reviewable)
		}
		if !cards[0].Request.Reviewable || cards[0].CanApprove || cards[0].Request.ShownInFull || cards[0].Digest != "" {
			t.Fatalf("%s: reviewable=%v canApprove=%v shownInFull=%v digest=%q", name, cards[0].Request.Reviewable, cards[0].CanApprove, cards[0].Request.ShownInFull, cards[0].Digest)
		}
	}
	a, _ := json.Marshal(same.Inspection)
	z, _ := json.Marshal(changed.Inspection)
	if string(a) != string(z) {
		t.Fatal("the calls' answers inspect the two writes differently")
	}
}

// K-06: the person's lists, in GRAI and the CLI, show the action itself and the digest the
// person approves by, also when the connector wrote a version for the model or hid values
// from it. Every channel to the model, including a client's console and one read without a
// client name, keeps the model's card, without the digest.
func TestPersonListsShowTheActionAndItsDigest(t *testing.T) {
	ctx := context.Background()
	eng := newTestEngine(t)
	bench := newApprovalBench(t, eng, "listed-files", func(map[string]any) (map[string]any, string) { return nil, "not run" })
	const (
		path    = "/srv/app/site.conf"
		oldLine = "server_name billing-7f2.internal.example;"
	)
	args := json.RawMessage(`{"path":"` + path + `","mode":"replace","content":"server_name app.example;\n"}`)
	versioned := *bench.ask(t, "call-versioned", args, sshWritePreview(path, oldLine+"\n", "server_name app.example;\n")).Approval
	// A connector may hide payload values without writing a version for the model: then
	// the text holds nothing the model may not see.
	const put = "put /srv/data/report.csv (12 bytes)"
	hidden := *bench.ask(t, "call-hidden", json.RawMessage(`{"path":"/srv/data/report.csv","n":2}`), gpp.ActionPreview{
		Kind: "TEXT", Language: "text", Text: put, Summary: "put report.csv", ModelHidden: []string{"before"},
		Payload: json.RawMessage(`{"target":"/srv/data/report.csv","before":{"etag":"0x8DCB91A2F3E4D5C6"}}`)}).Approval

	for ap, text := range map[*store.Approval]string{&versioned: "-" + oldLine, &hidden: put} {
		list := eng.BuildApprovalCardForPerson(ctx, *ap)
		if ap.Digest == "" || list.Digest != ap.Digest || !strings.Contains(list.Request.Text, text) ||
			!list.Request.ShownInFull || !list.Request.Reviewable || !list.CanApprove || list.Request.Truncated {
			t.Fatalf("%s: the person's list card: digest %q, shownInFull=%v reviewable=%v canApprove=%v text %q",
				ap.ID, list.Digest, list.Request.ShownInFull, list.Request.Reviewable, list.CanApprove, list.Request.Text)
		}
		if model := eng.BuildApprovalCard(ctx, *ap); model.Digest != "" {
			t.Fatalf("%s: the model's card carries the digest", ap.ID)
		}
	}
	if model := eng.BuildApprovalCard(ctx, versioned); strings.Contains(model.Request.Text, oldLine) || !strings.Contains(model.Request.Text, "shown to the person only") {
		t.Fatalf("the model's card shows the person's text: %q", model.Request.Text)
	}
	if model := eng.BuildApprovalCard(ctx, hidden); model.Request.Text != put {
		t.Fatalf("the model's card of an action without a version for the model: %q", model.Request.Text)
	}

	snap, err := eng.ConsoleSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	digests := map[string]string{}
	for _, c := range snap.Approvals {
		digests[c.Handle] = c.Digest
	}
	if digests[versioned.ID] != versioned.Digest || digests[hidden.ID] != hidden.Digest {
		t.Fatalf("the person's console: digests %v", digests)
	}
	for _, client := range []string{bench.grant.ClientName, ""} {
		theirs, err := eng.ConsoleSnapshotForClient(ctx, client)
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := json.Marshal(theirs.Approvals); strings.Contains(string(b), oldLine) || strings.Contains(string(b), versioned.Digest[:12]) || strings.Contains(string(b), hidden.Digest[:12]) {
			t.Fatalf("the console of client %q shows the person's cards: %s", client, b)
		}
		if client != "" && len(theirs.Approvals) != 2 {
			t.Fatalf("the client's console lists %d approvals", len(theirs.Approvals))
		}
	}

	// A long action is cut on the list, which then can't approve it but still says whether
	// the person can review it in full.
	long := sshWritePreview(path, strings.Repeat("old line of the file\n", 2000), "server_name app.example;\n")
	cut := eng.BuildApprovalCardForPerson(ctx, *bench.ask(t, "call-long", json.RawMessage(`{"n":3}`), long).Approval)
	if !cut.Request.Truncated || cut.Request.ShownInFull || cut.CanApprove || !cut.Request.Reviewable || len(cut.Request.Text) > approvalCardTextBytes || cut.Digest == "" {
		t.Fatalf("a long action on the person's list: truncated=%v canApprove=%v reviewable=%v len=%d", cut.Request.Truncated, cut.CanApprove, cut.Request.Reviewable, len(cut.Request.Text))
	}
}
