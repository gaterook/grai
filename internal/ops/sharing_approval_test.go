package ops

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/approval"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/internal/teams"
)

func TestSharedToolApprovalOnlyForwardsReviewedCall(t *testing.T) {
	e := newTestEngine(t)
	ctx := t.Context()
	share := teams.Share{
		ID: "share-id", Title: "Production metrics", Env: "prod", Host: "host@example.org", Recipient: "client@example.org",
		Device: "host-key", Peer: "client-key", State: "active", ExpiresAt: time.Now().UTC().Add(time.Hour),
		Tools: []teams.Tool{{Connection: "reports", Tool: "export", Mutating: true, InputSchema: json.RawMessage(`{"type":"object"}`)}},
	}
	status := teams.Status{Email: share.Recipient, Device: share.Peer, Shares: []teams.Share{share}}
	directory := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/v1/status" {
			t.Errorf("forwarded an unapproved call to %s", r.URL.Path)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(status)
	}))
	defer directory.Close()
	e.sharing.current.Store(&sharingSession{
		Account: &teams.Account{Server: directory.URL, Email: share.Recipient, Device: share.Peer},
		Pins:    map[string]pinnedShare{share.ID: {Digest: digestShare(share), Peer: share.Device}},
		Modes:   map[string]string{modeKey(share.ID, "reports", "export"): "APPROVAL"},
	})
	tools, err := e.SharedTools(ctx)
	if err != nil || len(tools) != 1 {
		t.Fatalf("get received tool: %+v %v", tools, err)
	}
	tool := tools[0]
	args := json.RawMessage(`{"z":9007199254740993,"a":"private payload"}`)
	if _, err := e.askForward(ctx, tool, args, true, "client"); err == nil {
		t.Fatal("accepted a read-only request")
	}
	if _, err := e.askForward(ctx, tool, json.RawMessage(`{"arg":1,"arg":2}`), false, "client"); err == nil {
		t.Fatal("accepted ambiguous arguments")
	}
	var handle string
	for _, reused := range []bool{false, true} {
		raw, err := e.askForward(ctx, tool, args, false, "client")
		if err != nil {
			t.Fatal(err)
		}
		var result struct {
			Structured struct {
				Status string
				Handle string
				Reused bool
			} `json:"structuredContent"`
		}
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		got := result.Structured
		if got.Status != "pending_approval" || !strings.HasPrefix(got.Handle, "ap_") || got.Reused != reused || reused && got.Handle != handle || !strings.Contains(string(raw), "approval_status") {
			t.Fatalf("bad pending result: %s", raw)
		}
		if strings.Contains(string(raw), share.Host) || strings.Contains(string(raw), "private payload") {
			t.Fatal("pending response exposed private details")
		}
		handle = got.Handle
	}
	if _, err := e.GetApprovalForClient(ctx, handle, "different-client"); err == nil {
		t.Fatal("cross-client approval access")
	}
	ap, err := e.GetApprovalForClient(ctx, handle, "client")
	if err != nil || ap.Status != store.ApprovalStatusPending {
		t.Fatalf("approval: %+v %v", ap, err)
	}
	cr, err := approval.ChangeRequestOf(ap)
	if err != nil || cr["argumentsText"] != string(args) {
		t.Fatalf("lost argument bytes: %+v %v", cr, err)
	}
	review := e.BuildApprovalCardInFull(ctx, ap)
	if review.ChangeType != sharedToolChange || review.Environment != "prod" || !review.CommentRequired || !strings.Contains(review.Request.Text, share.Host) || !strings.Contains(review.Request.Text, string(args)) {
		t.Fatalf("person cannot review the exact call: %+v", review)
	}
	model := e.BuildApprovalCard(ctx, ap)
	if model.Digest != "" || strings.Contains(model.Request.Text, share.Host) || strings.Contains(model.Request.Text, "private payload") {
		t.Fatalf("private review exposed: %+v", model)
	}
	decision := DecideApprovalRequest{IDOrHandle: handle, Decision: "approve", DigestPrefix: ap.Digest[:10], Comment: "ok", Via: "mcp"}
	if _, err := e.DecideApproval(ctx, decision); err == nil {
		t.Fatal("MCP approved the call")
	}
	if err := e.SetSharedMode(ctx, share.ID, tool.Connection, tool.Tool, "FORWARD"); err != nil {
		t.Fatal(err)
	}
	decision.Via = "app"
	done, err := e.DecideApproval(ctx, decision)
	if err != nil || done.Status != store.ApprovalStatusFailed || !strings.Contains(done.ErrorText, "changed") {
		t.Fatalf("stale approval not refused: %s %q %v", done.Status, done.ErrorText, err)
	}
	visible, err := e.WaitApproval(ctx, handle, 1)
	if err != nil || visible.Status != store.ApprovalStatusFailed {
		t.Fatalf("wait did not see decision: %s %v", visible.Status, err)
	}
}
