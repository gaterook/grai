package ops

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/internal/teams"
	"github.com/gaterook/grai/internal/teams/hub"
)

// A real GRAI engine on each side, an in-process company service and an
// upstream MCP server. Only mail delivery and the upstream are simulated.
func TestCompanySharingAcrossHomes(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
	defer cancel()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	codes := make(chan string, 2)
	h, err := hub.New(db, func(_ context.Context, email, code string) error { codes <- code; return nil })
	if err != nil {
		t.Fatal(err)
	}
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/call" || r.URL.Path == "/v1/reply" || r.URL.Path == "/v1/action" {
			raw, _ := io.ReadAll(r.Body)
			if bytes.Contains(raw, []byte("private-argument")) || bytes.Contains(raw, []byte("private-result")) || bytes.Contains(raw, []byte("streamable-http")) {
				t.Error("relay saw connector settings, arguments or results")
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(service.Close)
	host := newTestEngine(t)
	peerConfig := Config{HomeDir: t.TempDir(), DisableSandbox: true, Role: "daemon"}
	peer, err := Open(peerConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if peer != nil {
			_ = peer.Close(context.Background())
		}
	})
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	login := func(e *Engine, email string) teams.Status {
		in := teams.SignIn{Server: service.URL, Email: email}
		must(e.SharingCode(ctx, in))
		in.Code = <-codes
		must(e.SharingLogin(ctx, in))
		status, err := e.SharingStatus(ctx)
		must(err)
		return status
	}
	alice, bob := login(host, "alice@example.org"), login(peer, "bob@example.org")
	if alice.Device == bob.Device {
		t.Fatal("same device")
	}
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any
			Method string
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		var result json.RawMessage
		switch req.Method {
		case "initialize":
			result = json.RawMessage(`{"protocolVersion":"2026-07-28","serverInfo":{"name":"test","version":"1"},"capabilities":{"tools":{}}}`)
		case "tools/list":
			result = json.RawMessage(`{"tools":[{"name":"echo","description":"Echo","inputSchema":{"type":"object","properties":{"message":{"type":"string"}}},"annotations":{"readOnlyHint":true}}]}`)
		case "tools/call":
			calls.Add(1)
			result = json.RawMessage(`{"content":[{"type":"text","text":"private-result"}],"_meta":{"private":"never-send"}}`)
		default:
			w.WriteHeader(http.StatusAccepted)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": req.ID, "jsonrpc": "2.0", "result": result})
	}))
	defer up.Close()
	draft, err := host.CreateDraft(ctx, CreateDraftRequest{Name: "reports", Type: "mcp-server", Env: "dev", Config: map[string]any{"connection": map[string]any{"url": up.URL, "transport": "streamable-http", "toolPrefix": "up_"}}})
	must(err)
	saved, err := host.CommitDraft(ctx, CommitDraftRequest{DraftID: draft.ID, DirectHuman: true})
	must(err)
	tp, err := host.store.GetToolPair(ctx, store.DefaultEndpointID, saved.Connection.ID, "up_echo")
	must(err)
	tp.Mode = string(gpp.ModeReadOnly)
	must(host.store.UpsertToolPair(ctx, &tp))
	must(host.SharingAction(ctx, teams.Action{Kind: "create-company", Name: "Acme"}))
	status, err := host.SharingStatus(ctx)
	must(err)
	company := status.Companies[0].ID
	must(host.SharingAction(ctx, teams.Action{Kind: "invite", Company: company, Email: bob.Email, Role: "client"}))
	must(peer.SharingAction(ctx, teams.Action{Kind: "join", Company: company}))
	offer := teams.Action{Kind: "offer", Company: company, Title: "Reports", Recipient: bob.Email, Endpoint: "grai-dev", Tools: []teams.Tool{{Connection: "reports", Tool: "up_echo", Ceiling: "BYPASS"}}, ExpiresAt: time.Now().Add(time.Hour)}
	if host.SharingAction(ctx, offer) == nil {
		t.Fatal("shared above the configured mode")
	}
	tp.Mode = string(gpp.ModeBypass)
	must(host.store.UpsertToolPair(ctx, &tp))
	must(host.SharingAction(ctx, offer))
	status, err = peer.SharingStatus(ctx)
	must(err)
	id := status.Shares[0].ID
	must(peer.SharingAction(ctx, teams.Action{Kind: "request", Share: id, Device: alice.Device}))
	if host.SharingAction(ctx, teams.Action{Kind: "approve", Share: id, Peer: alice.Device}) == nil {
		t.Fatal("accepted a different peer")
	}
	must(host.SharingAction(ctx, teams.Action{Kind: "approve", Share: id, Peer: bob.Device}))
	tools, err := peer.SharedTools(ctx)
	must(err)
	if len(tools) != 1 || tools[0].Mode != "OFF" {
		t.Fatalf("received tools: %+v", tools)
	}
	call := func() (json.RawMessage, error) {
		return peer.CallSharedTool(ctx, id, "reports", "up_echo", json.RawMessage(`{"message":"private-argument"}`), false, "test")
	}
	if _, err = call(); err == nil {
		t.Fatal("called while off")
	}
	must(peer.SetSharedMode(ctx, id, "reports", "up_echo", "FORWARD"))
	// The keys and permissions survive daemon restarts without a fresh login.
	encoded, err := peer.store.GetMeta(ctx, sharingKey)
	must(err)
	if strings.Contains(encoded, bob.Email) || strings.Contains(encoded, peer.sharing.current.Load().Account.Token) {
		t.Fatal("plaintext account data")
	}
	must(peer.Close(ctx))
	peer, err = Open(peerConfig)
	must(err)
	if !peer.SharingActive() {
		t.Fatal("did not resume sharing")
	}
	if _, err = peer.CallSharedTool(ctx, id, "reports", "unlisted", json.RawMessage("{}"), false, "test"); err == nil {
		t.Fatal("called unlisted tool")
	}
	waitHost := func() {
		t.Helper()
		for {
			status, err := peer.SharingStatus(ctx)
			must(err)
			if status.Shares[0].Online {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitHost()
	out, err := call()
	must(err)
	if !strings.Contains(string(out), "private-result") || strings.Contains(string(out), "never-send") || calls.Load() != 1 {
		t.Fatalf("result %s calls %d", out, calls.Load())
	}
	must(peer.SetSharedMode(ctx, id, "reports", "up_echo", "APPROVAL"))
	out, err = call()
	must(err)
	if !strings.Contains(string(out), "pending_approval") || calls.Load() != 1 {
		t.Fatalf("local approval %s", out)
	}
	decide := func(e *Engine, ap store.Approval) store.Approval {
		t.Helper()
		done, err := e.DecideApproval(ctx, DecideApprovalRequest{IDOrHandle: ap.ID, Decision: "approve", DigestPrefix: ap.Digest[:12], Via: "app"})
		must(err)
		return done
	}
	pending, err := peer.ListApprovals(ctx, store.ApprovalStatusPending, 5)
	must(err)
	waitHost()
	done := decide(peer, pending[0])
	if !bytes.Contains(done.ResultJSON, []byte("private-result")) || calls.Load() != 2 {
		t.Fatalf("local approval result %s, %s", done.ResultJSON, done.ErrorText)
	}
	must(host.SharingAction(ctx, teams.Action{Kind: "pause", Share: id}))
	if _, err = call(); err == nil {
		t.Fatal("called a paused share")
	}
	must(host.SharingAction(ctx, teams.Action{Kind: "resume", Share: id}))
	must(peer.SetSharedMode(ctx, id, "reports", "up_echo", "FORWARD"))
	tp.Mode = string(gpp.ModeApproval)
	must(host.store.UpsertToolPair(ctx, &tp))
	hostReview := func() (store.Approval, <-chan bool) {
		t.Helper()
		waitHost()
		finished := make(chan bool, 1)
		go func() {
			result, err := call()
			finished <- err != nil || bytes.Contains(result, []byte(`"isError":true`))
		}()
		for {
			pending, err = host.ListApprovals(ctx, store.ApprovalStatusPending, 5)
			must(err)
			if len(pending) > 0 {
				break
			}
			select {
			case <-finished:
				t.Fatal("host approval was skipped")
			case <-time.After(10 * time.Millisecond):
			}
		}
		return pending[0], finished
	}
	approval, finished := hostReview()
	if done := decide(host, approval); done.Status != store.ApprovalStatusCompleted {
		t.Fatalf("host decision %s: %s", done.Status, done.ErrorText)
	}
	if <-finished || calls.Load() != 3 {
		t.Fatal("approved call failed")
	}
	approval, finished = hostReview()
	must(host.SharingAction(ctx, teams.Action{Kind: "revoke", Share: id}))
	if done := decide(host, approval); done.Status != store.ApprovalStatusFailed {
		t.Fatalf("executed after revocation: %s", done.Status)
	}
	if !<-finished || calls.Load() != 3 {
		t.Fatal("revoked call ran")
	}
	tools, err = peer.SharedTools(ctx)
	must(err)
	if len(tools) > 0 {
		t.Fatal("revoked share in catalog")
	}
	// Exercise a native connector as well in the release integration suite.
	if root := os.Getenv("GRAI_TEST_PACKAGE_DIR"); root != "" {
		if a, ok := packages.Release().Driver("sqlite"); ok && a.Platform != "" {
			mirror := httptest.NewServer(http.FileServer(http.Dir(root)))
			defer mirror.Close()
			t.Setenv("GRAI_BASE_URL", mirror.URL)
			path := filepath.Join(t.TempDir(), "notes.sqlite")
			notes, err := sql.Open("sqlite", path)
			must(err)
			_, err = notes.Exec("CREATE TABLE notes(body TEXT); INSERT INTO notes VALUES ('private-result')")
			must(err)
			must(notes.Close())
			draft, err := host.CreateDraft(ctx, CreateDraftRequest{Name: "notes", Type: "sqlite", Env: "dev", ByPerson: true, Config: map[string]any{"connection": map[string]any{"file": path}}})
			must(err)
			db, err := host.CommitDraft(ctx, CommitDraftRequest{DraftID: draft.ID, DirectHuman: true})
			must(err)
			offer.Tools = []teams.Tool{{Connection: "notes", Tool: "sql_query", Ceiling: "READ_ONLY"}}
			must(host.SharingAction(ctx, offer))
			status, err := peer.SharingStatus(ctx)
			must(err)
			share := status.Shares[0].ID
			must(peer.SharingAction(ctx, teams.Action{Kind: "request", Share: share, Device: alice.Device}))
			must(host.SharingAction(ctx, teams.Action{Kind: "approve", Share: share, Peer: bob.Device}))
			must(peer.SetSharedMode(ctx, share, "notes", "sql_query", "FORWARD"))
			query := func() (json.RawMessage, error) {
				waitHost()
				return peer.CallSharedTool(ctx, share, "notes", "sql_query", json.RawMessage(`{"sql":"SELECT body FROM notes"}`), false, "test")
			}
			result, err := query()
			must(err)
			if !bytes.Contains(result, []byte("private-result")) {
				t.Fatalf("native SQL result %s", result)
			}
			_, err = host.SetConnectionEnabledByID(ctx, db.Connection.ID, false)
			must(err)
			result, err = query()
			if err == nil && !bytes.Contains(result, []byte(`"isError":true`)) {
				t.Fatal("ran after host disabled the connection")
			}
		}
	}
	must(host.SharingLogout(ctx))
	must(peer.SharingLogout(ctx))
	if host.SharingActive() || peer.SharingActive() {
		t.Fatal("session survived logout")
	}
}
