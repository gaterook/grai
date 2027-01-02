package ops

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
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

type sharingMailbox struct {
	codes       chan string
	invitations chan hub.Invitation
}

func (m sharingMailbox) SendCode(_ context.Context, email, code string) error {
	m.codes <- code
	return nil
}

func (m sharingMailbox) SendInvitation(_ context.Context, email string, invitation hub.Invitation) error {
	if email != "bob@example.org" {
		return fmt.Errorf("unexpected invitation recipient")
	}
	m.invitations <- invitation
	return nil
}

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
	invitations := make(chan hub.Invitation, 1)
	h, err := hub.New(db, sharingMailbox{codes, invitations})
	if err != nil {
		t.Fatal(err)
	}
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/call" || r.URL.Path == "/v1/reply" || r.URL.Path == "/v1/action" {
			raw, _ := io.ReadAll(r.Body)
			if r.URL.Path != "/v1/action" {
				var envelope teams.Envelope
				if json.Unmarshal(raw, &envelope) != nil || !envelope.Signal {
					t.Error("a WebRTC-capable peer sent tool data through the directory")
				}
			}
			if bytes.Contains(raw, []byte("private-argument")) || bytes.Contains(raw, []byte("private-result")) || bytes.Contains(raw, []byte("streamable-http")) {
				t.Error("relay saw connector settings, arguments or results")
			}
			if r.URL.Path == "/v1/action" && (bytes.Contains(raw, []byte(`"review":`)) || bytes.Contains(raw, []byte(`"localApproval":`))) {
				t.Error("sent local approval preferences to the directory")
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
	must(host.SharingAction(ctx, teams.Action{Kind: "create-company", Name: "Acme", Device: alice.Device}))
	status, err := host.SharingStatus(ctx)
	must(err)
	company := status.Companies[0].ID
	must(host.SharingAction(ctx, teams.Action{Kind: "invite", Company: company, Email: bob.Email, Role: "client"}))
	select {
	case msg := <-invitations:
		if msg != (hub.Invitation{Group: "Acme", Inviter: alice.Email, Role: "client"}) {
			t.Fatal("wrong invitation details")
		}
	default:
		t.Fatal("missing invitation email")
	}
	must(peer.SharingAction(ctx, teams.Action{Kind: "join", Company: company, Device: bob.Device}))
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
	callWith := func(wait context.Context) (json.RawMessage, error) {
		return peer.CallSharedTool(wait, id, "reports", "up_echo", json.RawMessage(`{"message":"private-argument"}`), false, "test")
	}
	call := func() (json.RawMessage, error) { return callWith(ctx) }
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
	checkRoute := func(want string) {
		t.Helper()
		for _, device := range []*Engine{host, peer} {
			s, err := device.SharingStatus(ctx)
			must(err)
			if len(s.Shares) != 1 || s.Shares[0].Route != want {
				t.Fatalf("expected route %q on both devices", want)
			}
			x := s.Shares[0]
			x.Route = "turn"
			if digestShare(x) != digestShare(s.Shares[0]) {
				t.Fatal("the observed transport must not change the pinned grant")
			}
		}
	}
	waitHost()
	checkRoute("")
	out, err := call()
	must(err)
	if !strings.Contains(string(out), "private-result") || strings.Contains(string(out), "never-send") || calls.Load() != 1 {
		t.Fatalf("result %s calls %d", out, calls.Load())
	}
	checkRoute("direct")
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
	checkRoute("")
	if _, err = call(); err == nil {
		t.Fatal("called a paused share")
	}
	must(host.SharingAction(ctx, teams.Action{Kind: "resume", Share: id}))
	must(peer.SetSharedMode(ctx, id, "reports", "up_echo", "FORWARD"))
	tp.Mode = string(gpp.ModeApproval)
	must(host.store.UpsertToolPair(ctx, &tp))
	hostReview := func(wait context.Context) (store.Approval, <-chan bool) {
		t.Helper()
		waitHost()
		finished := make(chan bool, 1)
		go func() {
			result, err := callWith(wait)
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
	approval, finished := hostReview(ctx)
	if done := decide(host, approval); done.Status != store.ApprovalStatusCompleted {
		t.Fatalf("host decision %s: %s", done.Status, done.ErrorText)
	}
	if <-finished || calls.Load() != 3 {
		t.Fatal("approved call failed")
	}
	// A dropped channel invalidates even a queued approval on a live grant.
	wait, disconnect := context.WithCancel(ctx)
	approval, finished = hostReview(wait)
	disconnect()
	if !<-finished {
		t.Fatal("disconnected client got a result")
	}
	for {
		live := false
		host.sharing.hostCalls.Range(func(_, _ any) bool { live = true; return false })
		if !live {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("host still serving a disconnected peer")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if done := decide(host, approval); done.Status != store.ApprovalStatusFailed || calls.Load() != 3 {
		t.Fatalf("executed after disconnect: %s", done.Status)
	}
	approval, finished = hostReview(ctx)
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

	// The group device selected by Alice can accept a reviewed offer without
	// a second host decision. Bob must still approve each outgoing call.
	tp.Mode = string(gpp.ModeBypass)
	must(host.store.UpsertToolPair(ctx, &tp))
	offer.Peer = bob.Device
	must(host.SharingAction(ctx, offer))
	status, err = peer.SharingStatus(ctx)
	must(err)
	x := status.Shares[0]
	if x.Peer != bob.Device || x.Review == "" || x.State != "offered" {
		t.Fatal("missing device-bound review")
	}
	id = x.ID
	accept := teams.Action{Kind: "accept", Share: id, Device: bob.Device, Review: x.Review}
	if peer.SharingAction(ctx, accept) == nil {
		t.Fatal("accepted a different host")
	}
	accept.Device = alice.Device
	x.Tools[0].Tool = "changed"
	accept.Review = digestShare(x)
	if peer.SharingAction(ctx, accept) == nil {
		t.Fatal("accepted an unreviewed tool")
	}
	accept.Review = x.Review
	must(peer.SharingAction(ctx, accept))
	tools, err = peer.SharedTools(ctx)
	must(err)
	if len(tools) != 1 || tools[0].Mode != "APPROVAL" {
		t.Fatalf("direct grant: %+v", tools)
	}
	status, err = host.SharingStatus(ctx)
	must(err)
	x = status.Shares[0]
	x.Peer = alice.Device
	if host.sharing.current.Load().permits(x, true) {
		t.Fatal("directory could substitute the pinned peer")
	}
	out, err = call()
	must(err)
	if !bytes.Contains(out, []byte("pending_approval")) || calls.Load() != 3 {
		t.Fatal("accepted offer bypassed local approval")
	}
	pending, err = peer.ListApprovals(ctx, store.ApprovalStatusPending, 5)
	must(err)
	waitHost()
	done = decide(peer, pending[0])
	if !bytes.Contains(done.ResultJSON, []byte("private-result")) || calls.Load() != 4 {
		t.Fatalf("group access failed: %s %s", done.ResultJSON, done.ErrorText)
	}
	must(host.SharingAction(ctx, teams.Action{Kind: "revoke", Share: id}))

	// A member using an older directory can opt into the same local policy,
	// but the host must still approve the requesting device.
	offer.Peer = ""
	must(host.SharingAction(ctx, offer))
	status, err = peer.SharingStatus(ctx)
	must(err)
	x = status.Shares[0]
	request := teams.Action{Kind: "request", Share: x.ID, Device: x.Device, LocalApproval: true}
	if peer.SharingAction(ctx, request) == nil {
		t.Fatal("enabled legacy offer without reviewing it")
	}
	request.Review = x.Review
	must(peer.SharingAction(ctx, request))
	tools, err = peer.SharedTools(ctx)
	must(err)
	if len(tools) != 0 {
		t.Fatal("shared tools enabled before host approval")
	}
	must(host.SharingAction(ctx, teams.Action{Kind: "approve", Share: x.ID, Peer: bob.Device}))
	tools, err = peer.SharedTools(ctx)
	must(err)
	if len(tools) != 1 || tools[0].Mode != "APPROVAL" {
		t.Fatalf("legacy grant after explicit opt-in: %+v", tools)
	}
	must(host.SharingAction(ctx, teams.Action{Kind: "revoke", Share: x.ID}))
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

// Tools that a person shared stay shared when only their texts were corrected. A tool that
// changed in any other way does not.
func TestToolsStaySharedWhenReworded(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "workers", "descriptors", "ssh-logs.json"))
	if err != nil {
		t.Fatal(err)
	}
	var desc struct{ Tools []gpp.ToolDefinition }
	if err := json.Unmarshal(raw, &desc); err != nil {
		t.Fatal(err)
	}
	// Hashes that 0.7.7 saved with the tools of a new connection.
	kept := map[string]string{
		"ssh_logs_list":   "3f8d5ca1b8c440601ce95412ed8959340ec409272c34841ae8d2eff5f58a0bc3",
		"ssh_logs_read":   "0b596e7930d92280759bb11473d1404c0aa70a46153a44f16073b2b8bd8e207a",
		"ssh_logs_search": "2e467c8e580773a8a72497caea2ae2bea6e77121146aec6c9bb9cba038c8a153",
	}
	for _, td := range desc.Tools {
		now, err := gpp.DefinitionHash(td)
		if err != nil || !sameDefinition(td, now) || !sameDefinition(td, kept[td.Name]) {
			t.Errorf("%s left the shares: %v", td.Name, err)
		}
		for name, hash := range kept {
			if name != td.Name && sameDefinition(td, hash) {
				t.Errorf("%s counts as %s", td.Name, name)
			}
		}
		text, schema, nature := td, td, td
		text.Description += " It also deletes."
		schema.InputSchema = json.RawMessage(`{"type":"object"}`)
		nature.Nature = gpp.NatureMutation
		for _, other := range []gpp.ToolDefinition{text, schema, nature, {}} {
			if sameDefinition(other, now) || sameDefinition(other, kept[td.Name]) || sameDefinition(other, "") {
				t.Errorf("%s: accepted another definition", td.Name)
			}
		}
		if sameDefinition(td, "") {
			t.Errorf("%s: accepted without a kept hash", td.Name)
		}
	}
}
