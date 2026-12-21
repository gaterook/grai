package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/teams"
)

type fixtureShares struct {
	tools    []teams.ReceivedTool
	willList func()
	calls    int
	call     sharedCall
	readOnly bool
	client   string
	result   json.RawMessage
	err      error
}

func (*fixtureShares) SharingActive() bool { return true }
func (f *fixtureShares) SharedTools(context.Context) ([]teams.ReceivedTool, error) {
	if f.willList != nil {
		f.willList()
	}
	return f.tools, nil
}
func (f *fixtureShares) CallSharedTool(_ context.Context, ep, conn, tool string, args json.RawMessage, ro bool, client string) (json.RawMessage, error) {
	f.calls++
	f.call = sharedCall{ep, conn, tool, args}
	f.readOnly, f.client = ro, client
	return f.result, f.err
}

func TestSharedToolsUseLivePermissions(t *testing.T) {
	ctx := t.Context()
	s := discoverySession(t)
	f := &fixtureShares{tools: []teams.ReceivedTool{
		{Endpoint: "s2", Connection: "logs", Tool: "read", Mode: "APPROVAL", Description: "Find requests"},
		{Endpoint: "s1", Connection: "logs", Tool: "read", Mode: "FORWARD", Description: "Find logs", Host: "private@example.com", InputSchema: json.RawMessage(`{"type":"object"}`)},
		{Endpoint: "s1", Connection: "logs", Tool: "write", Mode: "FORWARD", Mutating: true},
		{Endpoint: "s1", Connection: "logs", Tool: "off", Mode: "OFF"},
		{Endpoint: "s1", Connection: "logs", Tool: "unknown", Mode: "OTHER"},
		{Endpoint: "s1", Connection: "logs", Tool: "approval_card_action", Mode: "FORWARD"},
	}, result: json.RawMessage(`{"content":[{"type":"text","text":"OK"}],"structuredContent":{"count":1},"_meta":{"private":true}}`)}
	list := func(query string) map[string]any {
		t.Helper()
		res := s.sharedTool(ctx, f, "list_shared_tools", json.RawMessage(query))
		d, ok := res["structuredContent"].(map[string]any)
		if !ok {
			t.Fatalf("listing failed: %+v", res)
		}
		return d
	}
	call := func(args string) map[string]any {
		return s.sharedTool(ctx, f, "call_shared_tool", json.RawMessage(args))
	}
	page := list(`{"query":"FIND","limit":1}`)
	encoded, _ := json.Marshal(page)
	if page["total"] != 2 || page["nextOffset"] != 1 || strings.Contains(string(encoded), "private") || !strings.Contains(string(encoded), `"inputSchema":{"type":"object"}`) {
		t.Fatalf("bad shared tool page: %s", encoded)
	}
	if p := list(`{"query":"find","offset":1}`); p["count"] != 1 || p["tools"].([]map[string]any)[0]["endpoint"] != "s2" {
		t.Fatalf("bad continuation: %+v", p)
	}
	if p := list(`{"endpoint":"s1","connection":"logs"}`); p["total"] != 2 {
		t.Fatalf("wrong endpoint filter: %+v", p)
	}
	settings, err := s.engine.EndpointSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.engine.ChangeEndpoint(ctx, ops.EndpointChange{Revision: settings.Revision, ReadOnly: new(true)}); err != nil {
		t.Fatal(err)
	}
	if p := list(`{}`); p["total"] != 1 {
		t.Fatalf("read-only: %+v", p)
	}
	for _, args := range []string{
		`{"endpoint":"s1","connection":"logs","tool":"write"}`,
		`{"endpoint":"s2","connection":"logs","tool":"read"}`,
		`{"endpoint":"s1","connection":"logs","tool":"off"}`,
		`{"endpoint":"s1","connection":"logs","tool":"unknown"}`,
		`{"endpoint":"s1","connection":"logs","tool":"approval_card_action"}`,
		`{"endpoint":"s1","connection":"logs","tool":"read","readOnly":false}`,
		`{"endpoint":"s1","connection":"logs","tool":"read","clientName":"other"}`,
		`{"endpoint":"s2","endpoint":"s1","connection":"logs","tool":"read"}`,
		`{"endpoint":"s1","connection":"logs","tool":"read","arguments":{"n":1,"n":2}}`,
		`{"endpoint":"s1","connection":"logs","tool":"read","arguments":[]}`,
		`{"endpoint":"s1","connection":"other","tool":"read"}`,
	} {
		if res := call(args); res["isError"] != true || f.calls != 0 {
			t.Fatalf("accepted %s: %+v", args, res)
		}
	}
	const valid = `{"endpoint":"s1","connection":"logs","tool":"read","arguments":{"z":9007199254740993,"a":1}}`
	res := call(valid)
	if res["isError"] != false || res["_meta"] != nil || f.client != s.clientName || !f.readOnly || f.calls != 1 || string(f.call.Arguments) != `{"z":9007199254740993,"a":1}` {
		t.Fatalf("bad shared call: %+v %+v", f, res)
	}
	f.willList = func() {
		if err := s.engine.RevokeClientGrant(ctx, s.clientName, "loopback-user", "turned off"); err != nil {
			t.Fatal(err)
		}
	}
	if res := call(valid); res["isError"] != true || f.calls != 1 {
		t.Fatalf("revoked during discovery: %+v", res)
	}
}

func TestSharedCallsHideConnectivityErrors(t *testing.T) {
	s := discoverySession(t)
	f := &fixtureShares{tools: []teams.ReceivedTool{{Endpoint: "share", Connection: "logs", Tool: "read", Mode: "FORWARD"}}, err: errors.New("private diagnostic")}
	args := json.RawMessage(`{"endpoint":"share","connection":"logs","tool":"read"}`)
	res := s.sharedTool(t.Context(), f, "call_shared_tool", args)
	encoded, _ := json.Marshal(res)
	if res["isError"] != true || f.calls != 1 || string(f.call.Arguments) != "{}" || strings.Contains(string(encoded), "private") || !strings.Contains(string(encoded), "Do not repeat") {
		t.Fatalf("unsafe failure: %s", encoded)
	}
}

func TestSharedCallsPreserveLocalApprovalHandle(t *testing.T) {
	s := discoverySession(t)
	ctx := t.Context()
	share := teams.Share{
		ID: strings.Repeat("a", 32), Host: "host@example.org", Recipient: "client@example.org", Device: strings.Repeat("1", 64),
		Title: "Production logs", Env: "prod", State: "offered", ExpiresAt: time.Now().UTC().Add(time.Hour),
		Tools: []teams.Tool{{Connection: "logs", Tool: "read", InputSchema: json.RawMessage(`{"type":"object"}`)}},
	}
	var mu sync.Mutex
	var device string
	directory := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/v1/login":
			var req struct{ Device string }
			_ = json.NewDecoder(r.Body).Decode(&req)
			device = req.Device
			_ = json.NewEncoder(w).Encode(map[string]string{"email": share.Recipient, "device": device, "token": strings.Repeat("c", 43)})
		case "/v1/status":
			_ = json.NewEncoder(w).Encode(teams.Status{Email: share.Recipient, Device: device, Shares: []teams.Share{share}})
		case "/v1/action":
			share.State, share.Peer = "active", device
			_ = json.NewEncoder(w).Encode(map[string]string{"id": share.ID})
		case "/v1/poll":
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			t.Errorf("unexpected path %s before approval", r.URL.Path)
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer directory.Close()
	if err := s.engine.SharingLogin(ctx, teams.SignIn{Server: directory.URL, Email: share.Recipient, Code: "12345678"}); err != nil {
		t.Fatal(err)
	}
	list := discoveryListing(t, s)
	if list["list_shared_tools"] == nil || list["call_shared_tool"] == nil {
		t.Fatal("shared tools missing after login")
	}
	if err := s.engine.SharingAction(ctx, teams.Action{Kind: "request", Share: share.ID, Device: share.Device}); err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"endpoint": share.ID, "connection": "logs", "tool": "read"}
	if res := discoveryRPC(t, s, "call_shared_tool", args); res["isError"] != true {
		t.Fatal("accepted share initially enabled")
	}
	if err := s.engine.SetSharedMode(ctx, share.ID, "logs", "read", "APPROVAL"); err != nil {
		t.Fatal(err)
	}
	res := discoveryRPC(t, s, "call_shared_tool", args)
	sc, _ := res["structuredContent"].(map[string]any)
	handle, _ := sc["handle"].(string)
	if !strings.HasPrefix(handle, "ap_") || sc["status"] != "pending_approval" {
		t.Fatalf("lost pending state: %+v", res)
	}
	status := discoveryRPC(t, s, "approval_status", map[string]any{"handle": handle})["structuredContent"].(map[string]any)
	if status["status"] != "pending" {
		t.Fatalf("approval status: %+v", status)
	}
}
