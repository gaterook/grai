package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/store"
)

func TestConsoleEndpointSettings(t *testing.T) {
	eng, srv, base := newSignInTestServer(t)
	ctx := t.Context()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	var csrf string
	request := func(body string, want int) ops.EndpointSettings {
		t.Helper()
		method := http.MethodGet
		if body != "" {
			method = http.MethodPost
		}
		req, err := http.NewRequestWithContext(ctx, method, base+"/api/endpoint", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(csrfHeaderName, csrf)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw := readBody(t, res)
		if res.StatusCode != want || strings.Contains(raw, "rowMac") {
			t.Fatalf("%s returned %d, want %d: %s", method, res.StatusCode, want, raw)
		}
		var ep ops.EndpointSettings
		if want == http.StatusOK {
			if err := json.Unmarshal([]byte(raw), &ep); err != nil || ep.Slug != "default" || ep.Revision == "" {
				t.Fatalf("invalid settings: %s", raw)
			}
		}
		return ep
	}
	request("", http.StatusUnauthorized)
	request("{}", http.StatusUnauthorized)
	token := signIn(t, srv, client, "/console")
	request("", http.StatusForbidden)
	request("{}", http.StatusForbidden)
	csrf = token
	start := request("", http.StatusOK)
	if !start.Enabled || start.ReadOnly {
		t.Fatalf("unexpected initial settings: %+v", start)
	}
	request(`{"enabled":false}`, http.StatusBadRequest)
	request(fmt.Sprintf(`{"revision":%q}`, start.Revision), http.StatusBadRequest)
	request(fmt.Sprintf(`{"revision":%q,"enabled":false,"readOnly":true}`, start.Revision), http.StatusBadRequest)

	var notifications atomic.Int32
	eng.SetToolsChangedCallback(func() { notifications.Add(1) })
	grant, _, err := eng.EnsureClientGrant(ctx, "codex", "")
	if err != nil {
		t.Fatal(err)
	}
	pause := fmt.Sprintf(`{"revision":%q,"enabled":false}`, start.Revision)
	off := request(pause, http.StatusOK)
	if off.Enabled || off.ReadOnly || off.Revision == start.Revision || request("", http.StatusOK) != off {
		t.Fatalf("failed to persist pause: %+v", off)
	}
	if err := eng.CheckClientGrant(ctx, "codex", ""); err == nil {
		t.Fatal("paused endpoint still admitted the app")
	}
	response, err := eng.CallTool(ctx, ops.ToolCallRequest{ClientName: "codex", ToolName: "test", Arguments: json.RawMessage(`{}`)})
	if err != nil || response.RuleID != "core.client-grant" || response.Status != "denied" {
		t.Fatalf("did not block tool call on pause: %+v %v", response, err)
	}
	request(fmt.Sprintf(`{"revision":%q,"readOnly":true}`, start.Revision), http.StatusConflict)
	offRO := request(fmt.Sprintf(`{"revision":%q,"readOnly":true}`, off.Revision), http.StatusOK)
	if offRO.Enabled || !offRO.ReadOnly {
		t.Fatalf("read-only change resumed access: %+v", offRO)
	}
	onRO := request(fmt.Sprintf(`{"revision":%q,"enabled":true}`, offRO.Revision), http.StatusOK)
	if !onRO.Enabled || !onRO.ReadOnly {
		t.Fatalf("resume lost read-only: %+v", onRO)
	}
	if g, _, err := eng.EnsureClientGrant(ctx, "codex", ""); err != nil || g.ID != grant.ID {
		t.Fatalf("failed to restore existing grant: %+v %v", g, err)
	}

	// Read-only affects the model's catalog without rewriting saved tool modes.
	eng.Runtime().ByType["sample"] = ops.ModuleInfo{ToolDefs: []gpp.ToolDefinition{
		{Name: "write", Nature: gpp.NatureMutation, InputSchema: json.RawMessage(`{}`)},
	}}
	conn := store.Connection{ID: "cn_sample", Name: "demo", Type: "sample", Env: "dev", Enabled: true}
	if err := eng.Store().CreateConnection(ctx, &conn); err != nil {
		t.Fatal(err)
	}
	pair := store.ToolPair{EndpointID: store.DefaultEndpointID, ConnectionID: conn.ID, ToolName: "write", Mode: "APPROVAL"}
	if err := eng.Store().UpsertToolPair(ctx, &pair); err != nil {
		t.Fatal(err)
	}
	if tools, err := eng.ModelTools(ctx, "codex", "", ops.ToolFilter{}); err != nil || len(tools) != 0 {
		t.Fatalf("write visible in read-only: %+v %v", tools, err)
	}
	on := request(fmt.Sprintf(`{"revision":%q,"readOnly":false}`, onRO.Revision), http.StatusOK)
	if tools, err := eng.ModelTools(ctx, "codex", "", ops.ToolFilter{}); err != nil || len(tools) != 1 || tools[0].Mode != "APPROVAL" {
		t.Fatalf("did not restore saved tool mode: %+v %v", tools, err)
	}
	request(pause, http.StatusConflict) // The same flags again still mean a new revision.
	request(fmt.Sprintf(`{"revision":%q,"enabled":true}`, on.Revision), http.StatusOK)
	if n := notifications.Load(); n != 4 {
		t.Fatalf("got %d tools-changed notifications for four edits", n)
	}
	rows, err := eng.Store().ListSetupChanges(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	edits := 0
	for _, row := range rows {
		if row.What == "endpoint-access" || row.What == "endpoint-read-only" {
			edits++
			if row.ByActor != "loopback-user" || row.EndpointSlug != "default" || row.ChangeFrom == row.ChangeTo {
				t.Fatalf("invalid setup change: %+v", row)
			}
		}
	}
	if report, err := eng.Store().VerifyAuditChain(ctx); err != nil || !report.OK || edits != 4 {
		t.Fatalf("audit: edits=%d %+v %v", edits, report, err)
	}

	// A failed audit append must roll back the signed row as well.
	if _, err := eng.Store().DB().ExecContext(ctx, `CREATE TRIGGER stop_audit BEFORE INSERT ON audit_setup_changes BEGIN SELECT RAISE(ABORT, 'no audit'); END`); err != nil {
		t.Fatal(err)
	}
	pause = fmt.Sprintf(`{"revision":%q,"enabled":false}`, on.Revision)
	request(pause, http.StatusInternalServerError)
	if request("", http.StatusOK) != on {
		t.Fatal("unaudited endpoint write committed")
	}
	if _, err := eng.Store().DB().ExecContext(ctx, `UPDATE endpoints SET read_only=1`); err != nil {
		t.Fatal(err)
	}
	request("", http.StatusConflict)
	request(pause, http.StatusConflict)
}
