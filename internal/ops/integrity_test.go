package ops

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/store"
)

func savedLogin(t *testing.T, e *Engine) store.Connection {
	t.Helper()
	conn := store.Connection{ID: "conn_work", Name: "work", Type: "postgres", Env: "dev", Enabled: true, ConfigJSON: json.RawMessage(`{"credentials":{"user":"config-user"}}`)}
	if err := e.store.CreateConnection(t.Context(), &conn); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.PutSecret(t.Context(), conn.ID, "/credentials/password", []byte("test-password"), "manual", nil); err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestSavedSecretFollowsOnlyTheVerifiedTarget(t *testing.T) {
	e, ctx := newTestEngine(t), t.Context()
	c := savedLogin(t, e)
	p := &connSecretProvider{store: e.store, conn: c}
	ext := e.extMCPSecretResolver(c)
	const field = "/credentials/password"
	if login, err := p.GetLogin(ctx, c.ID, field); err != nil || login.Username != "config-user" || string(login.Password) != "test-password" {
		t.Fatalf("valid config username: %v", err)
	}
	if _, err := e.store.PutSecret(ctx, c.ID, "/credentials/user", []byte("stored-user"), "manual", nil); err != nil {
		t.Fatal(err)
	}
	if login, err := p.GetLogin(ctx, c.ID, field); err != nil || login.Username != "stored-user" {
		t.Fatalf("valid stored username: %v", err)
	}
	if _, err := e.store.DB().Exec("UPDATE secrets SET version=version+1 WHERE field='/credentials/user'"); err != nil {
		t.Fatal(err)
	}
	if login, err := p.GetLogin(ctx, c.ID, field); !errors.Is(err, store.ErrSecretChanged) || login.Password != nil {
		t.Errorf("changed username: %v", err)
	}
	overlay := &overlaySecretProvider{base: p, configJSON: c.ConfigJSON}
	if login, err := overlay.GetLogin(ctx, c.ID, field); !errors.Is(err, store.ErrSecretChanged) || login.Password != nil {
		t.Errorf("changed username for edit: %v", err)
	}

	c.ConfigJSON = json.RawMessage(`{"credentials":{"user":"new-user"}}`)
	if err := e.store.UpdateConnection(ctx, &c); err != nil {
		t.Fatal(err)
	}
	if _, err := p.GetSecret(ctx, c.ID, field); !errors.Is(err, store.ErrConflict) {
		t.Errorf("changed target: %v", err)
	}
	if _, err := p.GetLogin(ctx, c.ID, field); !errors.Is(err, store.ErrConflict) {
		t.Errorf("changed login target: %v", err)
	}
	if _, err := ext.ResolveSecret(ctx, field); !errors.Is(err, store.ErrConflict) {
		t.Errorf("changed MCP target: %v", err)
	}
}

func TestProbesRefuseAnUnverifiedTarget(t *testing.T) {
	e, ctx := newTestEngine(t), t.Context()
	c := savedLogin(t, e)
	if _, err := e.store.DB().Exec("UPDATE connections SET config_json='{}'"); err != nil {
		t.Fatal(err)
	}
	check := func(err error) {
		t.Helper()
		if !errors.Is(err, store.ErrRowChanged) {
			t.Errorf("wanted changed row, got %v", err)
		}
	}
	_, err := e.TestConnection(ctx, c.ID)
	check(err)
	_, err = e.CheckConnectionHealth(ctx, c.ID)
	check(err)
	if h := e.CheckAllConnectionsHealth(ctx)[c.ID]; h.State != "unhealthy" || !strings.Contains(h.Message, "changed outside GRAI") {
		t.Errorf("unexpected health result: %+v", h)
	}
	_, err = e.TestConnectionEdit(ctx, c.ID, TestConnectionEditRequest{})
	check(err)
	_, err = e.ListConnectorResources(ctx, c.ID)
	check(err)
	_, err = e.ReadConnectorResource(ctx, c.ID, "test")
	check(err)
	_, err = e.prepareHelperCall(ctx, HelperRequest{Existing: c.ID}, true)
	check(err)
	if res := e.testSavedMCP(ctx, nil, c.ID, c.ConfigVersion); res.OK || res.Error == nil || res.Error.Code != "INTEGRITY" {
		t.Errorf("MCP fallback: %+v", res)
	}
}

func TestChangedApprovalCannotDescribeItself(t *testing.T) {
	e, ctx := newTestEngine(t), t.Context()
	newPolicyTestConnection(t, e, "db", "dev")
	_, ap, err := e.RequestPolicyChange(ctx, RequestPolicyChangeRequest{ClientName: "codex", Connection: "db", ToolName: "sql_execute", TempBypassMinutes: 30})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.DB().Exec("UPDATE approvals SET call_json=?, error_text=? WHERE id=?", `{"kind":"change_request","changeRequest":{"type":"changed","changes":[{"field":"forged"}]}}`, "forged", ap.ID); err != nil {
		t.Fatal(err)
	}
	a, err := e.GetApproval(ctx, ap.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, card := range []ApprovalCardView{e.BuildApprovalCard(ctx, a), e.BuildApprovalCardInFull(ctx, a), e.BuildApprovalCardForPerson(ctx, a)} {
		if !card.Tampered || card.CanApprove || !card.CanDecline || len(card.Changes) > 0 || card.Request.Text != "" || card.Digest != "" || !strings.Contains(card.WhatToConfirm, "changed outside GRAI") || strings.Contains(card.ErrorText, "forged") {
			t.Errorf("unsafe card: %+v", card)
		}
	}
	if text, replaces := e.modelApprovalText(ctx, ap.ID); text != "" || !replaces {
		t.Fatal("unverified model text")
	}
	changes, err := e.store.ListSetupChanges(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range changes {
		if r.What == "change-request" && r.Subject == ap.ID {
			found = true
			d, err := e.GetActivityDetail(ctx, "setup_change", r.ID)
			if err != nil || d.SetupDetail == nil || d.SetupDetail.DetailsJSON != "" || d.ErrorDetail != changedRequest {
				t.Fatalf("detail: %+v err=%v", d, err)
			}
		}
	}
	if !found {
		t.Fatal("missing change-request setup row")
	}
	if _, err := e.DecideApproval(ctx, DecideApprovalRequest{Decision: "approve", Via: "app", IDOrHandle: ap.ID, DigestPrefix: ap.Digest}); err == nil {
		t.Fatal("accepted changed request")
	}
	if _, err := e.DecideApproval(ctx, DecideApprovalRequest{Decision: "decline", Via: "app", IDOrHandle: ap.ID}); err != nil {
		t.Fatalf("decline: %v", err)
	}
}

func TestPolicyAndEditRequireVerifiedRows(t *testing.T) {
	for _, table := range []string{"endpoints", "connections", "tool_pairs"} {
		t.Run(table, func(t *testing.T) {
			ctx, e := t.Context(), newTestEngine(t)
			c := newPolicyTestConnection(t, e, "db", "dev")
			req := RequestPolicyChangeRequest{ClientName: "codex", Connection: c.Name, ToolName: "sql_execute", TempBypassMinutes: 30}
			_, ap, err := e.RequestPolicyChange(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			update := map[string]string{"endpoints": "UPDATE endpoints SET name='changed'", "connections": "UPDATE connections SET env='prod'", "tool_pairs": "UPDATE tool_pairs SET mode='BYPASS' WHERE tool_name='sql_execute'"}
			if _, err := e.store.DB().Exec(update[table]); err != nil {
				t.Fatal(err)
			}
			check := func(err error) {
				t.Helper()
				if !errors.Is(err, store.ErrRowChanged) {
					t.Errorf("expected integrity error, got %v", err)
				}
			}
			_, _, err = e.RequestPolicyChange(ctx, req)
			check(err)
			_, err = e.SetConnectionToolMode(ctx, c.Name, req.ToolName, "OFF")
			check(err)
			_, err = e.SetAllConnectionToolModes(ctx, c.Name, "OFF")
			check(err)
			_, err = e.TightenToolMode(ctx, "", c.Name, req.ToolName, "OFF", "test", "")
			check(err)
			outcome, err := e.DecideApproval(ctx, DecideApprovalRequest{IDOrHandle: ap.ID, Decision: "approve", Via: "app", DigestPrefix: ap.Digest})
			if err == nil && outcome.Status != store.ApprovalStatusFailed {
				t.Fatal("approved despite changed settings")
			}
			switch table {
			case "connections":
				_, err = e.DisableConnection(ctx, c.Name, "test", "")
				check(err)
				_, err = e.EnableConnection(ctx, c.Name, "test", "")
				check(err)
				_, err = e.UpdateConnectionFromUI(ctx, c.Name, UpdateConnectionRequest{})
				check(err)
				if detail, err := e.GetConnectionDetail(ctx, c.ID); err != nil || detail.IntegrityWarning == "" {
					t.Errorf("missing warning: %v", err)
				}
			case "endpoints":
				_, err = e.DisableEndpoint(ctx, "default", "test", "")
				check(err)
				d, err := e.CreateDraft(ctx, CreateDraftRequest{Name: "other", Type: "postgres", Env: "dev", Config: map[string]any{}})
				if err != nil {
					t.Fatal(err)
				}
				_, err = e.CommitDraft(ctx, CommitDraftRequest{DraftID: d.ID, DirectHuman: true})
				check(err)
			}
		})
	}
}

func TestChangedClientGrantCannotAuthorize(t *testing.T) {
	ctx, e := t.Context(), newTestEngine(t)
	g, _, err := e.EnsureClientGrant(ctx, "codex", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.DB().Exec("UPDATE client_grants SET row_mac='' WHERE id=?", g.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.CheckClientGrant(ctx, "codex", ""); !errors.Is(err, store.ErrRowChanged) || !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("unverified grant: %v", err)
	}
}

// Reopen a temporary home without the trusted database head. The engine
// must ask for actions even if the saved row itself still verifies.
func TestIntegrityHoldBlocksProbesAndAsksBeforeBypassAndRead(t *testing.T) {
	home, ctx := t.TempDir(), t.Context()
	cfg := Config{HomeDir: home, DisableSandbox: true}
	e, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := newPolicyTestConnection(t, e, "db", "dev")
	if _, err := e.SetConnectionToolMode(ctx, c.ID, "sql_execute", "BYPASS"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.SetConnectionToolMode(ctx, c.ID, "sql_query", "READ_ONLY"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.DB().Exec("DELETE FROM meta WHERE key='integrity.head'"); err != nil {
		t.Fatal(err)
	}
	if err := e.Close(ctx); err != nil {
		t.Fatal(err)
	}
	e, err = Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(ctx)
	if e.store.IntegrityHold() == nil {
		t.Fatal("missing hold")
	}
	if _, err := e.TestConnection(ctx, c.ID); !errors.Is(err, ErrNeedsPerson) {
		t.Fatalf("saved test: %v", err)
	}
	if _, err := e.CheckConnectionHealth(ctx, c.ID); !errors.Is(err, ErrNeedsPerson) {
		t.Fatalf("health: %v", err)
	}
	if _, err := e.prepareHelperCall(ctx, HelperRequest{Existing: c.ID}, true); !errors.Is(err, ErrNeedsPerson) {
		t.Fatalf("helper: %v", err)
	}
	for _, tc := range []struct {
		tool, sql string
		read      bool
	}{{"sql_query", "SELECT 1", true}, {"sql_execute", "DELETE FROM notes", false}} {
		args, _ := json.Marshal(map[string]string{"connection": c.Name, "sql": tc.sql})
		req := ToolCallRequest{Connection: c.Name, ToolName: tc.tool, ClientName: "codex", Arguments: args, ReadOnlyCall: tc.read}
		resp, err := e.CallTool(ctx, req)
		if err != nil || resp.Status != "pending" || resp.RuleID != integrityHoldRule || resp.ApprovalCard == nil || !strings.Contains(resp.ApprovalCard.WhatToConfirm, "Integrity") {
			t.Errorf("held %s: %+v err %v", tc.tool, resp, err)
		}
		if _, err := e.SetConnectionToolMode(ctx, c.ID, tc.tool, "OFF"); err != nil {
			t.Fatal(err)
		}
		if resp, err := e.CallTool(ctx, req); err != nil || resp.Status != "denied" {
			t.Errorf("off %s: %+v err %v", tc.tool, resp, err)
		}
	}
}

func TestIntegrityReviewAndAccept(t *testing.T) {
	e, ctx := newTestEngine(t), t.Context()
	c := savedLogin(t, e)
	if _, err := e.store.DB().Exec("UPDATE connections SET env='prod'"); err != nil {
		t.Fatal(err)
	}
	rev, err := e.IntegrityReview(ctx)
	if err != nil || rev.Token == "" || rev.Status.OK || len(rev.Rows) != 1 || rev.Rows[0].ID != c.ID {
		t.Fatalf("review: %+v, %v", rev, err)
	}
	st, err := e.Status(ctx)
	if err != nil || st.Integrity.OK || len(st.Integrity.Alarms) == 0 {
		t.Fatalf("status: %v", err)
	}
	model, err := e.ModelStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	jsonStatus, _ := json.Marshal(model)
	if strings.Contains(string(jsonStatus), st.Integrity.Alarms[0].ID) || !strings.Contains(string(jsonStatus), `"ok":false`) {
		t.Fatal("model status leaked alarm identifiers or omitted the problem")
	}
	doc, err := e.Doctor(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range doc.Checks {
		if d.Name == "integrity" && !d.OK && d.Detail != "" && d.Fix != "" {
			found = true
		}
	}
	if !found {
		t.Fatal("missing integrity diagnostic")
	}
	if _, err := e.store.DB().Exec("UPDATE connections SET env='stage'"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.AcceptIntegrity(ctx, rev.Token, "loopback-user"); !errors.Is(err, store.ErrReviewChanged) {
		t.Fatalf("stale token: %v", err)
	}
	next, err := e.IntegrityReview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	done, err := e.AcceptIntegrity(ctx, next.Token, "loopback-user")
	if err != nil || done.Text == "" || !e.store.IntegrityStatus().OK {
		t.Fatalf("accept: %+v, %v", done, err)
	}
	if got, err := e.savedConnection(ctx, c.ID); err != nil || got.Env != "stage" {
		t.Fatalf("accepted row: %v", err)
	}
	if writeFailure(store.ErrRecordNotSaved) != nil || writeFailure(store.ErrConflict) == nil {
		t.Fatal("failed record write is a warning only after commit")
	}
}

func TestExternalReviewOnlyAfterCheckingToken(t *testing.T) {
	ctx, e := t.Context(), newTestEngine(t)
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any
			Method string
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2026-07-28", "serverInfo": map[string]string{"name": "notes", "version": "1.0.0"}}
		case "tools/list":
			requests.Add(1)
			result = map[string]any{"tools": []map[string]any{{"name": "read", "description": "Read notes"}}}
		default:
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	defer srv.Close()
	draft, err := e.CreateDraft(ctx, CreateDraftRequest{Name: "notes", Type: "mcp-server", Env: "dev", Config: map[string]any{"connection": map[string]any{"transport": "streamable-http", "url": srv.URL, "toolPrefix": "notes_"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.CommitDraft(ctx, CommitDraftRequest{DraftID: draft.ID, DirectHuman: true}); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 {
		t.Fatal("registration failed")
	}
	if _, err := e.store.DB().Exec("UPDATE tool_pairs SET reviewed_definition_json='{}'"); err != nil {
		t.Fatal(err)
	}
	rev, err := e.IntegrityReview(ctx)
	if err != nil || len(rev.Rows) != 1 || rev.Rows[0].Accept != store.AcceptReviewAgain {
		t.Fatalf("review: %+v, %v", rev, err)
	}
	if _, err := e.AcceptIntegrity(ctx, "stale", "loopback-user"); !errors.Is(err, store.ErrReviewChanged) || requests.Load() != 1 {
		t.Fatal("contacted server for stale review")
	}
	result, err := e.AcceptIntegrity(ctx, rev.Token, "loopback-user")
	if err != nil || len(result.TurnedOff) > 0 || requests.Load() != 2 {
		t.Fatalf("review: %+v, %v, %d requests", result, err, requests.Load())
	}
	pairs, err := e.store.ListToolPairs(ctx, store.DefaultEndpointID)
	if err != nil || len(pairs) != 1 || !store.VerifyToolPair(e.vault, pairs[0]) || !strings.Contains(pairs[0].ReviewedDefinitionJSON, "Read notes") {
		t.Fatalf("failed to re-review: %v", err)
	}
}

func TestActivityMarksChangedValuesAndMissingMACs(t *testing.T) {
	ctx, e := t.Context(), newTestEngine(t)
	tool := audit.ToolCallRow{CallID: "call_demo", Phase: "completed", ToolName: "read", Decision: "allowed"}
	row := audit.SetupChangeRow{What: "example", Subject: "before", ByActor: "test"}
	if err := e.store.AppendToolCall(ctx, &tool); err != nil {
		t.Fatal(err)
	}
	if err := e.store.AppendSetupChange(ctx, &row); err != nil {
		t.Fatal(err)
	}
	check := func(want bool) {
		t.Helper()
		rep, err := e.ListActivity(ctx, 30, false)
		if err != nil {
			t.Fatal(err)
		}
		seen := 0
		for _, it := range rep.Items {
			if it.CallID != "call_demo" && it.Event != "example" {
				continue
			}
			detail, err := e.GetActivityDetail(ctx, it.Kind, it.ID)
			if it.NotByGrai != want || err != nil || detail.NotByGrai != want {
				t.Errorf("%s marked %v and %v, want %v: %v", it.Kind, it.NotByGrai, detail.NotByGrai, want, err)
			}
			seen++
		}
		if seen != 2 {
			t.Fatal("activity rows missing")
		}
	}
	check(false)
	for _, trigger := range []string{"trg_audit_setup_changes_no_update", "trg_audit_tool_calls_no_update"} {
		if _, err := e.store.DB().Exec("DROP TRIGGER " + trigger); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.store.DB().Exec("UPDATE audit_setup_changes SET subject='after' WHERE id=?", row.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.DB().Exec("UPDATE audit_tool_calls SET row_mac='' WHERE id=?", tool.ID); err != nil {
		t.Fatal(err)
	}
	check(true)
}

func TestStatusNamesOnlyTheEnvironmentSettingsUsedAtOpen(t *testing.T) {
	t.Setenv("GRAI_HTTP_ALLOWED_BASE_URLS", `{"dev":["https://internal.example.test"]}`)
	t.Setenv("GRAI_SSH_EXEC_ENVS", "stage")
	ctx, e := t.Context(), newTestEngine(t)
	t.Setenv("GRAI_HTTP_ALLOWED_BASE_URLS", "")
	t.Setenv("GRAI_SSH_EXEC_ENVS", "")
	st, err := e.Status(ctx)
	if err != nil || len(st.EnvironmentSettings) != 2 {
		t.Fatalf("settings: %v, %v", st.EnvironmentSettings, err)
	}
	doc, err := e.Doctor(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, rep := range []any{st, doc} {
		raw, _ := json.Marshal(rep)
		text := string(raw)
		if strings.Contains(text, "internal.example.test") || !strings.Contains(text, "GRAI_SSH_EXEC_ENVS") || !strings.Contains(text, "GRAI_HTTP_ALLOWED_BASE_URLS") {
			t.Fatal("settings names missing or values exposed")
		}
	}
}
