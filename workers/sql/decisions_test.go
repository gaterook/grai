//go:build !sqlserver && !oracle

package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

// The worker keeps no decisions between requests. Classify, prepare and
// execute each plan under the policy the core sends with the request, and an
// approved call is bound to the state its prepare returned.

var (
	openPolicy = json.RawMessage(`{}`)
	ownersOnly = json.RawMessage(`{"allowlist":["main.owners"]}`)
	// updateNote is the change most tests approve. It is not a batch, so a
	// call without an approval ID, as a bypass makes, may run it too.
	updateNote = object{"sql": "UPDATE notes SET body='changed' WHERE id=1"}
	callLimits = gpp.Limits{MaxRows: 100, MaxResponseBytes: 1 << 20, MaxCellChars: 512}
)

// decisions is a worker in this process with a seeded SQLite database.
type decisions struct {
	t    *testing.T
	peer *gpp.JsonRpcPeer
	conn gpp.ConnectionConfig
	file string
}

func newDecisions(t *testing.T) decisions {
	file := seed(t, t.TempDir())
	return decisions{t, inProcess(t), fileConnection(file), file}
}

func (d decisions) classify(call gpp.ToolCall, section json.RawMessage) gpp.Classification {
	d.t.Helper()
	raw, err := d.peer.Call(d.t.Context(), gpp.MethodConnectorClassify, gpp.ClassifyParams{Generation: generation, Connection: d.conn, Call: call, Policy: gpp.PolicyView{Section: section}})
	var cls gpp.Classification
	if err != nil || json.Unmarshal(raw, &cls) != nil {
		d.t.Fatalf("classify %s: %s %v", call.Arguments, raw, err)
	}
	return cls
}

// describe asks for an action's preview as the core does: without a policy.
func (d decisions) describe(tool string, args object) gpp.ActionPreview {
	d.t.Helper()
	call := gpp.ToolCall{CallID: "describe", Tool: tool, Arguments: js(args)}
	raw, err := d.peer.Call(d.t.Context(), gpp.MethodConnectorDescribeAction, gpp.DescribeActionParams{Generation: generation, Connection: d.conn, Call: call})
	var preview gpp.ActionPreview
	if err != nil || json.Unmarshal(raw, &preview) != nil || len(preview.Payload) == 0 {
		d.t.Fatalf("describe: %s %v", raw, err)
	}
	return preview
}

func (d decisions) prepare(tool string, args object, section json.RawMessage) (gpp.PreparedAction, error) {
	call := gpp.ToolCall{CallID: "prepare", Tool: tool, Arguments: js(args)}
	raw, err := d.peer.Call(d.t.Context(), gpp.MethodConnectorPrepare, gpp.PrepareParams{Policy: gpp.PolicyView{Section: section}, Generation: generation, Connection: d.conn, CallToken: "test-token", Call: call, Limits: callLimits})
	var prep gpp.PreparedAction
	if err == nil {
		err = json.Unmarshal(raw, &prep)
	}
	return prep, err
}

// prepared prepares a change that must reach the approval stage.
func (d decisions) prepared(args object, section json.RawMessage) gpp.PreparedAction {
	d.t.Helper()
	prep, err := d.prepare("sql_execute", args, section)
	if err != nil || prep.Outcome != gpp.PreparedApproval || prep.Preview == nil || len(prep.PreparedState) == 0 {
		d.t.Fatalf("prepare: %+v %v", prep, err)
	}
	return prep
}

// approved is the execute the core sends once the person approved a
// prepared change: under the approval's ID, with the state and payload of
// its prepare and the policy at that time.
func (d decisions) approved(args object, prep gpp.PreparedAction, section json.RawMessage) gpp.ExecuteParams {
	return gpp.ExecuteParams{Policy: gpp.PolicyView{Section: section}, Generation: generation, Connection: d.conn, CallToken: "test-token", CallID: "approval", Tool: "sql_execute", Arguments: js(args), Approved: true, ApprovalID: "approval", PreparedState: prep.PreparedState, ApprovedPayload: prep.Preview.Payload, Limits: callLimits}
}

// read is the execute of an unapproved read.
func (d decisions) read(statement string, section json.RawMessage) gpp.ExecuteParams {
	return gpp.ExecuteParams{Policy: gpp.PolicyView{Section: section}, Generation: generation, Connection: d.conn, CallToken: "test-token", CallID: "read", Tool: "sql_query", Arguments: js(object{"sql": statement}), Limits: callLimits}
}

func (d decisions) execute(p gpp.ExecuteParams) (gpp.ToolResult, error) {
	raw, err := d.peer.Call(d.t.Context(), gpp.MethodConnectorExecute, p)
	var out gpp.ToolResult
	if err == nil {
		err = json.Unmarshal(raw, &out)
	}
	if err == nil && out.IsError {
		err = fmt.Errorf("tool error: %s", raw)
	}
	return out, err
}

// runs checks that the call ran.
func (d decisions) runs(p gpp.ExecuteParams) gpp.ToolResult {
	d.t.Helper()
	out, err := d.execute(p)
	if err != nil {
		d.t.Fatalf("%s %s: %v", p.Tool, p.Arguments, err)
	}
	return out
}

// refused checks that the worker answered the call with the error want.
func (d decisions) refused(p gpp.ExecuteParams, want error) {
	d.t.Helper()
	_, err := d.execute(p)
	var answer *gpp.RPCError
	if !errors.As(err, &answer) || answer.Code != gpp.ErrCodeConnectorError || answer.Message != want.Error() {
		d.t.Fatalf("%s %s: want %q, got %v", p.Tool, p.Arguments, want, err)
	}
}

// body reads the first note from the file itself, not through the worker.
func (d decisions) body() string {
	d.t.Helper()
	db, err := sql.Open("sqlite", d.file)
	if err != nil {
		d.t.Fatal(err)
	}
	defer db.Close()
	var body string
	if err := db.QueryRow("SELECT body FROM notes WHERE id=1").Scan(&body); err != nil {
		d.t.Fatal(err)
	}
	return body
}

// has reports whether the file holds a table of this name.
func (d decisions) has(table string) bool {
	d.t.Helper()
	db, err := sql.Open("sqlite", d.file)
	if err != nil {
		d.t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?", table).Scan(&n); err != nil {
		d.t.Fatal(err)
	}
	return n > 0
}

func badRequest(t *testing.T, err error) {
	t.Helper()
	var answer *gpp.RPCError
	if !errors.As(err, &answer) || answer.Code != gpp.ErrCodeInvalidParams || answer.Message != badParams.Message {
		t.Fatalf("want an invalid request, got %v", err)
	}
}

func TestDecisionFloodDoesNotBlock(t *testing.T) {
	d := newDecisions(t)
	// call_read_tool classifies a change and then refuses it, so nothing
	// runs. When the worker remembered each classified call, 2048 of these
	// within 15 minutes made every later SQL call fail.
	for i := range 3000 {
		call := gpp.ToolCall{CallID: fmt.Sprintf("flood-%d", i), Tool: "sql_execute", Arguments: js(object{"sql": fmt.Sprintf("UPDATE notes SET body='flood %d' WHERE id=1", i)})}
		if cls := d.classify(call, openPolicy); cls.Kind != gpp.ClassificationMutation {
			t.Fatalf("call %d classified as %s", i, cls.Kind)
		}
	}
	call := gpp.ToolCall{CallID: "after", Tool: "sql_query", Arguments: js(object{"sql": "SELECT body FROM notes WHERE id=1"})}
	if cls := d.classify(call, openPolicy); cls.Kind != gpp.ClassificationRead {
		t.Fatalf("read classified as %s", cls.Kind)
	}
	p := d.read("SELECT body FROM notes WHERE id=1", openPolicy)
	p.CallID = call.CallID
	if out := d.runs(p); string(js(out.Table.Rows)) != `[["first"]]` {
		t.Fatalf("read after the flood: %s", js(out.Table))
	}
}

func TestApprovedReadWithoutPreparedState(t *testing.T) {
	d := newDecisions(t)
	// The core prepares only changes. A read that needs approval is
	// classified under the call's ID and runs under the approval's, with
	// the payload of its preview and no prepared state.
	args := object{"sql": "SELECT body FROM notes WHERE id=1"}
	call := gpp.ToolCall{CallID: "c1", Tool: "sql_query", Arguments: js(args)}
	if cls := d.classify(call, openPolicy); cls.Kind != gpp.ClassificationRead {
		t.Fatalf("classified as %s", cls.Kind)
	}
	p := d.read("SELECT body FROM notes WHERE id=1", openPolicy)
	p.CallID, p.Approved, p.ApprovalID = "approval", true, "approval"
	p.ApprovedPayload = d.describe("sql_query", args).Payload
	if out := d.runs(p); string(js(out.Table.Rows)) != `[["first"]]` {
		t.Fatalf("approved read: %s", js(out.Table))
	}
	// The payload still binds the statement.
	p.ApprovedPayload = d.describe("sql_query", object{"sql": "SELECT body FROM notes"}).Payload
	d.refused(p, errApproval)
}

func TestExecuteRequiresPolicy(t *testing.T) {
	d := newDecisions(t)
	prep := d.prepared(updateNote, openPolicy)
	// The core sends at least {} with every execute. No policy, or a
	// section that is not an object, never means "no restrictions".
	for _, section := range []json.RawMessage{nil, json.RawMessage(`null`), json.RawMessage(`[]`), json.RawMessage(`"{}"`), json.RawMessage(`5`), json.RawMessage(`true`)} {
		d.refused(d.read("SELECT body FROM notes WHERE id=1", section), errPolicy)
		d.refused(d.approved(updateNote, prep, section), errPolicy)
	}
	if d.body() != "first" {
		t.Fatal("a change ran without a policy")
	}
	if out := d.runs(d.read("SELECT body FROM notes WHERE id=1", openPolicy)); string(js(out.Table.Rows)) != `[["first"]]` {
		t.Fatalf("read with a policy: %s", js(out.Table))
	}
}

func TestPrepareUsesRequestPolicy(t *testing.T) {
	d := newDecisions(t)
	// No classify comes first: prepare plans under the policy it receives.
	for _, section := range []json.RawMessage{nil, json.RawMessage(`null`), json.RawMessage(`[]`), json.RawMessage(`"{}"`)} {
		_, err := d.prepare("sql_execute", updateNote, section)
		badRequest(t, err)
	}
	_, err := d.prepare("sql_execute", updateNote, ownersOnly)
	badRequest(t, err)
	notes := json.RawMessage(`{"allowlist":["main.notes"]}`)
	prep := d.prepared(updateNote, notes)
	var state decision
	if err := json.Unmarshal(prep.PreparedState, &state); err != nil || state.Digest != digest(d.conn, "sql_execute", js(updateNote)) || string(state.Policy) != string(notes) {
		t.Fatalf("prepared state %s %v", prep.PreparedState, err)
	}
	d.runs(d.approved(updateNote, prep, notes))
	if d.body() != "changed" {
		t.Fatal("the approved change did not run")
	}
}

func TestPreparedDigestBinding(t *testing.T) {
	d := newDecisions(t)
	prep := d.prepared(updateNote, openPolicy)
	// A note changes the arguments but neither the statement nor the
	// payload, so only the digest tells the two calls apart.
	noted := object{"sql": updateNote["sql"], "note": "same statement"}
	d.refused(d.approved(noted, prep, openPolicy), errPolicy)
	// A bypass sends the state of its prepare without an approval ID.
	bypass := d.approved(noted, prep, openPolicy)
	bypass.CallID, bypass.ApprovalID = "bypass", ""
	d.refused(bypass, errPolicy)
	// The connection's settings changed after the approval.
	later := d.approved(updateNote, prep, openPolicy)
	later.Connection.Version++
	d.refused(later, errPolicy)
	if d.body() != "first" {
		t.Fatal("a call other than the prepared one ran")
	}
	d.runs(d.approved(updateNote, prep, openPolicy))
	if d.body() != "changed" {
		t.Fatal("the prepared change did not run")
	}
}

func TestExecuteAppliesRequestPolicy(t *testing.T) {
	d := newDecisions(t)
	// No classify comes first: execute plans under the policy it receives.
	d.refused(d.read("SELECT body FROM notes", ownersOnly), errPolicy)
	d.runs(d.read("SELECT id FROM owners", ownersOnly))
	d.runs(d.read("SELECT body FROM notes", openPolicy))
}

func TestApprovedExecuteChecksCurrentPolicy(t *testing.T) {
	d := newDecisions(t)
	// A policy tightened after the request blocks the approved change.
	prep := d.prepared(updateNote, openPolicy)
	d.refused(d.approved(updateNote, prep, ownersOnly), errPolicy)
	ddl := object{"sql": "CREATE TABLE audit(id INTEGER PRIMARY KEY)"}
	prepDDL := d.prepared(ddl, openPolicy)
	d.refused(d.approved(ddl, prepDDL, json.RawMessage(`{"denyDdl":true}`)), errPolicy)
	if d.body() != "first" {
		t.Fatal("a change ran under a policy that blocks it")
	}
	if d.has("audit") {
		t.Fatal("DDL ran under a policy that denies it")
	}
	d.runs(d.approved(updateNote, prep, openPolicy))
}

func TestPreparedStateKeepsItsPolicy(t *testing.T) {
	d := newDecisions(t)
	// The call must still plan under the policy it was prepared with. Only
	// a state that the core did not keep as it was can differ from its
	// prepare here, so build one.
	sum := digest(d.conn, "sql_execute", js(updateNote))
	payload := d.describe("sql_execute", updateNote).Payload
	p := d.approved(updateNote, gpp.PreparedAction{Preview: &gpp.ActionPreview{Payload: payload}}, openPolicy)
	p.PreparedState = encode(decision{Digest: sum, Policy: ownersOnly})
	d.refused(p, errPolicy)
	if d.body() != "first" {
		t.Fatal("a change ran that its prepared policy blocks")
	}
	p.PreparedState = encode(decision{Digest: sum, Policy: openPolicy})
	d.runs(p)
}

func TestMalformedPreparedState(t *testing.T) {
	d := newDecisions(t)
	prep := d.prepared(updateNote, openPolicy)
	sum := digest(d.conn, "sql_execute", js(updateNote))
	for _, state := range []string{
		`null`, `"state"`, `[]`, `{}`, `{"Digest":""}`, `{"Digest":"` + sum + `"}`,
		`{"Digest":"` + sum + `","Policy":null}`, `{"Digest":"` + sum + `","Policy":[]}`,
		`{"Digest":"` + sum + `","Policy":"{}"}`, `{"Digest":"other","Policy":{}}`,
		`{"Digest":"` + sum + `","Policy":{"allowlist":5}}`,
		// Decodes only in part: the right digest and policy come first.
		`{"Digest":"` + sum + `","Policy":{},"Digest":5}`,
	} {
		p := d.approved(updateNote, prep, openPolicy)
		p.PreparedState = json.RawMessage(state)
		d.refused(p, errPolicy)
	}
	// A state that is present must hold for an approved read too.
	read := d.read("SELECT body FROM notes WHERE id=1", openPolicy)
	read.CallID, read.Approved, read.ApprovalID, read.PreparedState = "approval", true, "approval", json.RawMessage(`{}`)
	d.refused(read, errPolicy)
	if d.body() != "first" {
		t.Fatal("a change ran with a malformed state")
	}
	// A state from an earlier version, with its expiry, still binds the call.
	p := d.approved(updateNote, prep, openPolicy)
	p.PreparedState = json.RawMessage(`{"Digest":"` + sum + `","Policy":{},"Expires":"0001-01-01T00:00:00Z"}`)
	d.runs(p)
	if d.body() != "changed" {
		t.Fatal("the change with an earlier state did not run")
	}
}

func TestApprovedChangeNeedsPreparedState(t *testing.T) {
	d := newDecisions(t)
	prep := d.prepared(updateNote, openPolicy)
	p := d.approved(updateNote, prep, openPolicy)
	p.PreparedState = nil
	d.refused(p, errApproval)
	if d.body() != "first" {
		t.Fatal("a change ran without its prepared state")
	}
}
