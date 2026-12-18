package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/gaterook/grai/internal/gpp"
	"strings"
	"testing"
	"time"
)

type scopeHandler struct{}

func (scopeHandler) HandleNotification(string, json.RawMessage) {}
func (scopeHandler) HandleRequest(_ context.Context, method string, raw json.RawMessage) (any, error) {
	var p struct{ CallToken string }
	if method != gpp.MethodCallerScope || json.Unmarshal(raw, &p) != nil {
		return nil, errors.New("unexpected callback")
	}
	return object{"scope": p.CallToken}, nil
}

type client struct {
	peer   *gpp.JsonRpcPeer
	conn   gpp.ConnectionConfig
	token  string
	policy object
	grant  gpp.EgressGrant
}

func (c client) call(ctx context.Context, id, tool string, args object, approve bool) (gpp.ToolResult, error) {
	var out gpp.ToolResult
	call := gpp.ToolCall{CallID: id, Tool: tool, Arguments: js(args)}
	raw, err := c.peer.Call(ctx, gpp.MethodConnectorClassify, gpp.ClassifyParams{Generation: generation, Connection: c.conn, Call: call, Policy: gpp.PolicyView{Section: js(c.policy)}})
	var cls gpp.Classification
	if err != nil {
		return out, err
	}
	if json.Unmarshal(raw, &cls) != nil || cls.Kind == gpp.ClassificationDeny {
		return out, errors.New("denied: " + string(raw))
	}
	p := gpp.ExecuteParams{Generation: generation, Connection: c.conn, CallToken: c.token, CallID: id, Tool: tool, Arguments: call.Arguments, Egress: c.grant, Limits: gpp.Limits{MaxRows: 100, MaxResponseBytes: 1 << 20, MaxCellChars: 512}}
	if approve {
		if cls.Kind != gpp.ClassificationMutation {
			return out, errors.New("not classified as mutation")
		}
		raw, err = c.peer.Call(ctx, gpp.MethodConnectorPrepare, gpp.PrepareParams{Generation: generation, Connection: c.conn, CallToken: c.token, Call: call, Egress: c.grant, Limits: p.Limits})
		var prep gpp.PreparedAction
		if err != nil {
			return out, err
		}
		if json.Unmarshal(raw, &prep) != nil || prep.Outcome != gpp.PreparedApproval || prep.Preview == nil {
			return out, errors.New("missing preview")
		}
		p.Approved = true
		p.ApprovalID = "approval"
		p.CallID = "approval"
		p.PreparedState = prep.PreparedState
		p.ApprovedPayload = prep.Preview.Payload
	}
	raw, err = c.peer.Call(ctx, gpp.MethodConnectorExecute, p)
	if err != nil {
		return out, err
	}
	err = json.Unmarshal(raw, &out)
	return out, err
}

func (c client) check(t *testing.T, tool string, args object, contains ...string) gpp.ToolResult {
	t.Helper()
	data, err := c.call(t.Context(), "check", tool, args, tool == "sql_execute" || tool == "sql_cancel_query")
	if err != nil || data.IsError {
		t.Fatalf("%s failed: %v", tool, err)
	}
	raw := string(js(data))
	for _, v := range contains {
		if !strings.Contains(raw, v) {
			t.Fatalf("%s missing %s in %s", tool, v, raw)
		}
	}
	return data
}

func TestNativeSQLite(t *testing.T) {
	file := seed(t, t.TempDir())
	c := client{peer: rpc(t, t.TempDir(), scopeHandler{}), conn: fileConnection(file), token: "client-one"}
	c.check(t, "sql_query", object{"sql": "SELECT n.body AS label FROM all_notes n JOIN notes t ON n.id=t.id WHERE n.id=1"}, "first", "\"sourceColumn\":\"body\"")
	c.check(t, "sql_query", object{"sql": "WITH c AS (SELECT id FROM notes) SELECT sum(id) FROM c"}, "[[6]]")
	c.check(t, "sql_explain", object{"sql": "SELECT body FROM notes WHERE body='first'"}, "idx_body", "EXPLAIN QUERY PLAN")
	c.check(t, "sql_describe_table", object{"table": "notes", "indexHealth": true}, "CREATE UNIQUE INDEX", "indexHealth")
	c.check(t, "sql_describe_table", object{"table": "owners"}, "referencedBy", "notes")
	c.check(t, "sql_list_objects", object{"kinds": []string{"view", "sequence"}}, "all_notes", "skipped")
	c.check(t, "sql_describe_object", object{"object": "all_notes"}, "CREATE VIEW")
	if _, err := c.call(t.Context(), "forbidden", "sql_execute", object{"sql": "DELETE FROM notes"}, false); err == nil {
		t.Fatal("unapproved write")
	}
	c.check(t, "sql_execute", object{"sql": "UPDATE notes SET body='changed' WHERE id=1; DELETE FROM notes WHERE id=3", "rehearse": true}, "\"committed\":false", "\"rowsAffected\":2")
	c.check(t, "sql_query", object{"sql": "SELECT body FROM notes ORDER BY id"}, "first", "third")
	c.check(t, "sql_execute", object{"sql": "UPDATE notes SET body='committed;yes' WHERE id=1 RETURNING id,body"}, "\"committed\":true", "committed;yes")
	c.check(t, "sql_query", object{"sql": "SELECT body FROM notes WHERE id=1"}, "committed;yes")
	c.check(t, "sql_execute", object{"sql": "CREATE TABLE audit(id INTEGER PRIMARY KEY)"}, "\"committed\":true")
	c.check(t, "sql_list_schemas", object{}, "audit")
	for _, s := range []string{"UPDATE notes SET body='wrong' WHERE id=1; INSERT INTO notes(id) VALUES(1)", "UPDATE notes SET owner=42 WHERE id=1"} {
		if _, err := c.call(t.Context(), "rollback", "sql_execute", object{"sql": s}, true); err == nil {
			t.Fatal("invalid mutation succeeded")
		}
	}
	c.check(t, "sql_query", object{"sql": "SELECT body FROM notes WHERE id=1"}, "committed;yes")
	db, err := sql.Open("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec("CREATE TRIGGER note_delete AFTER DELETE ON notes BEGIN INSERT INTO audit VALUES(OLD.id); END"); err != nil {
		t.Fatal(err)
	}
	c.check(t, "sql_describe_object", object{"object": "note_delete", "kind": "trigger"}, "AFTER DELETE FOR EACH ROW", "main.notes")
	if _, err = c.call(t.Context(), "no-trigger", "sql_execute", object{"sql": "DELETE FROM notes", "rehearse": true}, true); err == nil {
		t.Fatal("rehearsed trigger")
	}
	c.policy = object{"allowlist": []string{"main.notes"}, "deniedFunctions": []string{"upper"}, "denyDdl": true}
	data := c.check(t, "sql_list_schemas", object{}, "notes")
	if strings.Contains(string(data.StructuredContent), "audit") {
		t.Fatal("catalog restriction ignored")
	}
	for _, s := range []string{"SELECT * FROM notes n, owners o", "SELECT upper(body) FROM notes", "SELECT * FROM sqlite_master", "SELECT load_extension('x')", "SELECT * FROM notes; DELETE FROM notes"} {
		if _, err := c.call(t.Context(), "denied", "sql_query", object{"sql": s}, false); err == nil {
			t.Fatalf("accepted %s", s)
		}
	}
	if _, err := c.call(t.Context(), "ddl", "sql_execute", object{"sql": "DROP TABLE notes"}, true); err == nil {
		t.Fatal("DDL policy ignored")
	}
}

func TestScopedSQLiteActivity(t *testing.T) {
	c := client{peer: rpc(t, t.TempDir(), scopeHandler{}), conn: fileConnection(seed(t, t.TempDir())), token: "client-one"}
	c.checkCancellation(t, "WITH RECURSIVE seq(id) AS (VALUES(0) UNION ALL SELECT id+1 FROM seq WHERE id<1000000000) SELECT max(id) FROM seq")
}

func (c client) checkCancellation(t *testing.T, sql string) {
	done := make(chan error, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	go func() { _, err := c.call(ctx, "slow", "sql_query", object{"sql": sql}, false); done <- err }()
	var result struct {
		Queries []struct{ QueryHandle, CallID string }
	}
	for {
		select {
		case err := <-done:
			t.Fatalf("query exited before cancellation: %v", err)
		default:
		}
		data, err := c.call(ctx, "list", "sql_activity", object{}, false)
		if err != nil || json.Unmarshal(data.StructuredContent, &result) != nil {
			t.Fatalf("activity %v", err)
		}
		if len(result.Queries) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	other := c
	other.token = "client-two"
	other.check(t, "sql_activity", object{}, "\"queries\":[]")
	args := object{"queryHandle": result.Queries[0].QueryHandle}
	if _, err := other.call(ctx, "other", "sql_cancel_query", args, true); err == nil {
		t.Fatal("cross-client cancel")
	}
	c.check(t, "sql_cancel_query", args, "cancellationRequested")
	if err := <-done; err == nil || ctx.Err() != nil {
		t.Fatalf("cancel %v", err)
	}
	c.check(t, "sql_top_queries", object{}, "slow", "elapsedMs")
	other.check(t, "sql_top_queries", object{}, "\"queries\":[]")
}
