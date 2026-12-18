//go:build !sqlserver && !oracle

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/gaterook/grai/internal/gpp"
	"strings"
	"testing"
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
