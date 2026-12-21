package duckdb

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/workertest"
)

func TestEngine(t *testing.T) {
	f := filepath.Join(t.TempDir(), "example.duckdb")
	db, e := sql.Open("duckdb", f)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec("CREATE TABLE events (id INTEGER, body VARCHAR)"); e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	c := config{File: f}
	c.Options.MemoryLimitMB = 128
	c.Options.Threads = 2
	db, _, e = c.open(t.Context(), testSession(t.TempDir(), t.TempDir()), false)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	if _, e = db.Exec("DROP TABLE events"); e == nil {
		t.Fatal("read-only mode disabled")
	}
}

func TestTools(t *testing.T) {
	ctx := t.Context()
	f := filepath.Join(t.TempDir(), "demo.duckdb")
	db, err := sql.Open("duckdb", f)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("CREATE TABLE events (id INTEGER PRIMARY KEY, body VARCHAR)"); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	session := testSession(t.TempDir(), home)
	dir := t.TempDir()
	csv := filepath.Join(dir, "a.csv")
	if err := os.WriteFile(csv, []byte("name\napple\n"), 0600); err != nil {
		t.Fatal(err)
	}
	conn := gpp.ConnectionConfig{Type: "duckdb", Config: raw(obj{"file": f, "dataFolders": []string{dir}})}
	cfg, _ := settings(conn)
	d, _, problem := cfg.open(ctx, session, false)
	if problem != nil {
		t.Fatal(problem)
	}
	d.Close()
	driver := workertest.Track(Drivers())[conn.Type]
	if test := driver.Test(ctx, session, gpp.TestParams{Connection: conn}); !test.OK {
		t.Fatal(test.Error)
	}
	seen := map[string]bool{}
	call := func(tool string, params obj) gpp.ToolResult {
		t.Helper()
		p := gpp.ExecuteParams{Connection: conn, Tool: tool, Arguments: raw(params)}
		c := gpp.ToolCall{Tool: tool, Arguments: p.Arguments}
		kind := driver.Classify(gpp.ClassifyParams{Connection: conn, Call: c})
		if kind.Kind == gpp.ClassificationDeny || (kind.Kind == gpp.ClassificationMutation) != (tool == execute) {
			t.Fatalf("%s %+v", p.Arguments, kind)
		}
		if tool == execute {
			if _, err := driver.Execute(ctx, session, p); err == nil {
				t.Fatal("allowed unapproved write")
			}
			p.Approved = true
			p.ApprovedPayload = driver.Preview(gpp.DescribeActionParams{Connection: conn, Call: c}).Payload
		}
		result, err := driver.Execute(ctx, session, p)
		if err != nil || result.IsError {
			t.Fatalf("%s %s: %v %+v", tool, p.Arguments, err, result.Content)
		}
		seen[tool] = true
		return result
	}
	if got := call(execute, obj{"sql": "INSERT INTO events VALUES (1,'one'),(2,'two') RETURNING *"}); !strings.Contains(string(got.StructuredContent), "two") {
		t.Fatal(string(got.StructuredContent))
	}
	if got := call(list, obj{}); got.Table == nil || len(got.Table.Rows) != 1 || got.Table.Rows[0].([]any)[1] != "events" {
		t.Fatal(got)
	}
	if got := call(describe, obj{"table": "events"}); !strings.Contains(string(got.StructuredContent), `"primaryKey":["id"]`) {
		t.Fatal(string(got.StructuredContent))
	}
	if got := call(query, obj{"sql": "WITH e AS (SELECT * FROM events) SELECT * FROM e ORDER BY id", "limit": 1}); !got.Truncated || got.Table == nil || len(got.Table.Rows) != 1 || got.Table.Rows[0].([]any)[1] != "one" {
		t.Fatal(got)
	}
	if got := call(query, obj{"sql": "SELECT * FROM read_csv('" + csv + "')"}); got.Table == nil || len(got.Table.Rows) != 1 || got.Table.Rows[0].([]any)[0] != "apple" {
		t.Fatal(got)
	}
	call(execute, obj{"sql": "CREATE INDEX names ON events(body)"})
	call(execute, obj{"sql": "UPDATE events SET body='changed' WHERE id=1"})
	call(execute, obj{"sql": "DELETE FROM events WHERE id=2"})
	if got := call(query, obj{"sql": "SELECT body FROM events"}); len(got.Table.Rows) != 1 || got.Table.Rows[0].([]any)[0] != "changed" {
		t.Fatal(got)
	}
	for _, tool := range driver.Tools {
		if !seen[tool] {
			t.Errorf("missing successful execution for %s", tool)
		}
	}
	for _, stmt := range []string{"DROP TABLE events", "SELECT 1; DROP TABLE events", "WITH a AS (DELETE FROM events RETURNING *) SELECT * FROM a", "SELECT * FROM read_csv('/etc/passwd')", "SELECT * FROM query('select 1')", "COPY events TO 'x.csv'", "ATTACH 'another.db'"} {
		if _, err := build(conn, query, raw(obj{"sql": stmt}), true); err == nil {
			t.Errorf("accepted %s", stmt)
		}
	}
	q, err := settings(conn)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = q.open(ctx, testSession(t.TempDir(), filepath.Dir(f)), true); err == nil {
		t.Fatal("opened protected data")
	}
}
