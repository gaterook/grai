package clickhouse

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
)

func TestPolicy(t *testing.T) {
	for _, q := range []string{
		"SELECT * FROM system.processes", "SELECT * FROM system.query_log_4", "SELECT 1; SELECT 2", "SELECT * FROM file ('x')", "SELECT * FROM other.table", "SELECT * FROM ok.t x, other.t", "SELECT 1 INTO OUTFILE 'x'", "SELECT * FROM remote('x')", "SELECT id IN (other.t)", "SHOW DATABASES", "SELECT 1 /*", "DELETE FROM x", "SELECT * FROM (SELECT * FROM other.t)",
	} {
		if _, err := checked(q, false, []string{"ok"}); err == nil {
			t.Errorf("allowed %s", q)
		}
	}
	for _, q := range []string{"SELECT ';' AS a; -- comment", "WITH a AS (SELECT 1) SELECT * FROM a", "SELECT * FROM ok.tbl JOIN ok.u USING (id)", "SELECT * FROM numbers(2)"} {
		if _, err := checked(q, false, []string{"ok"}); err != nil {
			t.Errorf("refused %s", q)
		}
	}
	// Heredocs, nested comments, // comments and ASCII spaces cannot hide a table from
	// the checks: what ClickHouse versions read differently is refused.
	for _, q := range []string{
		"SELECT $$'$$ AS a, secret FROM other.t -- '",
		"SELECT $$'$$ AS a, secret FROM other.t",
		"SELECT $x$'$x$ AS a, query FROM system.processes",
		"SELECT 1 /* /* */ ' */ , secret FROM other.t -- '",
		"SELECT 1 /* /* */ x */ , secret FROM other.t",
		"SELECT 1 // '\n, secret FROM other.t -- '",
		"SELECT 1 // x\n, secret FROM other.t",
		"SELECT 1 -- x\r'\n, secret FROM other.t -- '",
		"SELECT x$y$ , secret FROM other.t , $y$",
		"SELECT 1 /* /* */",
		"SELECT $tag$ unclosed",
		"SELECT\v1,\vsecret\vFROM\vother.t",
		"SELECT 1\u00a0FROM other.t",
		"SELECT 1\x00",
		"SELECT 1 AS n FROM ok.t -- it's",
		"SELECT 1 AS n FROM ok.t /* it's */",
		"SELECT $$it's$$ AS a, $tag$a$$b$tag$ AS b FROM ok.t",
		"SELECT $1$ , secret FROM other.t , $1$",
		"SELECT 1 /* outer /* inner */ still a comment */ AS n FROM ok.t",
		"SELECT 1 /* /* */ FROM other.t */ AS n",
	} {
		if _, err := checked(q, false, []string{"ok"}); err == nil {
			t.Errorf("allowed %q", q)
		}
	}
	for _, q := range []string{
		"SELECT 1 /* plain */ AS n, '$$' AS d FROM ok.t // plain",
		"SELECT\v1 AS n,\f'é' AS s FROM ok.t # note",
	} {
		if _, err := checked(q, false, []string{"ok"}); err != nil {
			t.Errorf("refused %q: %v", q, err)
		}
	}
	for _, a := range []obj{
		{"operation": "delete", "table": "test", "where": obj{}},
		{"operation": "delete", "table": "test", "where": obj{"id": obj{}}},
		{"operation": "delete", "table": "bad name", "where": obj{"id": nil}},
		{"operation": "insert", "table": "test", "rows": []any{obj{"x": nil}}, "where": nil},
	} {
		if _, err := change(a, "db"); err == nil {
			t.Error(a)
		}
	}
	sql, err := change(obj{"operation": "update", "table": "test", "where": obj{"id": nil}, "set": obj{"name": "a'b"}}, "db")
	if err != nil || !strings.Contains(sql, "unhex('612762')") || !strings.Contains(sql, "isNull") {
		t.Fatal(sql, err)
	}
}

func server(t *testing.T) (string, int) {
	t.Helper()
	const image = "clickhouse/clickhouse-server:25.8"
	docker := func(args ...string) string {
		b, e := exec.CommandContext(t.Context(), "docker", args...).CombinedOutput()
		if e != nil {
			t.Fatalf("docker: %v %s", e, b)
		}
		return strings.TrimSpace(string(b))
	}
	id := docker("run", "--pull=never", "--rm", "-d", "-e", "CLICKHOUSE_PASSWORD=test-pass", "-p", "127.0.0.1::8123", image)
	t.Cleanup(func() {
		if err := exec.Command("docker", "rm", "-f", id).Run(); err != nil {
			t.Error(err)
		}
	})
	addr := docker("port", id, "8123/tcp")
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(p)
	base := "http://" + addr + "/"
	for range 120 {
		client := http.Client{Timeout: time.Second}
		resp, err := client.Get(base + "ping")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return base, port
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatal("server did not start")
	return "", 0
}

func TestServer(t *testing.T) {
	if os.Getenv("GRAI_CLICKHOUSE_DOCKER") != "1" {
		t.Skip("set GRAI_CLICKHOUSE_DOCKER=1 to use a temporary local server")
	}
	base, port := server(t)
	admin := func(sql string) string {
		r, err := http.NewRequestWithContext(t.Context(), "POST", base, strings.NewReader(sql))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("X-ClickHouse-User", "default")
		r.Header.Set("X-ClickHouse-Key", "test-pass")
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			t.Fatal(string(b))
		}
		return strings.TrimSpace(string(b))
	}
	admin("CREATE TABLE events (id UInt64, msg String) ENGINE=MergeTree ORDER BY id")
	conn := gpp.ConnectionConfig{Type: "clickhouse", Name: "ch", ID: "db", Version: 3, SecretFields: []string{"/password"}, Config: raw(obj{"host": "127.0.0.1", "port": port, "databases": []string{"default"}, "options": obj{"tls": false}})}
	d := workertest.Track(Drivers())["clickhouse"]
	session := worker.Session{Secret: func(context.Context, string) (string, error) { return "test-pass", nil }, Do: http.DefaultClient.Do, CallerScope: func(context.Context) (string, error) { return "alice", nil }}
	ctx, cancelAll := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancelAll()
	if test := d.Test(ctx, session, gpp.TestParams{Connection: conn}); !test.OK {
		t.Fatalf("test: %v", test.Error)
	}
	if test := d.DiscoverDatabases(ctx, session, gpp.TestParams{Connection: conn}); !test.OK || !strings.Contains(string(test.Details), "default") {
		t.Fatalf("discovery: %v", test)
	}
	seen := map[string]bool{}
	check := func(tool string, arguments obj) gpp.ToolResult {
		t.Helper()
		p := gpp.ExecuteParams{Tool: tool, Arguments: raw(arguments), Connection: conn}
		call := gpp.ToolCall{Tool: tool, Arguments: p.Arguments}
		cls := d.Classify(gpp.ClassifyParams{Connection: conn, Call: call})
		if cls.Kind == gpp.ClassificationDeny {
			t.Fatalf("%s %v", tool, cls)
		}
		if cls.Kind == gpp.ClassificationMutation {
			if _, err := d.Execute(ctx, session, p); err == nil {
				t.Fatal("allowed unapproved write")
			}
			prep, err := d.Prepare(ctx, session, gpp.PrepareParams{Connection: conn, Call: call})
			if err != nil || prep.Outcome != gpp.PreparedApproval {
				t.Fatal(prep, err)
			}
			p.Approved = true
			p.ApprovalID = "one"
			p.ApprovedPayload = prep.Preview.Payload
			substituted := p
			substituted.Arguments = raw(obj{"table": "events", "operation": "delete", "where": obj{"id": 99}})
			if _, err := d.Execute(ctx, session, substituted); err == nil {
				t.Fatal("substituted change")
			}
		}
		out, err := d.Execute(ctx, session, p)
		if err != nil || out.IsError || !json.Valid(out.StructuredContent) {
			t.Fatalf("%s: %v %+v", tool, err, out)
		}
		switch tool {
		case execute, cancel:
			if !strings.Contains(string(out.StructuredContent), `"accepted":true`) {
				t.Fatalf("%s: %s", tool, out.StructuredContent)
			}
		case listDB, listTables:
			want := "default"
			if tool == listTables {
				want = "events"
			}
			if out.Table == nil || len(out.Table.Rows) != 1 || out.Table.Rows[0].([]any)[0] != want {
				t.Fatalf("%s: %+v", tool, out.Table)
			}
		case describe:
			if !strings.Contains(string(out.StructuredContent), `"primaryKey":"id"`) || !strings.Contains(string(out.StructuredContent), `"name":"msg"`) {
				t.Fatal(string(out.StructuredContent))
			}
		case explain:
			if out.Table == nil || !strings.Contains(fmt.Sprint(out.Table.Rows), "MergeTree") {
				t.Fatalf("unexpected query plan: %+v", out.Table)
			}
		}
		seen[tool] = true
		return out
	}
	check(listDB, obj{})
	check(listTables, obj{"like": "ev%"})
	check(describe, obj{"table": "events"})
	check(execute, obj{"operation": "insert", "table": "events", "rows": []any{obj{"id": 1, "msg": "first"}, obj{"id": 2, "msg": "second"}}})
	check(explain, obj{"sql": "SELECT * FROM events"})
	if got := check(query, obj{"sql": "SELECT * FROM events ORDER BY id", "limit": 1}); !got.Truncated || !strings.Contains(string(got.StructuredContent), "first") {
		t.Fatal(string(got.StructuredContent))
	}
	for _, op := range []string{"update", "delete"} {
		args := obj{"operation": op, "table": "events", "where": obj{"id": 1}}
		if op == "update" {
			args["set"] = obj{"msg": "verified"}
		}
		check(execute, args)
		for i := 0; ; i++ {
			count := admin("SELECT count() FROM events WHERE msg='verified'")
			if op == "update" && count == "1" || op == "delete" && count == "0" {
				break
			}
			if i == 100 {
				t.Fatal("mutation did not apply")
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	complete := make(chan error, 1)
	go func() {
		_, err := d.Execute(ctx, session, gpp.ExecuteParams{Connection: conn, Tool: query, Arguments: raw(obj{"sql": "SELECT sleep(2)"})})
		complete <- err
	}()
	var h string
	for range 100 {
		rows := check(running, obj{}).Table.Rows
		if len(rows) > 0 {
			h = fmt.Sprint(rows[0].([]any)[0])
			break
		}
		time.Sleep(time.Millisecond * 10)
	}
	if h == "" {
		t.Fatal("missing handle")
	}
	other := session
	other.CallerScope = func(context.Context) (string, error) { return "bob", nil }
	if otherList, err := d.Execute(ctx, other, gpp.ExecuteParams{Connection: conn, Tool: running, Arguments: raw(obj{})}); err != nil || len(otherList.Table.Rows) != 0 {
		t.Fatal("activity leaked")
	}
	if prep, err := d.Prepare(ctx, other, gpp.PrepareParams{Connection: conn, Call: gpp.ToolCall{Tool: cancel, Arguments: raw(obj{"handle": h})}}); err != nil || prep.Outcome != gpp.PreparedReject {
		t.Fatal("outsider could cancel")
	}
	check(cancel, obj{"handle": h})
	if err := <-complete; err == nil {
		t.Fatal("query completed before cancellation")
	}
	if len(seen) != 8 {
		t.Fatal(seen)
	}
}
