package google

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/google/uuid"
)

func spannerConfig(address string) obj {
	return obj{"project": "sample-project", "instance": "grai-instance", "database": "grai", "advanced": obj{"emulator": address}}
}

// Use a disposable, empty emulator database at projects/sample-project/instances/grai-instance/databases/grai.
func TestSpannerEmulator(t *testing.T) {
	address := os.Getenv("GRAI_SPANNER_TEST_URL")
	if address == "" {
		t.Skip("configure a disposable Spanner test emulator")
	}
	testSpannerDatabase(t, address, false)
}
func TestSpannerPostgresEmulator(t *testing.T) {
	address := os.Getenv("GRAI_SPANNER_POSTGRES_TEST_URL")
	if address == "" {
		t.Skip("configure a disposable PostgreSQL Spanner emulator database named graipg")
	}
	testSpannerDatabase(t, address, true)
}
func testSpannerDatabase(t *testing.T, address string, pg bool) {
	cfg := spannerConfig(address)
	if pg {
		cfg["database"] = "graipg"
	}
	f := setup(t, "spanner", cfg, nil)
	f.s.Do = func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("Authorization") != "" || !strings.HasPrefix(req.URL.String(), address+"/") {
			t.Fatal("invalid emulator route")
		}
		resp, e := http.DefaultClient.Do(req)
		if e == nil && resp.StatusCode >= 400 {
			data, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			resp.Body = io.NopCloser(bytes.NewReader(data))
			t.Logf("emulator HTTP %d %s", resp.StatusCode, clip(string(data), 600))
		}
		return resp, e
	}
	f.check()
	if n := len(f.d.Suggest(f.ctx, f.s, gpp.SuggestParams{Connection: f.c, Scope: gpp.SuggestScopeService}).Fields); n != 2 {
		t.Fatal("suggest", n)
	}
	name := "notes" + strings.ReplaceAll(uuid.NewString(), "-", "")[:8]
	runDDL := func(sql string) {
		p := f.approve(f.params("execute", obj{"sql": sql}))
		p.ApprovalID = uuid.NewString()
		out, e := f.d.Execute(f.ctx, f.s, p)
		if e != nil || !strings.Contains(string(out.StructuredContent), "\"applied\":true") {
			t.Fatalf("DDL: %v %s", e, out.StructuredContent)
		}
	}
	param, arg := "@id", "id"
	if pg {
		runDDL("CREATE TABLE " + name + " (id BIGINT PRIMARY KEY, body VARCHAR(100))")
		param, arg = "$1", "p1"
	} else {
		runDDL("CREATE TABLE " + name + " (id INT64 NOT NULL, body STRING(100)) PRIMARY KEY (id)")
	}
	defer runDDL("DROP TABLE " + name)
	f.run("execute", obj{"sql": "INSERT INTO " + name + " (id,body) VALUES (" + param + ", 'one')", "parameters": []obj{{"name": arg, "type": "INT64", "value": 1}}})
	batch := obj{"statements": []obj{{"sql": "INSERT INTO " + name + " (id,body) VALUES (2,'two')"}, {"sql": "UPDATE " + name + " SET body='changed' WHERE id=1"}}}
	if a := array(f.json("batch_dml", batch)["rowsAffected"]); len(a) != 2 {
		t.Fatal(a)
	}
	if len(array(f.json("list_tables", nil)["tables"])) == 0 {
		t.Error("empty listing")
	}
	if cols := array(f.json("describe_table", obj{"table": name})["columns"]); len(cols) != 2 {
		t.Error(cols)
	}
	sql := "SELECT id,body FROM " + name + " ORDER BY id"
	page := f.run("query", obj{"sql": sql, "limit": 1}).Table
	if len(page.Rows) != 1 || array(page.Rows[0])[1] != "changed" || page.NextCursor == "" {
		t.Fatal(page)
	}
	next := f.run("query", obj{"sql": sql, "cursor": page.NextCursor, "limit": 1}).Table
	if len(next.Rows) != 1 || array(next.Rows[0])[1] != "two" {
		t.Fatal(next)
	}
	for _, mode := range []string{"plan", "profile"} {
		f.run("explain", obj{"sql": sql, "mode": mode})
	}
}
func TestSpannerStreamAndRollback(t *testing.T) {
	var rollback, deleted bool
	var streamed []string
	const name = "projects/sample-project/instances/grai-instance/databases/grai/sessions/one"
	f := setup(t, "spanner", spannerConfig("http://localhost:9020"), func(r *http.Request) *http.Response {
		if r.URL.Host != "127.0.0.1:9020" {
			t.Fatal(r.URL)
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/sessions"):
			return response(200, obj{"name": name})
		case strings.HasSuffix(r.URL.Path, ":executeSql"):
			return response(200, obj{"rows": [][]string{{"POSTGRESQL"}}})
		case strings.HasSuffix(r.URL.Path, ":executeStreamingSql"):
			var body obj
			_ = json.NewDecoder(r.Body).Decode(&body)
			streamed = append(streamed, str(body["sql"]))
			return response(200, []obj{
				{"metadata": obj{"rowType": obj{"fields": []obj{{"name": "v", "type": obj{"code": "STRING"}}}}}, "values": []string{"ab"}, "chunkedValue": true},
				{"values": []string{"cd", "e"}},
			})
		case strings.HasSuffix(r.URL.Path, ":beginTransaction"):
			return response(200, obj{"id": "transaction"})
		case strings.HasSuffix(r.URL.Path, ":executeBatchDml"):
			return response(200, obj{"status": obj{"code": 5}})
		case strings.HasSuffix(r.URL.Path, ":rollback"):
			rollback = true
			return response(200, obj{})
		case r.Method == "DELETE":
			deleted = true
			return response(200, obj{})
		}
		t.Fatal(r.URL)
		return nil
	})
	result := f.run("query", obj{"sql": "SELECT $1", "parameters": []obj{{"name": "p1", "type": "STRING", "value": "abc"}}})
	if first := array(result.Table.Rows[0])[0]; first != "abcd" || !deleted {
		t.Fatal(first, deleted)
	}
	// This database is in the PostgreSQL dialect: '' doubles a quote, a backslash is an
	// ordinary character, "…" is a name and # is an operator.
	pgRead := "SELECT 'it''s' AS a, \"Col\" AS b, 1 # 3 AS x, E'a\\'b' AS e FROM t WHERE id = $1"
	f.run("query", obj{"sql": pgRead, "parameters": []obj{{"name": "p1", "type": "STRING", "value": "abc"}}})
	if streamed[len(streamed)-1] != pgRead {
		t.Fatalf("expected the PostgreSQL read to run, got %q", streamed)
	}
	// GoogleSQL reads these as one SELECT, PostgreSQL does not: they are checked again
	// once the dialect is known, and none of them runs.
	for _, sql := range []string{
		"SELECT '\\' AS a, 1 AS DELETE --'",
		"SELECT \"a\\\" AS b, 1 AS DELETE --\"",
		"SELECT $$'$$ AS a, 1 AS DELETE --'",
		"SELECT U&\"d\\0061ta\" FROM t",
		"SELECT 1 # 2 AS UPDATE",
		"SELECT 1 AS n FROM t -- it's",
		"SELECT 1 AS n FROM t /* it's */",
		"SELECT 1E'x' AS a",
	} {
		before := len(streamed)
		p := f.params("query", obj{"sql": sql})
		if k := f.d.Classify(gpp.ClassifyParams{Connection: f.c, Call: gpp.ToolCall{Tool: p.Tool, Arguments: p.Arguments}}).Kind; k != gpp.ClassificationRead {
			t.Fatalf("%q: expected GoogleSQL to read it as a read, got %s", sql, k)
		}
		f.reject("query", obj{"sql": sql})
		if len(streamed) != before {
			t.Fatalf("%q ran", sql)
		}
	}
	// A column whose name only ends in ml_predict is not a prediction function.
	if p := f.params("query", obj{"sql": "SELECT html_predict FROM t"}); f.d.Classify(gpp.ClassifyParams{Connection: f.c, Call: gpp.ToolCall{Tool: p.Tool, Arguments: p.Arguments}}).Kind != gpp.ClassificationRead {
		t.Fatal("expected html_predict to be an ordinary column")
	}
	// A prediction function is refused however the statement hides it.
	predict := "SELECT '\\' AS a, spanner.ml_predict_row('projects/x/locations/y/endpoints/z', '{}') AS b --'"
	if p := f.params("query", obj{"sql": predict}); f.d.Classify(gpp.ClassifyParams{Connection: f.c, Call: gpp.ToolCall{Tool: p.Tool, Arguments: p.Arguments}}).Kind != gpp.ClassificationDeny {
		t.Fatal("expected the prediction function to be refused")
	}
	p := f.approve(f.params("batch_dml", obj{"statements": []obj{{"sql": "DELETE FROM t"}}}))
	if _, e := f.d.Execute(context.Background(), f.s, p); e == nil || !rollback {
		t.Fatal("partial batch accepted")
	}
	for _, sql := range []string{"SELECT * FROM spanner_sys.query_stats_top_minute", "SELECT * FROM ML.PREDICT(MODEL x)", "SELECT 1; COMMIT", "DELETE FROM t"} {
		f.reject("query", obj{"sql": sql})
	}
	f.c.Env = gpp.EnvProd
	f.reject("query", obj{"sql": "SELECT 1"})
}

// No emulator is required. The session's HTTP transport checks the production
// REST routes and the transaction boundaries on every successful operation.
func TestSpannerREST(t *testing.T) {
	const db = "projects/sample-project/instances/grai-instance/databases/grai"
	const session = db + "/sessions/local"
	const ts = "2026-02-01T12:00:00Z"
	const ddl = "CREATE TABLE notes (id INT64 NOT NULL, body STRING(100)) PRIMARY KEY (id)"
	const insert = "INSERT INTO notes (id,body) VALUES (@id,'one')"
	const read = "SELECT id FROM notes"
	settings := obj{"project": "sample-project", "instance": "grai-instance", "database": "grai", "advanced": obj{"databaseRole": "app"}}
	metadata := obj{"rowType": obj{"fields": []obj{{"name": "id", "type": obj{"code": "INT64"}}}}, "transaction": obj{"readTimestamp": ts}}
	stats := obj{"queryStats": obj{"rows_scanned": "2"}, "queryPlan": obj{"planNodes": []obj{{"displayName": "Table Scan", "metadata": obj{"scan_type": "TableScan", "scan_target": "notes", "full_scan": "true"}}}}}
	sessions, deleted, begun, commits, ddlOps := 0, 0, 0, 0, 0
	f := setup(t, "spanner", settings, func(r *http.Request) *http.Response {
		if r.URL.Host != "spanner.googleapis.com" || !strings.HasPrefix(r.URL.Path, "/v1/"+db+"/") {
			t.Fatal(r.URL)
		}
		var body obj
		if r.Method == "POST" || r.Method == "PATCH" {
			if e := json.NewDecoder(r.Body).Decode(&body); e != nil {
				t.Fatal(e)
			}
		}
		switch r.Method + " " + strings.TrimPrefix(r.URL.Path, "/v1/") {
		case "POST " + db + "/sessions":
			if text(body, "session", "creatorRole") != "app" || sessions != deleted {
				t.Fatal("incorrect role or previous session not closed", body)
			}
			sessions++
			return response(200, obj{"name": session})
		case "DELETE " + session:
			deleted++
			return response(200, obj{})
		case "PATCH " + db + "/ddl":
			ddlOps++
			if statements := array(body["statements"]); len(statements) != 1 || statements[0] != ddl || !strings.HasPrefix(str(body["operationId"]), "grai_") {
				t.Fatal(body)
			}
			return response(200, obj{"done": true, "name": db + "/operations/" + str(body["operationId"])})
		case "GET " + db + "/ddl":
			return response(200, obj{"statements": []string{ddl, "CREATE TABLE hidden (k INT64) PRIMARY KEY (k)"}})
		case "POST " + session + ":beginTransaction":
			if at(body, "options", "readWrite") == nil || begun != commits {
				t.Fatal(body)
			}
			begun++
			return response(200, obj{"id": "tx"})
		case "POST " + session + ":executeBatchDml":
			statements := array(body["statements"])
			if text(body, "transaction", "id") != "tx" || body["seqno"] != "1" || len(statements) != 2 || text(statements[1], "params", "id") != "7" {
				t.Fatal(body)
			}
			return response(200, obj{"status": obj{}, "resultSets": []obj{{"stats": obj{"rowCountExact": "1"}}, {"stats": obj{"rowCountExact": "2"}}}})
		case "POST " + session + ":commit":
			if body["transactionId"] != "tx" || body["returnCommitStats"] != true || begun != commits+1 {
				t.Fatal(body)
			}
			commits++
			return response(200, obj{"commitTimestamp": ts, "commitStats": obj{"mutationCount": "3"}})
		case "POST " + session + ":executeStreamingSql":
			if body["sql"] != read || body["queryMode"] != "PROFILE" || at(body, "transaction", "singleUse", "readOnly", "strong") != true {
				t.Fatal(body)
			}
			return response(200, []obj{{"metadata": metadata, "values": []string{"1", "2"}}, {"stats": stats}})
		case "POST " + session + ":executeSql":
			sql := str(body["sql"])
			rows := func(data ...[]any) *http.Response { return response(200, obj{"rows": data}) }
			if sql == insert {
				if text(body, "transaction", "id") != "tx" || text(body, "params", "id") != "7" || text(body, "paramTypes", "id", "code") != "INT64" || body["seqno"] != "1" {
					t.Fatal(body)
				}
				return response(200, obj{"stats": obj{"rowCountExact": "1"}})
			}
			if at(body, "transaction", "singleUse", "readOnly", "strong") != true {
				t.Fatal(body)
			}
			switch {
			case sql == spDialect:
				return rows([]any{"GOOGLE_STANDARD_SQL"})
			case strings.HasPrefix(sql, "SELECT TABLE_SCHEMA, TABLE_NAME"):
				return rows([]any{"", "notes", "BASE TABLE", nil}, []any{"", "recent", "VIEW", nil})
			case sql == read && body["queryMode"] == "PLAN":
				return response(200, obj{"metadata": metadata, "stats": stats})
			case text(body, "params", "name") != "notes" || at(body, "params", "schema") != "":
				t.Fatal("table name or schema not bound", body)
			case strings.HasPrefix(sql, "SELECT TABLE_TYPE, PARENT_TABLE_NAME"):
				return rows([]any{"BASE TABLE", nil, nil})
			case strings.HasPrefix(sql, "SELECT COLUMN_NAME, SPANNER_TYPE"):
				return rows([]any{"id", "INT64", "NO", nil, nil}, []any{"body", "STRING(100)", "YES", nil, nil})
			case strings.HasPrefix(sql, "SELECT i.INDEX_NAME"):
				return rows([]any{"PRIMARY_KEY", "PRIMARY_KEY", true, false, "id", "1", "ASC"}, []any{"by_body", "INDEX", false, false, "body", "1", "DESC"})
			}
		}
		t.Fatal("unexpected Spanner request", r.URL, body)
		return nil
	})
	if v := f.json("list_tables", nil); len(array(v["tables"])) != 2 || text(array(v["tables"])[1], "kind") != "view" || v["dialect"] != "GoogleSQL" {
		t.Fatal(v)
	}
	table := f.json("describe_table", obj{"table": "notes"})
	if cols := array(table["columns"]); len(cols) != 2 || at(cols[1], "nullable") != true || string(raw(table["primaryKey"])) != `["id"]` || len(array(table["ddl"])) != 1 || len(array(table["indexes"])) != 1 {
		t.Fatal(table)
	}
	for _, mode := range []string{"plan", "profile"} {
		plan := f.json("explain", obj{"sql": read, "mode": mode})
		if scans := array(plan["scans"]); len(scans) != 1 || text(scans[0], "target") != "notes" || at(scans[0], "fullScan") != true || plan["mode"] != mode {
			t.Fatal(plan)
		}
		if mode == "profile" && (plan["rowsReturned"] != float64(2) || plan["readTimestamp"] != ts || at(plan, "stats", "rows_scanned") != "2") {
			t.Fatal(plan)
		}
	}
	f.reject("execute", obj{"sql": ddl})
	if v := f.json("execute", obj{"sql": ddl}); v["applied"] != true || ddlOps != 1 {
		t.Fatal(v)
	}
	params := []obj{{"name": "id", "type": "INT64", "value": 7}}
	if v := f.json("execute", obj{"sql": insert, "parameters": params}); v["committed"] != true || v["rowsAffected"] != float64(1) || v["mutations"] != float64(3) {
		t.Fatal(v)
	}
	batch := obj{"statements": []obj{{"sql": "INSERT INTO notes (id,body) VALUES (2,'two')"}, {"sql": "UPDATE notes SET body='updated' WHERE id=@id", "parameters": params}}}
	f.reject("batch_dml", batch)
	if v := f.json("batch_dml", batch); v["committed"] != true || v["commitTimestamp"] != ts || string(raw(v["rowsAffected"])) != "[1,2]" {
		t.Fatal(v)
	}
	if sessions != 6 || deleted != sessions || begun != 2 || commits != begun {
		t.Fatal(sessions, deleted, begun, commits)
	}
}
