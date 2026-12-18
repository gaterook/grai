package google

import (
	"bytes"
	"context"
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
