package warehouses

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

func trinoSettings(address string) obj {
	return obj{"url": address, "catalog": "tpch", "schema": "tiny", "catalogs": []string{"tp*", "memory"}, "auth": obj{"user": "grai", "mode": "none"}}
}
func TestTrinoDocker(t *testing.T) {
	addr := os.Getenv("GRAI_TRINO_TEST_URL")
	if addr == "" {
		t.Skip("set GRAI_TRINO_TEST_URL to a disposable Trino with tpch and memory")
	}
	f := setup(t, "trino", trinoSettings(addr))
	f.check()
	if len(array(f.json("list_catalogs", nil)["catalogs"])) == 0 {
		t.Fatal("no catalogs")
	}
	if len(array(f.json("list_schemas", nil)["schemas"])) == 0 {
		t.Fatal("no schemas")
	}
	if len(array(f.json("list_tables", obj{"like": "nat%"})["tables"])) == 0 {
		t.Fatal("no tables")
	}
	if len(array(f.json("describe_table", obj{"table": "nation"})["columns"])) == 0 {
		t.Fatal("no columns")
	}
	res := f.run("query", obj{"sql": "SELECT nationkey,name FROM tpch.tiny.nation ORDER BY nationkey", "limit": 2})
	if !res.Truncated || len(res.Table.Rows) != 2 {
		t.Fatalf("rows: %+v", res)
	}
	history := array(f.json("job_history", nil)["jobs"])
	if len(history) == 0 {
		t.Fatal("missing job")
	}
	f.json("job_status", obj{"handle": object(history[0])["handle"]})
	f.run("execute", obj{"sql": "CREATE TABLE memory.default.grai_warehouse_test (k bigint)"})
	defer f.run("execute", obj{"sql": "DROP TABLE memory.default.grai_warehouse_test"})
	f.run("execute", obj{"sql": "INSERT INTO memory.default.grai_warehouse_test VALUES (42)"})
	if len(f.run("query", obj{"sql": "SELECT * FROM memory.default.grai_warehouse_test"}).Table.Rows) != 1 {
		t.Fatal("write did not persist")
	}
}
func TestTrinoProtocol(t *testing.T) {
	var server *httptest.Server
	var cancelled, stopped atomic.Bool
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		write := func(v obj) { _ = json.NewEncoder(w).Encode(v) }
		if r.URL.Path == "/v1/info" {
			write(obj{"nodeVersion": obj{"version": "0.280"}})
			return
		}
		if h := r.Header; h.Get("X-Presto-User") != "grai" || h.Get("X-Presto-Catalog") != "tpch" || h.Get("X-Presto-Source") != "gaterook" || !strings.HasPrefix(h.Get("Authorization"), "Basic ") {
			t.Error("missing Presto headers")
		}
		if r.Method == "DELETE" {
			stopped.Store(true)
			w.WriteHeader(204)
			return
		}
		page := obj{"id": "20250101_0000_query"}
		body, _ := io.ReadAll(r.Body)
		sql := string(body)
		switch {
		case r.Method == "GET":
			page["data"] = [][]any{{1}, {2}}
			page["nextUri"] = server.URL + "/v1/statement/done"
		case strings.HasPrefix(sql, "EXPLAIN"):
			plan := obj{"inputTableColumnInfos": []any{}}
			if strings.Contains(sql, "unsafe") {
				plan["outputTable"] = obj{}
			}
			if strings.Contains(sql, "hidden") {
				plan["inputTableColumnInfos"] = []obj{{"table": obj{"catalog": "blocked", "schemaTable": obj{"schema": "x", "table": "a"}}}}
			}
			page["data"] = [][]string{{string(raw(plan))}}
		case strings.HasPrefix(sql, "SELECT current_user"):
			page["data"] = [][]string{{"grai"}}
		case strings.HasPrefix(sql, "SHOW CATALOGS"):
			page["data"] = [][]string{{"tpch"}, {"blocked"}}
		case strings.HasPrefix(sql, "SHOW SCHEMAS"):
			page["data"] = [][]string{{"tiny"}}
		case strings.HasPrefix(sql, "SELECT table_name, table_type"):
			if !strings.Contains(sql, `FROM "tpch".information_schema.tables WHERE table_schema = 'tiny' AND table_name LIKE 'nat%'`) {
				t.Error("incorrect table location or filter", sql)
			}
			page["data"] = [][]string{{"nation", "BASE TABLE"}, {"nation_summary", "VIEW"}}
		case sql == `DESCRIBE "tpch"."tiny"."nation"`:
			page["data"] = [][]string{{"nationkey", "bigint", "", "Primary key"}, {"name", "varchar(25)", "", ""}}
		case strings.HasPrefix(sql, "SELECT comment FROM system.metadata.table_comments"):
			if !strings.Contains(sql, "catalog_name = 'tpch' AND schema_name = 'tiny' AND table_name = 'nation'") {
				t.Error(sql)
			}
			page["data"] = [][]string{{"Nation list"}}
		case strings.HasPrefix(sql, "SELECT state"):
			page["data"] = [][]string{{"RUNNING"}}
		case strings.HasPrefix(sql, "CALL system.runtime.kill_query"):
			cancelled.Store(true)
		case strings.HasPrefix(sql, "INSERT"):
			page["updateCount"] = 1
		case strings.Contains(sql, "bad_next"):
			page["nextUri"] = "https://unexpected.invalid/v1/statement/x"
		default:
			page["columns"] = []obj{{"name": "i", "type": "bigint"}}
			page["nextUri"] = server.URL + "/v1/statement/1"
		}
		write(page)
	}))
	defer server.Close()
	c := trinoSettings(server.URL)
	c["engine"] = "presto"
	object(c["auth"])["mode"] = "basic"
	f := setup(t, "trino", c)
	f.check()
	if opts := f.d.Suggest(f.ctx, f.s, gpp.SuggestParams{Connection: f.c, Scope: gpp.SuggestScopeService}); len(opts.Fields["/catalog"].Options) != 1 {
		t.Fatal(opts)
	}
	if n := len(array(f.json("list_catalogs", nil)["catalogs"])); n != 1 {
		t.Fatal(n)
	}
	if schemas := f.json("list_schemas", nil); schemas["catalog"] != "tpch" || len(array(schemas["schemas"])) != 1 || array(schemas["schemas"])[0] != "tiny" {
		t.Fatal(schemas)
	}
	if tables := array(f.json("list_tables", obj{"like": "nat%"})["tables"]); len(tables) != 2 || object(tables[0])["kind"] != "table" || object(tables[1])["kind"] != "view" {
		t.Fatal(tables)
	}
	table := f.json("describe_table", obj{"table": "nation"})
	if cols := array(table["columns"]); table["table"] != "tpch.tiny.nation" || table["comment"] != "Nation list" || len(cols) != 2 || object(cols[0])["comment"] != "Primary key" || object(cols[1])["type"] != "varchar(25)" {
		t.Fatal(table)
	}
	res := f.run("query", obj{"sql": "SELECT 1", "limit": 1})
	if !res.Truncated || len(res.Table.Rows) != 1 || !stopped.Load() {
		t.Fatal(res)
	}
	if r := f.json("execute", obj{"sql": "INSERT INTO t VALUES(1)"}); r["committed"] != true {
		t.Fatal(r)
	}
	f.jobs()
	if !cancelled.Load() {
		t.Fatal("cancel not delivered")
	}
	p := f.approve(f.params("execute", obj{"sql": "DELETE FROM t WHERE k=1"}))
	p.Arguments = raw(obj{"sql": "DELETE FROM t"})
	if _, e := f.d.Execute(f.ctx, f.s, p); e == nil {
		t.Fatal("accepted altered SQL")
	}
	for _, s := range []string{"SELECT unsafe", "SELECT hidden", "SELECT bad_next", "SELECT 1; DROP TABLE x", "SELECT * FROM system.runtime.queries", "SELECT * FROM table(foo.system.query('sql'))", "WITH a AS (SELECT 1) DELETE FROM t", "SELECT * FROM outside.a.t", "CALL system.runtime.kill_query('id')", "EXPLAIN ANALYZE DELETE FROM t", "SHOW CATALOGS"} {
		f.reject("query", obj{"sql": s})
	}
}
