package warehouses

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

func (f *fixture) cursors() {
	sealed := map[string]json.RawMessage{}
	f.s.Seal = func(_ context.Context, purpose string, data json.RawMessage, ttl int64) (string, error) {
		if ttl <= 0 || strings.Contains(purpose, "_") {
			return "", invalidCursor
		}
		sealed[purpose] = data
		return "sealed-" + purpose, nil
	}
	f.s.Open = func(_ context.Context, purpose, handle string) (json.RawMessage, error) {
		if handle != "sealed-"+purpose {
			return nil, invalidCursor
		}
		return sealed[purpose], nil
	}
}
func TestDatabricks(t *testing.T) {
	var canceled, stopped, started atomic.Bool
	var reads atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		write := func(v obj) { _ = json.NewEncoder(w).Encode(v) }
		data, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/oidc/v1/token" {
			u, p, _ := r.BasicAuth()
			if u != "user" || p != "test-secret" || string(data) != "grant_type=client_credentials&scope=all-apis" {
				t.Error("invalid OAuth exchange")
			}
			write(obj{"access_token": "access"})
			return
		}
		if auth := r.Header.Get("Authorization"); auth != "Bearer access" && auth != "Bearer test-secret" {
			t.Error("missing bearer credentials")
		}
		switch r.URL.Path {
		case "/api/2.0/preview/scim/v2/Me":
			write(obj{"userName": "agent"})
		case warehouseAPI:
			write(obj{"warehouses": []obj{{"id": "wh-1", "name": "Example", "state": "RUNNING"}}})
		case warehouseAPI + "/wh-1":
			state := "RUNNING"
			if stopped.Load() {
				state = "STOPPED"
			}
			write(obj{"name": "Example", "id": "wh-1", "state": state})
		case warehouseAPI + "/wh-1/stop":
			stopped.Store(true)
			write(obj{})
		case warehouseAPI + "/wh-1/start":
			started.Store(true)
			write(obj{})
		case unityAPI + "catalogs":
			if r.URL.Query().Get("page_token") == "continue" {
				write(obj{"catalogs": []obj{{"name": "main_two"}}})
				return
			}
			write(obj{"catalogs": []obj{{"name": "main"}, {"name": "denied"}}, "next_page_token": "continue"})
		case unityAPI + "schemas":
			write(obj{"schemas": []obj{{"name": "sales"}, {"name": "other"}}})
		case unityAPI + "tables":
			write(obj{"tables": []obj{{"name": "example", "table_type": "MANAGED"}}})
		case unityAPI + "tables/main.sales.example":
			write(obj{"columns": []obj{{"name": "id", "type_name": "LONG", "partition_index": 0}}})
		case statementAPI:
			var p obj
			if decode(data, &p) != nil || p["warehouse_id"] != "wh-1" || p["format"] != "JSON_ARRAY" || p["disposition"] != "INLINE" {
				t.Error("invalid request")
			}
			if strings.HasPrefix(str(p["statement"]), "INSERT") {
				write(obj{"statement_id": "write", "status": obj{"state": "SUCCEEDED"}, "manifest": obj{"schema": obj{"columns": []obj{{"name": "num_affected_rows"}}}}, "result": obj{"data_array": [][]string{{"1"}}}})
				return
			}
			if strings.Contains(str(p["statement"]), ":key") {
				reads.Add(1)
				a := array(p["parameters"])
				if len(a) != 1 || object(a[0])["type"] != "BIGINT" || object(a[0])["value"] != "1" {
					t.Error(a)
				}
			}
			write(obj{"statement_id": "read", "status": obj{"state": "PENDING"}})
		case statementAPI + "/read":
			write(obj{"statement_id": "read", "status": obj{"state": "SUCCEEDED"}, "manifest": obj{"schema": obj{"columns": []obj{{"name": "id", "type_name": "LONG"}}}, "total_row_count": 2}, "result": obj{"data_array": [][]string{{"1"}}, "next_chunk_index": 1, "next_chunk_internal_link": "https://unexpected.invalid"}})
		case statementAPI + "/read/result/chunks/1":
			write(obj{"chunk_index": 1, "data_array": [][]string{{"9007199254740993"}}})
		case statementAPI + "/write":
			write(obj{"statement_id": "write", "status": obj{"state": "RUNNING"}})
		case statementAPI + "/write/cancel":
			canceled.Store(true)
			write(obj{})
		default:
			t.Errorf("unexpected endpoint %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	config := obj{"host": server.URL, "auth": obj{"method": "oauth", "clientId": "user"}, "warehouseId": "wh-1", "catalog": "main", "schema": "sales", "catalogs": []string{"main*"}, "schemas": []string{"main.sales"}}
	f := setup(t, "databricks", config)
	f.s.Do = server.Client().Do
	f.cursors()
	f.check()
	if len(f.d.Suggest(f.ctx, f.s, gpp.SuggestParams{Connection: f.c, Scope: gpp.SuggestScopeService}).Fields) != 5 {
		t.Fatal("suggestions")
	}
	catalogs := f.json("list_catalogs", nil)
	if len(array(catalogs["catalogs"])) != 1 || str(catalogs["nextCursor"]) == "" {
		t.Fatal(catalogs)
	}
	next := f.json("list_catalogs", obj{"cursor": catalogs["nextCursor"]})
	if object(array(next["catalogs"])[0])["catalog"] != "main_two" {
		t.Fatal(next)
	}
	for _, key := range []string{"schemas", "tables"} {
		if len(array(f.json("list_"+key, nil)[key])) != 1 {
			t.Fatal(key)
		}
	}
	if len(array(f.json("describe_table", obj{"table": "example"})["partitionedBy"])) != 1 {
		t.Fatal("partition")
	}
	args := obj{"sql": "SELECT id FROM main.sales.example WHERE id=:key", "parameters": []obj{{"name": "key", "value": 1}}, "limit": 1}
	page := f.run("query", args).Table
	if page.NextCursor == "" || len(page.Rows) != 1 {
		t.Fatal(page)
	}
	args["cursor"] = page.NextCursor
	page = f.run("query", args).Table
	if page.NextCursor != "" || array(page.Rows[0])[0] != "9007199254740993" || reads.Load() != 1 {
		t.Fatal("pagination resubmitted SQL")
	}
	args["sql"] = "SELECT :key"
	f.reject("query", args)
	if f.json("execute", obj{"sql": "INSERT INTO main.sales.example VALUES(1)"})["rowsAffected"] != float64(1) {
		t.Fatal("affected count")
	}
	f.jobs()
	config["auth"] = obj{"method": "token"}
	f.c.Config = raw(config)
	f.run("warehouse_action", obj{"action": "stop"})
	f.run("warehouse_action", obj{"action": "start"})
	if !stopped.Load() || !started.Load() || !canceled.Load() {
		t.Fatal("missing approved actions")
	}
	// A raw literal has no escapes, a "--" comment goes on after a backslash at the end
	// of a line, a hint's contents are SQL and ${…} can become configuration values.
	f.readsSeeAllSQL([]string{
		"WITH a AS (SELECT r'\\' AS c) DELETE FROM main.sales.orders WHERE (true --'\n)",
		"SELECT r'\\' AS a, x.* FROM system.query.history x --'",
		"SELECT r'\\' AS a, secret('scope','key') AS s --'",
		"SELECT r'\\' AS a, secret('scope','key') AS s",
		"SELECT R\"\\\" AS a, http_request('https://example.com') AS s",
		"SELECT 1 AS n -- note \\\n'\n, secret('a','b') AS s -- '",
		"SELECT /*+ REPARTITION(http_request('https://example.com')) */ 1",
		"SELECT /*+ COALESCE(java_method(a, b)) */ x FROM main.sales.t",
		"SELECT '${spark.hadoop.fs.s3a.secret.key}' AS v",
	}, []string{
		"SELECT regexp_extract(x, r'(\\d+)-(\\w+)', 1) AS id FROM main.sales.t -- the order id",
		"SELECT transform(items, i -> i.price * 2) AS doubled FROM main.sales.t /* prices */",
		"SELECT r AS rnk, 'a''b' AS quoted, 'it\\'s' AS escaped FROM main.sales.t",
		"SELECT r'C:\\' AS folder, R\"\\\" AS backslash FROM main.sales.t",
	})
	for _, sql := range []string{"SELECT secret('x','y')", "SELECT * FROM system.query.history", "SELECT * FROM bad.sales.x", "SELECT * FROM main.bad.x", "SELECT * FROM main.sales.t, bad.x.y", "SELECT :missing", "SELECT * FROM identifier('bad.x.y')", "SELECT * FROM read_files('s3://test')", "SELECT 1;DELETE FROM x", "SELECT * FROM parquet." + string(rune(96)) + "dbfs:/private" + string(rune(96))} {
		f.reject("query", obj{"sql": sql})
	}
}

// Databricks accepted the stop request, so a refused answer leaves its outcome
// unknown, as for every approved action a backend does not map itself.
func TestDatabricksUnconfirmedAction(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case warehouseAPI + "/wh-1":
			_, _ = w.Write(raw(obj{"id": "wh-1", "state": "RUNNING"}))
		case warehouseAPI + "/wh-1/stop":
			_, _ = io.WriteString(w, dense("{", 5<<20))
		default:
			t.Errorf("unexpected endpoint %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	f := setup(t, "databricks", obj{"host": server.URL, "auth": obj{"method": "token"}, "warehouseId": "wh-1", "catalog": "main", "schema": "sales"})
	f.s.Do = server.Client().Do
	p := f.approve(f.params("warehouse_action", obj{"action": "stop"}))
	if _, e := f.d.Execute(f.ctx, f.s, p); e != unconfirmed {
		t.Fatalf("refused stop answer: %v", e)
	}
}
func TestDatabricksProfile(t *testing.T) {
	f := setup(t, "databricks", obj{})
	f.s.UserHome = t.TempDir()
	if e := os.WriteFile(filepath.Join(f.s.UserHome, ".databrickscfg"), []byte("[DEFAULT]\nhost=https://example.databricks.com\nwarehouse_id=wh1\ntoken=test-secret\n"), 0600); e != nil {
		t.Fatal(e)
	}
	v := f.d.Suggest(f.ctx, f.s, gpp.SuggestParams{Connection: f.c})
	if len(v.Fields) != 2 || strings.Contains(string(raw(v)), "test-secret") {
		t.Fatal("unsafe profile suggestions")
	}
}
