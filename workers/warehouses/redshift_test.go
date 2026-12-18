package warehouses

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

func TestRedshift(t *testing.T) {
	const id = "12345678-9012-abcd-0000-abcdef123456"
	var sql, token string
	running, stopped, beginFailed := false, false, false
	f := awsFixture(t, "redshift", "redshift-data", "RedshiftData", obj{"database": "dev", "target": obj{"kind": "cluster", "cluster": "analytics"}}, func(op string, m obj) obj {
		switch op {
		case "ListStatements":
			return obj{}
		case "ListSchemas":
			if m["NextToken"] == "next" {
				return obj{"Schemas": []string{"sales"}}
			}
			return obj{"Schemas": []string{"public"}, "NextToken": "next"}
		case "ListTables":
			return obj{"Tables": []obj{{"schema": m["SchemaPattern"], "name": "events", "type": "VIEW"}, {"schema": "private", "name": "secrets"}}}
		case "DescribeTable":
			return obj{"ColumnList": []obj{{"name": "id", "typeName": "numeric", "precision": 20, "scale": 2, "nullable": 0}}}
		case "BatchExecuteStatement":
			a := array(m["Sqls"])
			sql = str(a[2])
			if len(a) != 4 || !strings.HasPrefix(str(a[0]), "SET statement_timeout") || a[3] != "ROLLBACK" || m["Database"] != "dev" || m["ClusterIdentifier"] != "analytics" {
				t.Fatal(m)
			}
			if strings.HasPrefix(sql, "EXPLAIN UPDATE") {
				if a[1] != "BEGIN" {
					t.Fatal(a)
				}
			} else if a[1] != "BEGIN READ ONLY" {
				t.Fatal(a)
			}
			if strings.Contains(sql, ":id") && object(array(m["Parameters"])[0])["value"] != "42" {
				t.Fatal(m)
			}
			return obj{"Id": id}
		case "ExecuteStatement":
			if len(get(m, "ClientToken")) != 36 || token != "" && m["ClientToken"] != token || !strings.HasPrefix(get(m, "Sql"), "UPDATE") {
				t.Fatal(m)
			}
			token = get(m, "ClientToken")
			return obj{"Id": id}
		case "DescribeStatement":
			state := "FINISHED"
			if running {
				state = "STARTED"
			}
			begin := "FINISHED"
			if beginFailed {
				begin = "FAILED"
			}
			return obj{"Status": state, "Id": id, "ClusterIdentifier": "analytics", "Database": "dev", "ResultRows": 3, "SubStatements": []obj{{}, {"Status": begin}, {"Id": id + ":3", "Status": "FINISHED", "ResultRows": 2}, {}}}
		case "GetStatementResult":
			if m["Id"] != id+":3" {
				t.Fatal(m)
			}
			if strings.HasPrefix(sql, "SELECT current_user") {
				return obj{"Records": [][]obj{{{"stringValue": "alice"}, {"booleanValue": false}, {"stringValue": "Redshift 1.0.1"}}}}
			}
			if strings.HasPrefix(sql, "EXPLAIN") {
				return obj{"Records": [][]obj{{{"stringValue": "Seq Scan rows=55"}}}}
			}
			return obj{"ColumnMetadata": []obj{{"label": "id", "typeName": "int8"}, {"name": "cell", "typeName": "super"}}, "Records": [][]obj{{{"longValue": 42}, {"stringValue": `{"n":9007199254740992}`}}, {{"longValue": 9007199254740992}, {"isNull": true}}}, "TotalNumRows": 2}
		case "CancelStatement":
			stopped = true
			return obj{"Status": true}
		case "ListDatabases":
			return obj{"Databases": []string{"dev"}}
		default:
			t.Fatal(op)
			return nil
		}
	})
	if len(f.d.Tools) != 8 {
		t.Fatal(f.d.Tools)
	}
	f.check()
	s := f.s
	s.Do = func(q *http.Request) (*http.Response, error) {
		var body string
		switch q.URL.Host {
		case "redshift.eu-west-1.amazonaws.com":
			body = "<Response><DescribeClustersResult><Clusters><Cluster><ClusterIdentifier>analytics</ClusterIdentifier><DBName>dev</DBName></Cluster></Clusters></DescribeClustersResult></Response>"
		case "redshift-serverless.eu-west-1.amazonaws.com":
			body = `{"workgroups":[{"workgroupName":"demo"}]}`
		default:
			return f.s.Do(q)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	}
	suggestions := f.d.Suggest(f.ctx, s, gpp.SuggestParams{Connection: f.c, Scope: gpp.SuggestScopeService})
	if len(suggestions.Fields) != 3 {
		t.Fatal(suggestions)
	}
	cur := f.json("list_schemas", nil)["nextCursor"]
	if array(f.json("list_schemas", obj{"cursor": cur})["schemas"])[0] != "sales" {
		t.Fatal(cur)
	}
	f.reject("list_schemas", obj{"cursor": cur, "pattern": "other"})
	if tables := array(f.json("list_tables", obj{"schema": "PUBLIC"})["tables"]); len(tables) != 1 || object(tables[0])["kind"] != "view" {
		t.Fatal(tables)
	}
	if cols := array(f.json("describe_table", obj{"table": "events"})["columns"]); object(cols[0])["type"] != "numeric(20,2)" {
		t.Fatal(cols)
	}
	args := obj{"sql": "SELECT :id::int8, ':no' FROM events", "parameters": []obj{{"name": "id", "value": 42}}, "limit": 1}
	page := f.run("query", args)
	if page.Table == nil || page.Table.NextCursor == "" || object(array(page.Table.Rows[0])[1])["n"] != "9007199254740992" {
		t.Fatal(page.Table)
	}
	args["cursor"] = page.Table.NextCursor
	if next := f.run("query", args); array(next.Table.Rows[0])[0] != "9007199254740992" || next.Table.NextCursor != "" {
		t.Fatal(next.Table)
	}
	beginFailed = true
	f.reject("query", obj{"sql": "SELECT 1"})
	beginFailed = false
	for _, q := range []string{"SELECT 'a\\b'", "SELECT :x", "SELECT * FROM pg_catalog.\"stl_query\"", "SELECT pg_cancel_backend(5)", "SELECT x INTO t FROM other", "WITH t AS (DELETE FROM x) SELECT * FROM t", "SELECT 1; DELETE FROM x", "EXPLAIN ANALYZE SELECT 1"} {
		f.reject("query", obj{"sql": q})
	}
	for _, q := range []string{"CREATE USER x", "DROP DATABASE other", "ALTER TABLE t OWNER TO me", "COPY x FROM 's3://bucket/'", "UNLOAD('SELECT 1')", "CALL kill()"} {
		p := f.params("execute", obj{"sql": q})
		if got := f.d.Classify(gpp.ClassifyParams{Connection: f.c, Call: gpp.ToolCall{Tool: p.Tool, Arguments: p.Arguments}}); got.Kind != gpp.ClassificationDeny {
			t.Fatal(q, got)
		}
	}
	change := obj{"sql": "UPDATE events SET id=42"}
	f.reject("execute", change)
	for range 2 {
		if n := f.json("execute", change)["rowsAffected"]; n != float64(3) {
			t.Fatal(n)
		}
	}
	running = true
	f.jobs()
	if !stopped {
		t.Fatal("missing cancel")
	}
}
