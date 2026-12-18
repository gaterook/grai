package warehouses

import (
	"github.com/gaterook/grai/internal/gpp"
	"strings"
	"testing"
)

func TestAthena(t *testing.T) {
	running, stopped, foreign, writes := false, false, false, 0
	var changeToken string
	f := awsFixture(t, "athena", "athena", "AmazonAthena", obj{"database": "app", "databases": []string{"app"}}, func(op string, m obj) obj {
		switch op {
		case "GetWorkGroup":
			return obj{"WorkGroup": obj{"Name": "primary", "State": "ENABLED", "Configuration": obj{"BytesScannedCutoffPerQuery": 1024, "EngineVersion": obj{"EffectiveEngineVersion": "3"}}}}
		case "ListWorkGroups":
			return obj{"WorkGroups": []obj{{"Name": "primary"}}}
		case "ListDataCatalogs":
			return obj{"DataCatalogsSummary": []obj{{"CatalogName": defaultCatalog, "Type": "GLUE"}, {"CatalogName": "foreign"}}}
		case "ListDatabases":
			return obj{"DatabaseList": []obj{{"Name": "app"}, {"Name": "private"}}}
		case "ListTableMetadata":
			return obj{"TableMetadataList": []obj{{"Name": "events", "TableType": "EXTERNAL_TABLE"}}}
		case "GetTableMetadata":
			return obj{"TableMetadata": obj{"Name": "events", "Columns": []obj{{"Name": "id", "Type": "int"}}, "PartitionKeys": []obj{{"Name": "dt", "Type": "date"}}}}
		case "StartQueryExecution":
			sql := str(m["QueryString"])
			id := "select"
			if strings.HasPrefix(sql, "EXPLAIN (TYPE IO") {
				id = "plan"
			} else if strings.HasPrefix(sql, "INSERT") {
				writes++
				id = "change"
				if changeToken != "" && changeToken != get(m, "ClientRequestToken") {
					t.Fatal("unstable approval request token")
				}
				changeToken = get(m, "ClientRequestToken")
			}
			if m["WorkGroup"] != "primary" || object(m["QueryExecutionContext"])["Database"] != "app" {
				t.Fatal(m)
			}
			return obj{"QueryExecutionId": id}
		case "GetQueryExecution":
			state := "SUCCEEDED"
			if running {
				state = "RUNNING"
			}
			return obj{"QueryExecution": obj{"QueryExecutionId": m["QueryExecutionId"], "WorkGroup": "primary", "Status": obj{"State": state}, "StatementType": "DML", "Statistics": obj{"DataScannedInBytes": 100}}}
		case "StopQueryExecution":
			stopped = true
			return obj{}
		case "GetQueryResults":
			value := "1"
			header := "id"
			kind := "bigint"
			if m["QueryExecutionId"] == "plan" {
				db := "app"
				if foreign {
					db = "forbidden"
				}
				value = `{"inputTableColumnInfos":[{"table":{"catalog":"AwsDataCatalog","schemaTable":{"schema":"` + db + `","table":"events"}}}]}`
				header = "Query Plan"
				kind = "varchar"
			}
			if m["QueryExecutionId"] == "change" {
				return obj{"UpdateCount": 3}
			}
			rows := []obj{{"Data": []obj{{"VarCharValue": header}}}, {"Data": []obj{{"VarCharValue": value}}}}
			if m["QueryExecutionId"] != "plan" {
				rows = append(rows, obj{"Data": []obj{{"VarCharValue": "9007199254740992"}}})
			}
			return obj{"ResultSet": obj{"ResultSetMetadata": obj{"ColumnInfo": []obj{{"Name": header, "Type": kind}}}, "Rows": rows}}
		default:
			t.Fatal(op)
			return nil
		}
	})
	if len(f.d.Tools) != 9 {
		t.Fatal(f.d.Tools)
	}
	for _, key := range []string{"catalogs", "databases", "tables"} {
		if n := len(array(f.json("list_"+key, nil)[key])); n != 1 {
			t.Fatal(key, n)
		}
	}
	if len(array(f.json("describe_table", obj{"table": "app.events"})["partitionKeys"])) != 1 {
		t.Fatal("missing partition fields")
	}
	f.check()
	if got := f.d.Suggest(f.ctx, f.s, gpp.SuggestParams{Connection: f.c, Scope: gpp.SuggestScopeService}); len(got.Fields["/workgroup"].Options) != 1 {
		t.Fatal(got)
	}
	args := obj{"sql": "SELECT id FROM app.events", "limit": 1}
	res := f.run("query", args)
	if res.Table == nil || len(res.Table.Rows) != 1 || res.Table.NextCursor == "" || array(res.Table.Rows[0])[0] != int64(1) {
		t.Fatal(res.Table)
	}
	args["cursor"] = res.Table.NextCursor
	next := f.run("query", args)
	if array(next.Table.Rows[0])[0] != "9007199254740992" || next.Table.NextCursor != "" {
		t.Fatal(next.Table)
	}
	args["sql"] = "SELECT 2"
	f.reject("query", args)
	write := obj{"sql": "INSERT INTO app.events (id) SELECT 3"}
	f.reject("execute", write)
	for range 2 {
		if got := f.json("execute", write); got["committed"] != true || got["rowsAffected"] != float64(3) {
			t.Fatal(got)
		}
	}
	approved := f.approve(f.params("execute", write))
	approved.Arguments = raw(obj{"sql": "DELETE FROM app.events"})
	if _, e := f.d.Execute(f.ctx, f.s, approved); e == nil {
		t.Fatal("changed approval")
	}
	if writes != 2 || len(changeToken) != 36 {
		t.Fatal(writes)
	}
	foreign = true
	f.reject("query", obj{"sql": "SELECT * FROM app.events"})
	foreign = false
	running = true
	f.jobs()
	if !stopped {
		t.Fatal("missing cancellation")
	}
	for _, q := range []string{"SELECT * FROM private.events", "SELECT * FROM system.runtime.queries", "SHOW DATABASES", "SELECT 1;DELETE FROM app.events", "SELECT * FROM TABLE(query('read'))", "EXPLAIN ANALYZE SELECT 1"} {
		p := f.params("query", obj{"sql": q})
		if c := f.d.Classify(gpp.ClassifyParams{Connection: f.c, Call: gpp.ToolCall{Tool: p.Tool, Arguments: p.Arguments}}); c.Kind != gpp.ClassificationDeny {
			t.Fatal(q)
		}
	}
	for _, q := range []string{"CREATE EXTERNAL TABLE app.events (id int) STORED AS PARQUET LOCATION 's3://bucket/data/'", "MSCK REPAIR TABLE app.events", "OPTIMIZE app.events REWRITE DATA USING BIN_PACK", "VACUUM app.events"} {
		c, e := openAthena(f.c)
		if e != nil {
			t.Fatal(e)
		}
		if err := c.validate(&request{op: "execute", args: obj{"sql": q}}); err != nil {
			t.Fatal(q, err)
		}
	}
	f.reject("list_tables", obj{"catalog": "other", "database": "app"})
}
