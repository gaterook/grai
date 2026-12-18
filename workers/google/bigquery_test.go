package google

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

func TestBigQuery(t *testing.T) {
	cfg := obj{"project": "sample-project", "datasets": []string{"sales*"}, "location": "US", "advanced": obj{"maxMbBilled": 10}}
	var canceled bool
	queries := 0
	fields := obj{"fields": []obj{{"name": "id", "type": "INTEGER"}}}
	job := obj{"projectId": "sample-project", "jobId": "job-1", "location": "US"}
	page := func(i string) obj {
		return obj{"schema": fields, "jobReference": job, "jobComplete": true, "totalRows": "2", "rows": []obj{{"f": []obj{{"v": i}}}}}
	}
	f := setup(t, "bigquery", cfg, func(r *http.Request) *http.Response {
		if r.URL.Host != "bigquery.googleapis.com" {
			t.Fatal(r.URL)
		}
		path := strings.TrimPrefix(r.URL.Path, "/bigquery/v2/projects/sample-project/")
		var p obj
		if r.Body != nil {
			data, _ := io.ReadAll(r.Body)
			_ = decode(data, &p)
		}
		switch path {
		case "datasets":
			return response(200, obj{"datasets": []obj{{"datasetReference": obj{"datasetId": "sales"}, "location": "US"}, {"datasetReference": obj{"datasetId": "hidden"}}}, "nextPageToken": "p"})
		case "datasets/sales/tables":
			return response(200, obj{"tables": []obj{{"tableReference": obj{"tableId": "orders"}}}})
		case "datasets/sales/models":
			return response(200, obj{"models": []obj{{"modelReference": obj{"modelId": "model"}, "modelType": "LINEAR_REGRESSION"}}})
		case "datasets/sales/routines":
			return response(200, obj{"routines": []obj{{"routineReference": obj{"routineId": "fn"}, "routineType": "FUNCTION"}}})
		case "datasets/sales/tables/orders":
			return response(200, obj{"type": "TABLE", "schema": fields, "numRows": "2"})
		case "datasets/sales/tables/orders/data":
			if r.URL.Query().Get("selectedFields") != "id" {
				t.Error("selectedFields")
			}
			o := page("1")
			o["pageToken"] = "more"
			return response(200, o)
		case "jobs":
			sql := text(p, "configuration", "query", "query")
			if at(p, "configuration", "dryRun") != true || sql == "" {
				t.Fatal("expected a dry run")
			}
			kind := "SELECT"
			if strings.HasPrefix(sql, "INSERT") {
				kind = "INSERT"
			}
			ref := obj{"projectId": "sample-project", "datasetId": "sales", "tableId": "orders"}
			n := "512"
			switch sql {
			case "SELECT hidden":
				ref["datasetId"] = "private"
			case "SELECT costly":
				n = "10485761"
			case "SELECT mutating":
				kind = "UPDATE"
			}
			return response(200, obj{"statistics": obj{"query": obj{"referencedTables": []obj{ref}, "totalBytesProcessed": n, "statementType": kind, "schema": fields}}})
		case "queries":
			queries++
			if p["maximumBytesBilled"] != "10485760" || p["useLegacySql"] != false {
				t.Error("billing cap")
			}
			if strings.HasPrefix(str(p["query"]), "INSERT") {
				if str(p["requestId"]) == "" {
					t.Error("idempotency token")
				}
				return response(200, obj{"jobReference": job, "jobComplete": true, "numDmlAffectedRows": "1"})
			}
			if len(array(p["queryParameters"])) != 1 {
				t.Error("missing parameters")
			}
			return response(200, page("1"))
		case "queries/job-1":
			if r.URL.Query().Get("startIndex") != "1" {
				t.Error("offset")
			}
			return response(200, page("9007199254740993"))
		case "jobs/job-1":
			return response(200, obj{"jobReference": job, "status": obj{"state": "RUNNING"}, "statistics": obj{"query": obj{"totalBytesBilled": "24"}}})
		case "jobs/job-1/cancel":
			canceled = true
			return response(200, obj{})
		}
		t.Fatalf("unexpected endpoint %s", path)
		return nil
	})
	f.check()
	if fields := f.d.Suggest(f.ctx, f.s, gpp.SuggestParams{Connection: f.c, Scope: gpp.SuggestScopeService}).Fields; len(fields) != 3 {
		t.Fatal(fields)
	}
	if out := f.json("list_datasets", nil); len(array(out["datasets"])) != 1 || out["nextCursor"] == nil {
		t.Fatal(out)
	}
	for _, k := range []string{"tables", "models", "routines"} {
		if len(array(f.json("list_"+k, obj{"dataset": "sales"})[k])) != 1 {
			t.Fatal(k)
		}
	}
	if out := f.json("describe_table", obj{"table": "sales.orders"}); len(array(out["columns"])) != 1 {
		t.Fatal(out)
	}
	if p := f.run("preview_rows", obj{"table": "sales.orders", "fields": []string{"id"}}); len(p.Table.Rows) != 1 || p.Table.NextCursor == "" {
		t.Fatal(p)
	}
	if out := f.json("dry_run", obj{"sql": "SELECT costly"}); out["withinLimit"] != false {
		t.Fatal(out)
	}
	args := obj{"sql": "SELECT @id AS id", "parameters": []obj{{"name": "id", "type": "INT64", "value": 1}}, "limit": 1}
	first := f.run("query", args).Table
	args["cursor"] = first.NextCursor
	f.owner = "bob"
	f.reject("query", args)
	f.owner = "alice"
	next := f.run("query", args).Table
	if array(next.Rows[0])[0] != "9007199254740993" || queries != 1 {
		t.Fatal("resubmitted cursor")
	}
	if out := f.json("execute", obj{"sql": "INSERT INTO sales.orders VALUES (1)"}); out["rowsAffected"] != float64(1) {
		t.Fatal(out)
	}
	jobs := array(f.json("job_history", nil)["jobs"])
	if len(jobs) != 2 {
		t.Fatal(jobs)
	}
	handle := obj{"handle": at(jobs[0], "handle")}
	f.owner = "bob"
	f.reject("job_status", handle)
	f.owner = "alice"
	if out := f.json("job_status", handle); out["state"] != "RUNNING" || out["bytesBilled"] != float64(24) {
		t.Fatal(out)
	}
	f.run("job_cancel", handle)
	if !canceled {
		t.Error("missing cancellation")
	}
	for _, sql := range []string{"SELECT costly", "SELECT hidden", "SELECT mutating", "SELECT * FROM EXTERNAL_QUERY('a','b')", "SELECT * FROM region-us.INFORMATION_SCHEMA.JOBS", "SELECT 1; DELETE FROM t", "SELECT AI.GENERATE('x')"} {
		f.reject("query", obj{"sql": sql})
	}
	f.reject("preview_rows", obj{"table": "private.orders"})
	if queries != 2 {
		t.Fatal("unexpected submitted query")
	}
}
