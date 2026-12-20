package warehouses

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

// dense is a JSON object of about n bytes, starting with head, whose decoded
// form exceeds the decode budget: each {"a":0} models to 56 times its size.
func dense(head string, n int) string {
	return head + `"x":[` + strings.Repeat(`{"a":0},`, n/8) + `{"a":0}]}`
}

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

// The transport inflates a few kilobytes into a page well within the byte cap,
// so only the decode budget stops it.
func TestTrinoRefusesInflatedPage(t *testing.T) {
	page := dense(`{"id":"20250101_0000_query",`, 5<<20)
	var compressed atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.URL.Path == "/v1/info":
			_, _ = w.Write(raw(obj{"nodeVersion": obj{"version": "450"}}))
		case strings.HasPrefix(string(body), "EXPLAIN"):
			_, _ = w.Write(raw(obj{"id": "20250101_0000_query", "data": [][]string{{`{"inputTableColumnInfos":[]}`}}}))
		case strings.Contains(r.Header.Get("Accept-Encoding"), "gzip"):
			compressed.Add(1)
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			_, _ = z.Write([]byte(page))
			_ = z.Close()
		default:
			t.Error("the client did not accept a compressed page")
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	f := setup(t, "trino", trinoSettings(server.URL))
	if _, e := f.d.Execute(f.ctx, f.s, f.params("list_catalogs", nil)); !errors.Is(e, jsonbudget.ErrTooLarge) {
		t.Fatalf("inflated page: %v", e)
	}
	// The coordinator may have run the statement whose answer was refused.
	p := f.approve(f.params("execute", obj{"sql": "INSERT INTO t VALUES(1)"}))
	if _, e := f.d.Execute(f.ctx, f.s, p); e == nil || e.Error() != "The change could not be confirmed. Check the table before retrying." {
		t.Fatalf("refused write answer: %v", e)
	}
	if compressed.Load() != 2 {
		t.Fatalf("compressed pages: %d", compressed.Load())
	}
}

// One budget covers what a statement keeps. The first document is kept whatever
// it costs, and when it alone is over the budget, nothing after it is.
func TestTrinoRowBudget(t *testing.T) {
	row := func(n int) []byte { return []byte("[" + strings.Repeat(`{"a":0},`, n-1) + `{"a":0}]`) }
	half, whole, small := row(320_000), row(640_000), []byte(`[1]`)
	if jsonbudget.Check(half) != nil || !jsonbudget.Refused(jsonbudget.Check(whole)) {
		t.Fatal("half a budget must fit it, and more than a budget must not")
	}
	var k rowBudget
	if !k.keep(half) || k.keep(half) || !k.keep(small) {
		t.Fatal("documents within one budget")
	}
	k = rowBudget{}
	if !k.keep(whole) || k.keep(small) {
		t.Fatal("a first document over the budget")
	}
}

// Each page of this answer is within the budget alone, but its wide rows are
// not together: the result is cut after the first page instead of keeping a
// page's worth of values for every page.
func TestTrinoKeepsOneBudgetOfRows(t *testing.T) {
	// One row of nested objects models to a little more than half of the budget.
	row := "[[" + strings.Repeat(`{"a":{"a":0}},`, 166_000) + `{"a":{"a":0}}]]`
	var twice jsonbudget.Budget
	if twice.Spend([]byte(row)) != nil || twice.Spend([]byte(row)) == nil {
		t.Fatal("the budget must hold the row once, not twice")
	}
	var pages [4][]byte
	var served, deleted atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := 1
		switch {
		case r.Method == "DELETE":
			deleted.Add(1)
			w.WriteHeader(204)
			return
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/v1/statement/q1/"):
			n, _ = strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/v1/statement/q1/"))
		case r.Method != "POST" || r.URL.Path != "/v1/statement":
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(400)
			return
		}
		served.Add(1)
		_, _ = w.Write(pages[n])
	}))
	defer server.Close()
	for n := 1; n <= 3; n++ {
		next := ""
		if n < 3 {
			next = `"nextUri":"` + server.URL + "/v1/statement/q1/" + strconv.Itoa(n+1) + `",`
		}
		pages[n] = []byte(`{"id":"q1",` + next + `"data":[` + row + `]}`)
	}
	if jsonbudget.Check(pages[1]) != nil {
		t.Fatal("one page must be within the budget")
	}
	f := setup(t, "trino", trinoSettings(server.URL))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	res, e := f.d.Execute(f.ctx, f.s, f.params("list_catalogs", nil))
	runtime.ReadMemStats(&after)
	if e != nil || !res.Truncated || res.TruncatedReason != "response_limit" || served.Load() != 2 || deleted.Load() != 1 {
		t.Fatalf("error %v, truncated %v %q, pages %d, cancelled %d", e, res.Truncated, res.TruncatedReason, served.Load(), deleted.Load())
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > 448<<20 {
		t.Fatalf("allocated %d MiB", n>>20)
	}
}

// trinoPages serves the pages of one statement: the POST is page 1, and page n
// is GET /v1/statement/q1/n. next(n) is the nextUri member that leads to page
// n. An EXPLAIN gets an empty IO plan, and at, if set, runs before page n is
// served.
type trinoPages struct {
	server          *httptest.Server
	pages           map[int]string
	served, deleted atomic.Int32
	at              func(n int)
}

func newTrinoPages(t *testing.T) *trinoPages {
	p := &trinoPages{pages: map[int]string{}}
	p.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		n := 1
		switch {
		case r.Method == "DELETE":
			p.deleted.Add(1)
			w.WriteHeader(204)
			return
		case strings.HasPrefix(string(body), "EXPLAIN"):
			_, _ = w.Write(raw(obj{"id": "q0", "data": [][]string{{`{"inputTableColumnInfos":[]}`}}}))
			return
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/v1/statement/q1/"):
			n, _ = strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/v1/statement/q1/"))
		case r.Method != "POST" || r.URL.Path != "/v1/statement":
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(400)
			return
		}
		if p.at != nil {
			p.at(n)
		}
		p.served.Add(1)
		_, _ = io.WriteString(w, p.pages[n])
	}))
	t.Cleanup(p.server.Close)
	return p
}
func (p *trinoPages) next(n int) string {
	return `"nextUri":"` + p.server.URL + "/v1/statement/q1/" + strconv.Itoa(n) + `",`
}

// While a statement reads its next page, it holds the columns and rows it
// keeps, but neither the page before nor a large value from it. A coordinator
// that spreads values over the columns of one page, a row of the next, and the
// update type and stats of a third gets only the columns and the row held. The
// heap is measured when the statement is sent and again when the coordinator
// is asked for the last page, so that only what the statement holds lies
// between the two.
func TestTrinoHoldsNoPageWhileReadingTheNext(t *testing.T) {
	// Each unit models to a sixteenth of the budget.
	unit := func(n int) string { return "[" + strings.Repeat("0,", n*342_500-1) + "0]" }
	held := func(spread bool) int64 {
		p := newTrinoPages(t)
		var heap [5]atomic.Int64
		p.at = func(n int) {
			if n == 1 || n == 4 {
				runtime.GC()
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				heap[n].Store(int64(m.HeapAlloc))
			}
		}
		p.pages[1] = `{"id":"q1",` + p.next(2) + `"data":[]}`
		p.pages[2] = `{"id":"q1",` + p.next(3) + `"data":[[` + unit(1) + `]]}`
		p.pages[3] = `{"id":"q1",` + p.next(4) + `"data":[]}`
		p.pages[4] = `{"id":"q1","data":[]}`
		if spread {
			p.pages[1] = `{"id":"q1",` + p.next(2) + `"columns":` + unit(1) + `}`
			p.pages[3] = `{"id":"q1",` + p.next(4) + `"data":[],"updateType":` + unit(1) + `,"stats":{"processedRows":` + unit(2) + `}}`
		}
		f := setup(t, "trino", trinoSettings(p.server.URL))
		res, e := f.d.Execute(f.ctx, f.s, f.params("list_catalogs", nil))
		if e != nil || res.Truncated || p.served.Load() != 4 {
			t.Fatalf("error %v, truncated %v, pages %d", e, res.Truncated, p.served.Load())
		}
		return heap[4].Load() - heap[1].Load()
	}
	// One row unit alone, then the columns and row units with three units more
	// on the page before the last. The heap can also hold for a moment what an
	// earlier test left, such as the pages of a server whose goroutine has not
	// exited yet, and freeing that between the two readings shrinks the
	// difference. A statement that holds more than it should fails every
	// attempt, so the measurement is repeated before the test fails.
	var one, spread int64
	for range 3 {
		if one, spread = held(false), held(true); one > 0 && spread < 3*one {
			return
		}
	}
	t.Fatalf("held %d MiB for one unit and %d MiB for the spread units", one>>20, spread>>20)
}

// overHalf is a JSON array that the budget prices at a little over half of
// itself. Chains of single-member objects model to the most heap for their
// length, so the array is small to serve.
func overHalf(t *testing.T) string {
	chain := strings.Repeat(`{"":`, 500) + "0" + strings.Repeat("}", 500)
	doc := "[" + strings.Repeat(chain+",", 693) + chain + "]"
	var twice jsonbudget.Budget
	if twice.Spend([]byte(doc)) != nil || twice.Spend([]byte(doc)) == nil {
		t.Fatal("the budget must hold the document once, not twice")
	}
	return doc
}

// The columns are kept until a statement ends, so they share its rows' budget.
// After columns that take more than half of it, a row of more than half is not
// kept, and the statement is cut instead of holding both.
func TestTrinoColumnsShareTheRowBudget(t *testing.T) {
	half := overHalf(t)
	p := newTrinoPages(t)
	p.pages[1] = `{"id":"q1",` + p.next(2) + `"columns":` + half + `}`
	p.pages[2] = `{"id":"q1",` + p.next(3) + `"data":[` + half + `]}`
	p.pages[3] = `{"id":"q1","data":[[1]]}`
	f := setup(t, "trino", trinoSettings(p.server.URL))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	res, e := f.d.Execute(f.ctx, f.s, f.params("list_catalogs", nil))
	runtime.ReadMemStats(&after)
	if e != nil || !res.Truncated || res.TruncatedReason != "response_limit" || p.served.Load() != 2 || p.deleted.Load() != 1 {
		t.Fatalf("error %v, truncated %v %q, pages %d, cancelled %d", e, res.Truncated, res.TruncatedReason, p.served.Load(), p.deleted.Load())
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > 448<<20 {
		t.Fatalf("allocated %d MiB", n>>20)
	}
}

// Trino sends columns with or before its first rows. Columns that arrive only
// after the rows kept share the same budget: when they do not fit beside those
// rows, the statement is cut instead of holding both.
func TestTrinoLateColumnsShareTheRowBudget(t *testing.T) {
	half := overHalf(t)
	p := newTrinoPages(t)
	p.pages[1] = `{"id":"q1",` + p.next(2) + `"data":[` + half + `]}`
	p.pages[2] = `{"id":"q1",` + p.next(3) + `"columns":` + half + `}`
	p.pages[3] = `{"id":"q1","data":[[1]]}`
	f := setup(t, "trino", trinoSettings(p.server.URL))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	res, e := f.d.Execute(f.ctx, f.s, f.params("list_catalogs", nil))
	runtime.ReadMemStats(&after)
	if e != nil || !res.Truncated || res.TruncatedReason != "response_limit" || p.served.Load() != 2 || p.deleted.Load() != 1 {
		t.Fatalf("error %v, truncated %v %q, pages %d, cancelled %d", e, res.Truncated, res.TruncatedReason, p.served.Load(), p.deleted.Load())
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > 448<<20 {
		t.Fatalf("allocated %d MiB", n>>20)
	}
}

// The first columns a coordinator lists are kept: an empty list before them,
// and columns listed again on later pages, change nothing. The update type and
// count and the processed rows and bytes come from the last page read.
func TestTrinoKeepsTheFirstColumnsAndTheLastFacts(t *testing.T) {
	p := newTrinoPages(t)
	p.pages[1] = `{"id":"q1",` + p.next(2) + `"columns":[],"stats":{"processedRows":1,"processedBytes":10}}`
	p.pages[2] = `{"id":"q1",` + p.next(3) + `"columns":[{"name":"i","type":"bigint"}],"data":[[1]],"stats":{"processedRows":2,"processedBytes":20}}`
	p.pages[3] = `{"id":"q1","columns":[{"name":"a","type":"varchar"},{"name":"b","type":"varchar"}],"data":[[2]],"stats":{"processedRows":3,"processedBytes":30}}`
	f := setup(t, "trino", trinoSettings(p.server.URL))
	res := f.run("query", obj{"sql": "SELECT i FROM tpch.tiny.nation"})
	var o obj
	if json.Unmarshal(res.StructuredContent, &o) != nil || o["processedRows"] != 3.0 || o["processedBytes"] != 30.0 {
		t.Fatalf("result %s", res.StructuredContent)
	}
	if len(res.Table.Columns) != 1 || res.Table.Columns[0].Name != "i" || len(res.Table.Rows) != 2 {
		t.Fatalf("columns %+v, rows %+v", res.Table.Columns, res.Table.Rows)
	}
	w := newTrinoPages(t)
	w.pages[1] = `{"id":"q1",` + w.next(2) + `"updateType":"INSERT"}`
	w.pages[2] = `{"id":"q1","updateType":"INSERT","updateCount":3,"columns":[{"name":"rows","type":"bigint"}],"data":[[3]]}`
	f = setup(t, "trino", trinoSettings(w.server.URL))
	if r := f.json("execute", obj{"sql": "INSERT INTO tpch.tiny.t VALUES (1)"}); r["committed"] != true || r["updateType"] != "INSERT" || r["rowsAffected"] != 3.0 {
		t.Fatal(r)
	}
}

// numbers decodes a result, keeping each number as it is written.
func numbers(t *testing.T, data []byte) obj {
	t.Helper()
	d := json.NewDecoder(strings.NewReader(string(data)))
	d.UseNumber()
	var o obj
	if d.Decode(&o) != nil {
		t.Fatalf("invalid result %s", data)
	}
	return o
}

// An approved write echoes the update type and count of its last page. They
// are kept only in the form a coordinator sends them, an update type of a few
// words in at most 64 bytes and an integer count, and anything else is dropped:
// the change is still reported committed, and a long update type cannot push
// its result over the frame limit.
func TestTrinoWriteKeepsOnlyPlainFacts(t *testing.T) {
	huge := strings.Repeat("9", gpp.MaxFrameBytes)
	for _, tc := range []struct {
		name, updateType, updateCount string
		// wantType and wantCount are what the result reports, nil for nothing.
		wantType, wantCount any
	}{
		{"words", `"CREATE TABLE"`, `3`, "CREATE TABLE", json.Number("3")},
		{"digits and underscores", `"SET_SESSION 2"`, `0`, "SET_SESSION 2", json.Number("0")},
		{"64 bytes, the largest count", `"` + strings.Repeat("A", 64) + `"`, `9223372036854775807`, strings.Repeat("A", 64), json.Number("9223372036854775807")},
		{"65 bytes, a negative count", `"` + strings.Repeat("A", 65) + `"`, `-1`, nil, json.Number("-1")},
		{"other characters, a fraction", `"INSERT; DROP TABLE t"`, `3.5`, nil, nil},
		{"a line break, out of range", `"INSERT\nDROP"`, `9223372036854775808`, nil, nil},
		{"empty, a string count", `""`, `"3"`, nil, nil},
		{"not a string, an exponent", `["INSERT"]`, `3e0`, nil, nil},
		{"over the frame limit", `"` + strings.Repeat("a", gpp.MaxFrameBytes) + `"`, huge, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newTrinoPages(t)
			w.pages[1] = `{"id":"q1",` + w.next(2) + `"updateType":"INSERT"}`
			w.pages[2] = `{"id":"q1","updateType":` + tc.updateType + `,"updateCount":` + tc.updateCount + `,"columns":[{"name":"rows","type":"bigint"}],"data":[[3]]}`
			f := setup(t, "trino", trinoSettings(w.server.URL))
			res := f.run("execute", obj{"sql": "INSERT INTO tpch.tiny.t VALUES (1)"})
			o := numbers(t, res.StructuredContent)
			if o["committed"] != true || o["updateType"] != tc.wantType || o["rowsAffected"] != tc.wantCount {
				t.Fatalf("result %.200s", res.StructuredContent)
			}
			if frame, _ := json.Marshal(res); len(frame) > 1024 {
				t.Fatalf("result frame of %d bytes", len(frame))
			}
		})
	}
}

// A read reports the processed rows and bytes of its last page only when they
// are integers, as a coordinator sends them.
func TestTrinoReadKeepsOnlyPlainStats(t *testing.T) {
	for _, tc := range []struct {
		name, rows, bytes string
		// wantRows and wantBytes are what the result reports, nil for nothing.
		wantRows, wantBytes any
	}{
		{"integers", `5`, `50`, json.Number("5"), json.Number("50")},
		{"strings", `"5"`, `"50"`, nil, nil},
		{"a fraction and an exponent", `5.0`, `5e1`, nil, nil},
		{"out of range", `9223372036854775808`, `-9223372036854775809`, nil, nil},
		{"over the frame limit", strings.Repeat("9", gpp.MaxFrameBytes), `1`, nil, json.Number("1")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newTrinoPages(t)
			p.pages[1] = `{"id":"q1","columns":[{"name":"i","type":"bigint"}],"data":[[1]],"stats":{"processedRows":` + tc.rows + `,"processedBytes":` + tc.bytes + `}}`
			f := setup(t, "trino", trinoSettings(p.server.URL))
			res := f.run("query", obj{"sql": "SELECT i FROM tpch.tiny.nation"})
			o := numbers(t, res.StructuredContent)
			if o["processedRows"] != tc.wantRows || o["processedBytes"] != tc.wantBytes || len(res.Table.Rows) != 1 {
				t.Fatalf("result %.200s, rows %d", res.StructuredContent, len(res.Table.Rows))
			}
			if frame, _ := json.Marshal(res); len(frame) > 1024 {
				t.Fatalf("result frame of %d bytes", len(frame))
			}
		})
	}
}
