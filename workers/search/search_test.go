package search

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
	"github.com/gaterook/grai/workers/internal/store/storetest"
)

type fixture struct {
	compare storetest.Compare
	*testing.T
	worker.Driver
	conn    gpp.ConnectionConfig
	session worker.Session
	calls   map[string]bool
	last    string
}
type responder func(method, path string, body object) (int, string)

func setup(t *testing.T, kind, config, header, value string, reply responder) *fixture {
	t.Helper()
	f := &fixture{T: t, Driver: workertest.Track(Drivers())[kind], conn: gpp.ConnectionConfig{ID: "db1", Name: "Demo", Version: 5, Type: kind, Config: json.RawMessage(config)}, calls: map[string]bool{}}
	f.session = worker.Session{
		Secret: func(ctx context.Context, ptr string) (string, error) { return "token-secret", nil },
		Do: func(req *http.Request) (*http.Response, error) {
			if header != "" && req.Header.Get(header) != value {
				t.Fatalf("invalid %s header", header)
			}
			var data []byte
			if req.Body != nil {
				data, _ = io.ReadAll(req.Body)
				req.Body.Close()
			}
			v, _ := decode(data)
			f.last = req.Method + " " + req.URL.String() + "\n" + string(data)
			status, response := reply(req.Method, req.URL.RequestURI(), obj(v))
			if status == 0 {
				t.Fatalf("unexpected request %s", f.last)
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(response))}, nil
		},
	}
	f.compare = storetest.JVM(t, reply)
	return f
}
func (f *fixture) params(tool, args string) gpp.ExecuteParams {
	return gpp.ExecuteParams{Tool: tool, Connection: f.conn, Arguments: json.RawMessage(args), Limits: gpp.Limits{MaxRows: 100, MaxResponseBytes: 1048576}}
}
func (f *fixture) classify(tool, args string) gpp.Classification {
	return f.Classify(gpp.ClassifyParams{Connection: f.conn, Call: gpp.ToolCall{Tool: tool, Arguments: json.RawMessage(args)}, Policy: gpp.PolicyView{RulePrefix: "test"}})
}
func (f *fixture) denied(tool, args string) {
	f.Helper()
	if cl := f.classify(tool, args); cl.Kind != gpp.ClassificationDeny || !strings.HasPrefix(cl.RuleID, "test.") {
		f.Fatalf("accepted %s %s", tool, args)
	}
	f.compare(f.conn, tool, args, gpp.ClassificationDeny, nil)
}
func (f *fixture) prepare(tool, args string) gpp.PreparedAction {
	f.Helper()
	a, err := f.Prepare(f.Context(), f.session, gpp.PrepareParams{Connection: f.conn, Call: gpp.ToolCall{Tool: tool, Arguments: json.RawMessage(args)}})
	if err != nil {
		f.Fatal(err)
	}
	return a
}
func (f *fixture) approval(tool, args string) gpp.ExecuteParams {
	f.Helper()
	p := f.params(tool, args)
	if _, err := f.Execute(f.Context(), f.session, p); err == nil {
		f.Fatal("unapproved mutation accepted")
	}
	a := f.prepare(tool, args)
	if a.Outcome != gpp.PreparedApproval || a.Preview == nil || (a.Preview.Kind != "HTTP" && tool != updateShared) || strings.Contains(a.Preview.Text, "token-secret") {
		f.Fatalf("invalid approval: %s %s", a.Outcome, a.Message)
	}
	p.Approved = true
	p.ApprovedPayload = a.Preview.Payload
	p.ApprovalID = "yes"
	p.Arguments = json.RawMessage(`{"index":"changed"}`)
	return p
}
func (f *fixture) run(tool, args string, contains ...string) object {
	f.Helper()
	p := f.params(tool, args)
	cl := f.classify(tool, args)
	if isChange(tool) {
		if cl.Kind != gpp.ClassificationMutation || len(cl.Facts) == 0 {
			f.Fatalf("classification %+v", cl)
		}
		p = f.approval(tool, args)
	} else if cl.Kind != gpp.ClassificationRead {
		f.Fatalf("classification %+v", cl)
	}
	res, err := f.Execute(f.Context(), f.session, p)
	if err != nil || len(res.Content) != 1 || res.IsError {
		f.Fatalf("%s %v %+v", tool, err, res)
	}
	for _, key := range contains {
		if !strings.Contains(string(res.StructuredContent), key) {
			f.Fatalf("%s missing %s in %s", tool, key, res.StructuredContent)
		}
	}
	f.compare(f.conn, tool, args, cl.Kind, res.StructuredContent)
	f.calls[tool] = true
	v, _ := decode(res.StructuredContent)
	return obj(v)
}
func (f *fixture) verify(n int) {
	f.Helper()
	if len(f.Tools) != n {
		f.Fatal(f.Tools)
	}
	for _, tool := range f.Tools {
		if !f.calls[tool] {
			f.Fatal("untested tool", tool)
		}
	}
	r := f.Test(f.Context(), f.session, gpp.TestParams{Connection: f.conn})
	if !r.OK {
		f.Fatalf("connection test failed: %+v", r.Error)
	}
	sug := f.Suggest(f.Context(), f.session, gpp.SuggestParams{Connection: f.conn, Scope: gpp.SuggestScopeService})
	if len(sug.Fields["/indexes"].Options) == 0 {
		f.Fatalf("no collection suggestions: %v", sug.Notes)
	}
	d, err := f.Describe(f.Context(), f.session, gpp.DescribeConnectionParams{Connection: f.conn, Object: "demo"})
	if err != nil || !strings.Contains(string(d.Value), describe) {
		f.Fatalf("describe failed %v %s", err, d.Value)
	}
}
func (f *fixture) requestHas(parts ...string) {
	f.Helper()
	for _, v := range parts {
		if !strings.Contains(f.last, v) {
			f.Fatal(fmt.Sprintf("missing %s in %s", v, f.last))
		}
	}
}

// dense builds prefix + item + "," + item ... + suffix of about size bytes.
func dense(prefix, item, suffix string, size int) string {
	var b bytes.Buffer
	b.Grow(size + len(item) + len(suffix))
	b.WriteString(prefix)
	for first := true; b.Len() < size; first = false {
		if !first {
			b.WriteByte(',')
		}
		b.WriteString(item)
	}
	b.WriteString(suffix)
	return b.String()
}

// allocated returns the bytes that f allocates.
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// named lists maxListed+50 entries after a leading comma, item formatted with
// each number.
func named(item string) string {
	var b strings.Builder
	for i := range maxListed + 50 {
		b.WriteString("," + fmt.Sprintf(item, i))
	}
	return b.String()
}

// A listing answer within the JSON budget can hold millions of entries. Every
// engine skips those that are not objects and stops one row past maxListed.
func TestListingsStopPastMaxListed(t *testing.T) {
	for _, tc := range []struct {
		engine                                       engine
		kind, config, header, value, request, prefix string
		item, suffix                                 string
	}{
		{meili, "meilisearch", `{"url":"https://demo.example"}`, "Authorization", "Bearer token-secret", "GET /indexes?limit=1000", `{"results":[`, `{"uid":"c%d"}`, `]}`},
		{typesense, "typesense", `{"url":"https://db.example"}`, "X-TYPESENSE-API-KEY", "token-secret", "GET /collections", `[`, `{"name":"c%d"}`, `]`},
		{algolia, "algolia", `{"applicationId":"APP123"}`, "X-Algolia-API-Key", "token-secret", "GET /1/indexes?hitsPerPage=1000&page=0", `{"items":[`, `{"name":"c%d"}`, `]}`},
		{azure, "azure-ai-search", azureDemo, "api-key", "token-secret", "GET /indexes" + azureAPI + "&$select=name", `{"value":[`, `{"name":"c%d"}`, `]}`},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			answer := dense(tc.prefix, "0", named(tc.item)+tc.suffix, 1<<20)
			f := setup(t, tc.kind, tc.config, tc.header, tc.value, func(method, path string, b object) (int, string) {
				switch method + " " + path {
				case tc.request:
					return 200, answer
				case "GET /stats":
					return 200, "{}"
				}
				return 0, ""
			})
			c, err := tc.engine.start(t.Context(), f.session, f.conn)
			if err != nil {
				t.Fatal(err)
			}
			items, err := c.indexes(c)
			if err != nil || len(items) != maxListed+1 || str(items[0]["name"]) != "c0" || str(items[maxListed]["name"]) != fmt.Sprintf("c%d", maxListed) {
				t.Fatal(err, len(items))
			}
		})
	}
}

// numbered builds prefix + item + "," + item ... + suffix of about size bytes,
// with %d in item replaced by the item's position, so that keys stay distinct.
func numbered(prefix, item, suffix string, size int) string {
	var b bytes.Buffer
	b.Grow(size + len(item) + len(suffix) + 16)
	b.WriteString(prefix)
	for i := 0; b.Len() < size; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		if strings.Contains(item, "%d") {
			fmt.Fprintf(&b, item, i)
		} else {
			b.WriteString(item)
		}
	}
	b.WriteString(suffix)
	return b.String()
}

// readEngines answers what each engine asks before it reads results.
func readEngines(kind, request string) (int, string) {
	switch kind + " " + request {
	case "meilisearch GET /indexes/docs":
		return 200, `{"primaryKey":"key"}`
	case "azure-ai-search GET /indexes/demo":
		return 200, `{"name":"demo","fields":[{"name":"code","key":true,"type":"Edm.String"},{"name":"tags","type":"Collection(Edm.String)"}]}`
	}
	return 0, ""
}

// readSettings holds the settings of each engine's connection, and the header
// and value its requests carry.
var readSettings = map[string][3]string{
	"meilisearch":     {`{"url":"https://demo.example"}`, "Authorization", "Bearer token-secret"},
	"typesense":       {`{"url":"https://db.example"}`, "X-TYPESENSE-API-KEY", "token-secret"},
	"algolia":         {`{"applicationId":"APP123"}`, "X-Algolia-API-Key", "token-secret"},
	"azure-ai-search": {azureDemo, "api-key", "token-secret"},
}

// readDense runs one read against an engine that answers request with answer.
func readDense(t *testing.T, kind, request, answer, tool, args string) (object, uint64, error) {
	s := readSettings[kind]
	f := setup(t, kind, s[0], s[1], s[2], func(method, path string, b object) (int, string) {
		r := method + " " + strings.Split(path, "?")[0]
		if r == request {
			return 200, answer
		}
		return readEngines(kind, r)
	})
	var res gpp.ToolResult
	var err error
	n := allocated(func() { res, err = f.Execute(f.Context(), f.session, f.params(tool, args)) })
	v, _ := decode(res.StructuredContent)
	return obj(v), n, err
}

// A read answer within the JSON budget can hold millions of results, and each
// would become a row. Every engine skips those that are not objects and stops
// at the results it asked for, with a note, so that a dense answer costs about
// what decoding it costs.
func TestReadsStopAtTheLimit(t *testing.T) {
	const azureSearch = "POST /indexes/demo/docs/search"
	for _, tc := range []struct {
		name, kind, tool, args, request string
		// prefix, item and suffix make the dense answer: item is the wrong
		// type; result is a result the engine reads.
		prefix, item, result, suffix string
		want                         int
	}{
		{"meilisearch query", "meilisearch", query, `{"index":"docs","query":"x"}`, "POST /indexes/docs/search", `{"hits":[`, `0`, `{}`, `]}`, 10},
		{"meilisearch get", "meilisearch", get, `{"index":"docs","ids":["a","b","c"]}`, "POST /indexes/docs/documents/fetch", `{"results":[`, `0`, `{}`, `]}`, 3},
		{"typesense query", "typesense", query, `{"index":"docs"}`, "POST /multi_search", `{"results":[{"hits":[`, `0`, `{}`, `]}]}`, 10},
		{"typesense get", "typesense", get, `{"index":"docs","ids":["a","b","c"]}`, "POST /multi_search", `{"results":[{"hits":[`, `{}`, `{"document":{}}`, `]}]}`, 3},
		{"algolia query", "algolia", query, `{"index":"docs","query":"x"}`, "POST /1/indexes/docs/query", `{"hits":[`, `0`, `{}`, `]}`, 10},
		{"azure query", "azure-ai-search", query, `{"index":"demo","query":"x"}`, azureSearch, `{"value":[`, `0`, `{}`, `]}`, 10},
		{"azure get", "azure-ai-search", get, `{"index":"demo","ids":["a","b","c"]}`, azureSearch, `{"value":[`, `0`, `{}`, `]}`, 3},
	} {
		for _, item := range []string{tc.item, tc.result} {
			t.Run(tc.name+" "+item, func(t *testing.T) {
				out, n, err := readDense(t, tc.kind, tc.request, numbered(tc.prefix, item, tc.suffix, 2<<20), tc.tool, tc.args)
				key, noun := "hits", "hit"
				if tc.tool == get {
					key, noun = "documents", "document"
				}
				got := arr(out[key])
				if item == tc.item && (err != nil || out == nil || len(got) != 0 || out["note"] != nil) {
					t.Fatal(err, len(got), out["note"])
				}
				note := fmt.Sprintf("sent more than the %s asked for; only the first %d were read.", count(tc.want, noun), tc.want)
				if item == tc.result && (err != nil || len(got) != tc.want || !strings.Contains(str(out["note"]), note) || out["truncated"] != nil) {
					t.Fatal(err, len(got), out["note"], out["truncated"])
				}
				if n > 256<<20 {
					t.Fatalf("allocated %d MiB", n>>20)
				}
			})
		}
	}
}

// Facets are read for at most the facets a query can ask for, and at most
// maxListed values each, with a note; values that are not objects are skipped.
// The engines return ten values for each facet unless asked for more.
func TestFacetsStopAtTheirCaps(t *testing.T) {
	const typesense = `{"results":[{"hits":[],"facet_counts":[`
	const azure = `{"value":[],"@search.facets":{`
	for _, tc := range []struct {
		name, kind, request, args, answer string
		facets                            int
		values                            int
		note                              string
	}{
		{"typesense scalars", "typesense", "POST /multi_search", `{"index":"docs"}`, numbered(typesense, `0`, `]}]}`, 2<<20), 0, 0, ""},
		{"typesense facets", "typesense", "POST /multi_search", `{"index":"docs"}`, numbered(typesense, `{"field_name":"f%d","counts":[]}`, `]}]}`, 2<<20), maxFacets, 0, "Typesense listed more than 20 facets; only the first 20 were read."},
		{"typesense scalar values", "typesense", "POST /multi_search", `{"index":"docs"}`, numbered(typesense+`{"field_name":"f","counts":[`, `0`, `]}]}]}`, 2<<20), 1, 0, ""},
		{"typesense values", "typesense", "POST /multi_search", `{"index":"docs"}`, numbered(typesense+`{"field_name":"f","counts":[`, `{"value":"v%d","count":1}`, `]}]}]}`, 2<<20), 1, maxListed, "Typesense listed more than 10000 values of facet f; only the first 10000 were read."},
		{"azure facets", "azure-ai-search", "POST /indexes/demo/docs/search", `{"index":"demo","facets":["f7"]}`, numbered(azure, `"f%d":[{"value":"x","count":1}]`, `}}`, 2<<20), 1, 1, ""},
		{"azure scalar values", "azure-ai-search", "POST /indexes/demo/docs/search", `{"index":"demo","facets":["tags"]}`, numbered(azure+`"tags":[`, `0`, `]}}`, 2<<20), 1, 0, ""},
		{"azure values", "azure-ai-search", "POST /indexes/demo/docs/search", `{"index":"demo","facets":["tags"]}`, numbered(azure+`"tags":[`, `{"value":"v%d","count":1}`, `]}}`, 2<<20), 1, maxListed, "Azure AI Search listed more than 10000 values of facet tags; only the first 10000 were read."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, n, err := readDense(t, tc.kind, tc.request, tc.answer, query, tc.args)
			facets := obj(out["facets"])
			values := 0
			for _, v := range facets {
				values = max(values, len(obj(v)))
			}
			if err != nil || len(facets) != tc.facets || values != tc.values || str(out["note"]) != tc.note {
				t.Fatal(err, len(facets), values, out["note"])
			}
			if n > 256<<20 {
				t.Fatalf("allocated %d MiB", n>>20)
			}
		})
	}
}

// A document id is formatted once, not once for every id asked for, so that a
// long id in the answer costs its length once.
func TestMissingIDsFormatEachDocumentOnce(t *testing.T) {
	var ids []string
	for i := range 100 {
		ids = append(ids, fmt.Sprintf(`"d%d"`, i))
	}
	doc := `{"key":"` + strings.Repeat("a", 20000) + `"}`
	answer := `{"results":[` + strings.TrimSuffix(strings.Repeat(doc+",", 100), ",") + `]}`
	out, n, err := readDense(t, "meilisearch", "POST /indexes/docs/documents/fetch", answer, get, `{"index":"docs","ids":[`+strings.Join(ids, ",")+`]}`)
	if err != nil || len(arr(out["missing"])) != 100 {
		t.Fatal(err, len(arr(out["missing"])))
	}
	if n > 64<<20 {
		t.Fatalf("allocated %d MiB", n>>20)
	}
	if got := missingIDs(rows{{"id": json.Number("7")}, {"id": "b"}}, []any{"7", json.Number("8"), "b"}, "id"); len(got) != 1 || got[0] != json.Number("8") {
		t.Fatal(got)
	}
}

// A description within the JSON budget can list millions of fields, and each
// would become a row. Every engine skips entries that are not objects and keeps
// the first maxListed, with a note; a legitimate schema holds far fewer.
func TestDescriptionsStopAtMaxListed(t *testing.T) {
	for _, tc := range []struct{ kind, args, request, answer string }{
		{"typesense", `{"index":"docs"}`, "GET /collections/docs", dense(`{"name":"docs","fields":[`, `0`, named(`{"name":"f%d","type":"string"}`)+`]}`, 2<<20)},
		{"azure-ai-search", `{"index":"demo"}`, "GET /indexes/demo", dense(`{"name":"demo","fields":[{"name":"code","key":true,"type":"Edm.String"},`, `0`, named(`{"name":"f%d"}`)+`]}`, 2<<20)},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			s := readSettings[tc.kind]
			f := setup(t, tc.kind, s[0], s[1], s[2], func(method, path string, b object) (int, string) {
				switch method + " " + strings.Split(path, "?")[0] {
				case tc.request:
					return 200, tc.answer
				case "GET /indexes/demo/stats":
					return 200, `{"documentCount":3}`
				}
				return 0, ""
			})
			var res gpp.ToolResult
			var err error
			n := allocated(func() { res, err = f.Execute(f.Context(), f.session, f.params(describe, tc.args)) })
			v, _ := decode(res.StructuredContent)
			out := obj(v)
			fields := arr(out["fields"])
			if err != nil || len(fields) != maxListed || !strings.Contains(string(raw(fields)), `"f0"`) || !strings.Contains(str(out["note"]), "listed more than 10000 fields; only the first 10000 were read.") {
				t.Fatal(err, len(fields), out["note"])
			}
			if n > 256<<20 {
				t.Fatalf("allocated %d MiB", n>>20)
			}
		})
	}
}

// A search cut in two places says so for both, and a facet asked for that the
// engine does not answer stays out of the facets.
func TestSearchNotesAddUp(t *testing.T) {
	facets := strings.TrimPrefix(numbered("", `{"field_name":"f%d","counts":[]}`, "", 800), ",")
	answer := `{"results":[{"hits":[` + strings.TrimSuffix(strings.Repeat(`{},`, 11), ",") + `],"facet_counts":[` + facets + `]}]}`
	out, _, err := readDense(t, "typesense", "POST /multi_search", answer, query, `{"index":"docs"}`)
	if err != nil || str(out["note"]) != "Typesense sent more than the 10 hits asked for; only the first 10 were read. Typesense listed more than 20 facets; only the first 20 were read." {
		t.Fatal(err, out["note"])
	}
	answer = `{"value":[],"@search.facets":{"tags":[{"value":"a","count":1}],"other":[{"value":"b","count":1}]}}`
	out, _, err = readDense(t, "azure-ai-search", "POST /indexes/demo/docs/search", answer, query, `{"index":"demo","facets":["tags","absent"]}`)
	if err != nil || string(raw(out["facets"])) != `{"tags":{"a":1}}` {
		t.Fatal(err, out["facets"])
	}
}
