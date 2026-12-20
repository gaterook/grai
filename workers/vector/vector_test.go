package vector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"slices"
	"strconv"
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
	if a.Outcome != gpp.PreparedApproval || a.Preview == nil || a.Preview.Kind != "HTTP" || strings.Contains(a.Preview.Text, "token-secret") {
		f.Fatalf("invalid approval: %s %s", a.Outcome, a.Message)
	}
	p.Approved = true
	p.ApprovedPayload = a.Preview.Payload
	p.ApprovalID = "yes"
	p.Arguments = json.RawMessage(`{"collection":"changed"}`)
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
	if len(sug.Fields["/collections"].Options) == 0 {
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

// leastAllocated returns the fewest bytes that f allocates in three runs, so
// that a first run's one-time setup and other goroutines' work do not count.
func leastAllocated(f func()) uint64 {
	least := allocated(f)
	for range 2 {
		least = min(least, allocated(f))
	}
	return least
}

// whole reads only an int or a JSON integer as a count, and checks any other
// value, however large, without allocating.
func TestWholeCounts(t *testing.T) {
	for _, tc := range []struct {
		v  any
		n  int
		ok bool
	}{
		{2, 2, true},
		{json.Number("0"), 0, true},
		{json.Number("-5"), -5, true},
		{json.Number("9223372036854775807"), 9223372036854775807, true},
		{json.Number("-9223372036854775808"), -9223372036854775808, true},
		{json.Number("9223372036854775808"), 0, false},
		{json.Number("-92233720368547758080"), 0, false},
		{json.Number("1e3"), 0, false},
		{json.Number("1.0"), 0, false},
		{"2", 0, false},
		{true, 0, false},
		{nil, 0, false},
		{[]any{json.Number("2")}, 0, false},
		{object{"n": json.Number("2")}, 0, false},
	} {
		if n, ok := whole(tc.v); n != tc.n || ok != tc.ok {
			t.Errorf("%#v: %d %v", tc.v, n, ok)
		}
	}
	list := make([]any, 1<<16)
	for i := range list {
		list[i] = object{}
	}
	hostile := []any{json.Number(strings.Repeat("9", 1<<20)), list, object{"n": list}, strings.Repeat("9", 1<<20)}
	if n := testing.AllocsPerRun(10, func() {
		for _, v := range hostile {
			whole(v)
		}
	}); n != 0 {
		t.Fatalf("%v allocations", n)
	}
}

func TestMalformedCollectionScopeCannotGrantAccess(t *testing.T) {
	for kind, driver := range workertest.Track(Drivers()) {
		t.Run(kind, func(t *testing.T) {
			s := worker.Session{Do: func(*http.Request) (*http.Response, error) {
				t.Fatal("malformed scope reached transport")
				return nil, nil
			}}
			for _, scope := range []string{`"team*"`, `{}`, `null`, `[""]`, `["*", 1]`} {
				conn := gpp.ConnectionConfig{Type: kind, Config: json.RawMessage(`{"url":"https://db.example","collections":` + scope + `}`)}
				args := json.RawMessage("{}")
				cl := driver.Classify(gpp.ClassifyParams{Connection: conn, Call: gpp.ToolCall{Tool: list, Arguments: args}})
				if cl.Kind != gpp.ClassificationDeny {
					t.Fatalf("accepted %s", scope)
				}
				if _, err := driver.Execute(t.Context(), s, gpp.ExecuteParams{Connection: conn, Tool: list, Arguments: args}); err == nil || !strings.Contains(err.Error(), "collection") {
					t.Fatalf("scope %s: %v", scope, err)
				}
			}
		})
	}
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
// store skips those of the wrong type and stops one row past maxListed.
func TestListingsStopPastMaxListed(t *testing.T) {
	for _, tc := range []struct {
		store                                        store
		kind, config, header, value, request, prefix string
		item, suffix                                 string
	}{
		{qdrant, "qdrant", `{"url":"https://db.example:6333"}`, "api-key", "token-secret", "GET /collections", `{"result":{"collections":[`, `{"name":"c%d"}`, `]}}`},
		{chroma, "chroma", `{"url":"https://db.example","tenant":"acme","database":"docs"}`, "X-Chroma-Token", "token-secret", "GET /api/v2/tenants/acme/databases/docs/collections?limit=1000", `[`, `{"name":"c%d"}`, `]`},
		{milvus, "milvus", `{"url":"https://milvus.example","auth":{"method":"password","username":"viewer"}}`, "Authorization", "Bearer viewer:token-secret", "POST " + milvusBase + "collections/list", `{"code":0,"data":[`, `"c%d"`, `]}`},
		{weaviate, "weaviate", `{"url":"https://db.example"}`, "Authorization", "Bearer token-secret", "GET /v1/schema", `{"classes":[`, `{"class":"c%d"}`, `]}`},
		{pinecone, "pinecone", `{}`, "Api-Key", "token-secret", "GET /indexes", `{"indexes":[`, `{"name":"c%d"}`, `]}`},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			answer := dense(tc.prefix, "0", named(tc.item)+tc.suffix, 1<<20)
			f := setup(t, tc.kind, tc.config, tc.header, tc.value, func(method, path string, b object) (int, string) {
				if method+" "+path == tc.request {
					return 200, answer
				}
				return 0, ""
			})
			c, err := tc.store.start(t.Context(), f.session, f.conn)
			if err != nil {
				t.Fatal(err)
			}
			items, err := c.collections(c)
			if err != nil || len(items) != maxListed+1 || str(items[0]["name"]) != "c0" || str(items[maxListed]["name"]) != fmt.Sprintf("c%d", maxListed) {
				t.Fatal(err, len(items))
			}
		})
	}
}

// Suggested databases stay distinct and stop at maxListed, with a note, however
// many the server lists.
func TestDatabaseSuggestionsStopAtMaxListed(t *testing.T) {
	for _, tc := range []struct{ kind, config, header, value, request, answer string }{
		{"chroma", `{"url":"https://db.example","tenant":"acme","database":"docs"}`, "X-Chroma-Token", "token-secret", "GET /api/v2/tenants/acme/databases?limit=200", `[{"name":"d0"}` + named(`{"name":"d%d"}`) + `]`},
		{"milvus", `{"url":"https://milvus.example","auth":{"method":"password","username":"viewer"}}`, "Authorization", "Bearer viewer:token-secret", "POST " + milvusBase + "databases/list", `{"code":0,"data":["d0"` + named(`"d%d"`) + `]}`},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			f := setup(t, tc.kind, tc.config, tc.header, tc.value, func(method, path string, b object) (int, string) {
				switch method + " " + path {
				case tc.request:
					return 200, tc.answer
				case "GET /api/v2/auth/identity":
					return 200, `{"tenant":"acme","databases":["*"]}`
				}
				return 0, ""
			})
			sug := f.Suggest(f.Context(), f.session, gpp.SuggestParams{Connection: f.conn, Scope: gpp.SuggestScopeService})
			options := sug.Fields["/database"].Options
			if len(options) != maxListed || options[1].Value != "d1" || options[maxListed-1].Value != fmt.Sprintf("d%d", maxListed-1) || !strings.Contains(strings.Join(sug.Notes, " "), "only the first 10000 are offered") {
				t.Fatal(len(options), sug.Notes)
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

// readStores answers the requests a store makes around the one a test is
// about: the collection or schema it looks up first, and the counts a
// description adds.
func readStores(kind, request string) (int, string) {
	switch kind + " " + request {
	case "chroma GET /api/v2/tenants/acme/databases/docs/collections/demo":
		return 200, `{"id":"34567890-1234-1234-1234-123456789abc"}`
	case "pinecone GET /indexes/docs":
		return 200, `{"host":"docs-123.svc.us-east-1.pinecone.io","embed":{"model":"model","field_map":{"text":"body"}}}`
	case "pinecone GET /vectors/fetch":
		return 200, `{"vectors":{"A":{"id":"A"}}}`
	case "milvus POST " + milvusBase + "collections/describe":
		return 200, `{"code":0,"data":{"fields":[{"name":"pk","type":"Int64","primaryKey":true},{"name":"emb","type":"FloatVector","params":[{"key":"dim","value":"2"}]}]}}`
	case "weaviate GET /v1/schema/Docs":
		return 200, `{"class":"Docs","properties":[{"name":"body","dataType":["text"]}]}`
	case "milvus POST " + milvusBase + "partitions/list":
		return 200, `{"code":0,"data":[]}`
	case "milvus POST " + milvusBase + "entities/query":
		return 200, `{"code":0,"data":[{"count(*)":5}]}`
	case "weaviate POST /v1/graphql":
		return 200, `{"data":{"Aggregate":{"Docs":[{"meta":{"count":5}}]}}}`
	}
	return 0, ""
}

// A read answer within the JSON budget can hold millions of records, and each
// would become a row. Every store skips those of the wrong type and stops at
// the records it asked for, with a note, so that a dense answer costs about
// what decoding it costs.
func TestReadsStopAtTheLimit(t *testing.T) {
	const records = "/api/v2/tenants/acme/databases/docs/collections/34567890-1234-1234-1234-123456789abc/"
	stores := map[string][3]string{
		"qdrant":   {`{"url":"https://db.example:6333"}`, "api-key", "token-secret"},
		"chroma":   {`{"url":"https://db.example","tenant":"acme","database":"docs"}`, "X-Chroma-Token", "token-secret"},
		"pinecone": {`{}`, "Api-Key", "token-secret"},
		"milvus":   {`{"url":"https://milvus.example","auth":{"method":"password","username":"viewer"}}`, "Authorization", "Bearer viewer:token-secret"},
		"weaviate": {`{"url":"https://db.example"}`, "Authorization", "Bearer token-secret"},
	}
	for _, tc := range []struct {
		name, kind, tool, args, request string
		// prefix, item and suffix make the dense answer: item is the wrong
		// type; record is a record the store reads, with %d for its position.
		prefix, item, record, suffix string
		want                         int
	}{
		{"qdrant scroll", "qdrant", get, `{"collection":"demo"}`, "POST /collections/demo/points/scroll", `{"result":{"points":[`, `0`, `{}`, `]}}`, 10},
		{"qdrant ids", "qdrant", get, `{"collection":"demo","ids":[1,2,3]}`, "POST /collections/demo/points", `{"result":[`, `0`, `{}`, `]}`, 3},
		{"qdrant query", "qdrant", query, `{"collection":"demo","vector":[1,2]}`, "POST /collections/demo/points/query", `{"result":{"points":[`, `0`, `{}`, `]}}`, 10},
		{"chroma get", "chroma", get, `{"collection":"demo"}`, "POST " + records + "get", `{"ids":[`, `0`, `"a%d"`, `]}`, 10},
		{"chroma query", "chroma", query, `{"collection":"demo","vector":[1,2]}`, "POST " + records + "query", `{"ids":[[`, `0`, `"a%d"`, `]]}`, 10},
		{"pinecone query", "pinecone", query, `{"collection":"docs","vector":[1,2]}`, "POST /query", `{"matches":[`, `0`, `{}`, `]}`, 10},
		{"pinecone text", "pinecone", query, `{"collection":"docs","text":"question"}`, "POST /records/namespaces/__default__/search", `{"result":{"hits":[`, `0`, `{}`, `]}}`, 10},
		{"pinecone metadata", "pinecone", get, `{"collection":"docs","filter":{"k":1}}`, "POST /vectors/fetch_by_metadata", `{"vectors":{`, `"x%d":0`, `"k%d":{}`, `}}`, 10},
		{"pinecone list", "pinecone", get, `{"collection":"docs"}`, "GET /vectors/list", `{"vectors":[`, `0`, `{"id":"A"}`, `]}`, 10},
		{"milvus get", "milvus", get, `{"collection":"docs","filter":{"x":1}}`, "POST " + milvusBase + "entities/query", `{"code":0,"data":[`, `0`, `{}`, `]}`, 10},
		{"milvus query", "milvus", query, `{"collection":"docs","vector":[1,2]}`, "POST " + milvusBase + "entities/search", `{"code":0,"data":[`, `0`, `{}`, `]}`, 10},
		{"weaviate get", "weaviate", get, `{"collection":"Docs"}`, "POST /v1/graphql", `{"data":{"Get":{"Docs":[`, `0`, `{}`, `]}}}`, 10},
		{"weaviate query", "weaviate", query, `{"collection":"Docs","vector":[1,2]}`, "POST /v1/graphql", `{"data":{"Get":{"Docs":[`, `0`, `{}`, `]}}}`, 10},
	} {
		for _, item := range []string{tc.item, tc.record} {
			t.Run(tc.name+" "+item, func(t *testing.T) {
				answer := numbered(tc.prefix, item, tc.suffix, 2<<20)
				s := stores[tc.kind]
				f := setup(t, tc.kind, s[0], s[1], s[2], func(method, path string, b object) (int, string) {
					request := method + " " + strings.Split(path, "?")[0]
					if request == tc.request {
						return 200, answer
					}
					return readStores(tc.kind, request)
				})
				var res gpp.ToolResult
				var err error
				n := allocated(func() { res, err = f.Execute(f.Context(), f.session, f.params(tc.tool, tc.args)) })
				v, _ := decode(res.StructuredContent)
				out := obj(v)
				key, noun := "records", "record"
				if tc.tool == query {
					key, noun = "matches", "match"
				}
				got := arr(out[key])
				if item == tc.item && (err != nil || out == nil || len(got) != 0 || out["note"] != nil) {
					t.Fatal(err, len(got), out["note"])
				}
				note := fmt.Sprintf("sent more than the %s asked for; only the first %d were read.", count(tc.want, noun), tc.want)
				if item == tc.record && (err != nil || len(got) != tc.want || !strings.Contains(str(out["note"]), note) || out["truncated"] != nil) {
					t.Fatal(err, len(got), out["note"], out["truncated"])
				}
				if n > 256<<20 {
					t.Fatalf("allocated %d MiB", n>>20)
				}
			})
		}
	}
}

// The ids of an answer are compared with the ids asked for. An answer id that
// is longer than any id a call can name, or is not a string or a number, never
// matches and is never formatted, however many ids the call asked for.
func TestLongAnswerIDsAreNotFormatted(t *testing.T) {
	var ids []string
	for i := range 100 {
		ids = append(ids, strconv.Itoa(i+1))
	}
	args := `{"collection":"docs","ids":[` + strings.Join(ids, ",") + `]}`
	for name, pk := range map[string]string{
		"text":   `"` + strings.Repeat("a", 20000) + `"`,
		"number": strings.Repeat("7", 20000),
		"list":   `["` + strings.Repeat("a", 20000) + `"]`,
	} {
		t.Run(name, func(t *testing.T) {
			answer := `{"code":0,"data":[` + strings.TrimSuffix(strings.Repeat(`{"pk":`+pk+`},`, 100), ",") + `]}`
			s := `{"url":"https://milvus.example","auth":{"method":"password","username":"viewer"}}`
			f := setup(t, "milvus", s, "Authorization", "Bearer viewer:token-secret", func(method, path string, b object) (int, string) {
				if method+" "+path == "POST "+milvusBase+"entities/query" {
					return 200, answer
				}
				return readStores("milvus", method+" "+path)
			})
			var res gpp.ToolResult
			var err error
			n := allocated(func() { res, err = f.Execute(f.Context(), f.session, f.params(get, args)) })
			v, _ := decode(res.StructuredContent)
			if err != nil || len(arr(obj(v)["missing"])) != 100 {
				t.Fatal(err, string(res.StructuredContent[:min(len(res.StructuredContent), 300)]))
			}
			if n > 64<<20 {
				t.Fatalf("allocated %d MiB", n>>20)
			}
		})
	}
}

// firstKeys keeps the smallest keys whose values are objects, in order.
func TestFirstKeys(t *testing.T) {
	m := object{"b": object{}, "a": 1, "d": object{}, "c": object{}, "e": object{}, "": object{}}
	if got := firstKeys(m, 3); !slices.Equal(got, []string{"", "b", "c"}) {
		t.Fatal(got)
	}
	if got := firstKeys(m, 10); !slices.Equal(got, []string{"", "b", "c", "d", "e"}) {
		t.Fatal(got)
	}
	if got := firstKeys(object{"a": 0, "b": "x"}, 2); len(got) != 0 {
		t.Fatal(got)
	}
}

// A description within the JSON budget can list millions of fields, and each
// would become a row. Every store skips entries of the wrong type and keeps the
// first maxListed, with a note; a legitimate schema holds far fewer.
func TestDescriptionsStopAtMaxListed(t *testing.T) {
	stores := map[string][3]string{
		"qdrant":   {`{"url":"https://db.example:6333"}`, "api-key", "token-secret"},
		"milvus":   {`{"url":"https://milvus.example","auth":{"method":"password","username":"viewer"}}`, "Authorization", "Bearer viewer:token-secret"},
		"weaviate": {`{"url":"https://db.example"}`, "Authorization", "Bearer token-secret"},
	}
	const pk = `{"name":"pk","type":"Int64","primaryKey":true}`
	for _, tc := range []struct {
		name, kind, args, request, answer string
		// key holds the listing in the description; first is in it.
		key, first, what string
	}{
		{"qdrant named vectors", "qdrant", `{"collection":"demo"}`, "GET /collections/demo", numbered(`{"result":{"config":{"params":{"vectors":{"a":0,`, `"v%d":{"size":2}`, `}}}}}`, 2<<20), "vectors", `"v0"`, "named vectors"},
		{"milvus fields", "milvus", `{"collection":"docs"}`, "POST " + milvusBase + "collections/describe", dense(`{"code":0,"data":{"fields":[`+pk+`,`, `0`, named(`{"name":"f%d","type":"VarChar"}`)+`]}}`, 2<<20), "fields", `"f0"`, "fields"},
		{"milvus indexes", "milvus", `{"collection":"docs"}`, "POST " + milvusBase + "collections/describe", dense(`{"code":0,"data":{"fields":[`+pk+`],"indexes":[`, `0`, named(`{"fieldName":"f%d"}`)+`]}}`, 2<<20), "indexes", `"f0"`, "indexes"},
		{"weaviate properties", "weaviate", `{"collection":"Docs"}`, "GET /v1/schema/Docs", dense(`{"class":"Docs","properties":[`, `0`, named(`{"name":"p%d","dataType":["text"]}`)+`]}`, 2<<20), "properties", `"p0"`, "properties"},
		{"weaviate named vectors", "weaviate", `{"collection":"Docs"}`, "GET /v1/schema/Docs", numbered(`{"class":"Docs","vectorConfig":{"a":0,`, `"v%d":{}`, `}}`, 2<<20), "namedVectors", `"v0"`, "named vectors"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := stores[tc.kind]
			f := setup(t, tc.kind, s[0], s[1], s[2], func(method, path string, b object) (int, string) {
				if method+" "+path == tc.request {
					return 200, tc.answer
				}
				return readStores(tc.kind, method+" "+path)
			})
			var res gpp.ToolResult
			var err error
			n := allocated(func() { res, err = f.Execute(f.Context(), f.session, f.params(describe, tc.args)) })
			v, _ := decode(res.StructuredContent)
			out := obj(v)
			listing := string(raw(out[tc.key]))
			note := fmt.Sprintf("listed more than 10000 %s; only the first 10000 were read.", tc.what)
			if err != nil || len(arr(out[tc.key]))+len(obj(out[tc.key])) != maxListed || !strings.Contains(listing, tc.first) || strings.Contains(listing, `"a"`) || !strings.Contains(str(out["note"]), note) {
				t.Fatal(err, len(arr(out[tc.key]))+len(obj(out[tc.key])), out["note"])
			}
			if n > 256<<20 {
				t.Fatalf("allocated %d MiB", n>>20)
			}
		})
	}
}

// A description cut in two places says so for both.
func TestDescriptionNotesAddUp(t *testing.T) {
	stores := map[string][3]string{
		"milvus":   {`{"url":"https://milvus.example","auth":{"method":"password","username":"viewer"}}`, "Authorization", "Bearer viewer:token-secret"},
		"weaviate": {`{"url":"https://db.example"}`, "Authorization", "Bearer token-secret"},
	}
	for _, tc := range []struct{ kind, name, args, request, answer, first, second string }{
		{"milvus", "Milvus", `{"collection":"docs"}`, "POST " + milvusBase + "collections/describe", `{"code":0,"data":{"fields":[{"name":"pk","type":"Int64","primaryKey":true}` + named(`{"name":"f%d"}`) + `],"indexes":[{}` + named(`{"fieldName":"f%d"}`) + `]}}`, "fields", "indexes"},
		{"weaviate", "Weaviate", `{"collection":"Docs"}`, "GET /v1/schema/Docs", `{"class":"Docs","properties":[{}` + named(`{"name":"p%d"}`) + `],"vectorConfig":{` + strings.TrimPrefix(named(`"v%d":{}`), ",") + `}}`, "properties", "named vectors"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			s := stores[tc.kind]
			f := setup(t, tc.kind, s[0], s[1], s[2], func(method, path string, b object) (int, string) {
				if method+" "+path == tc.request {
					return 200, tc.answer
				}
				return readStores(tc.kind, method+" "+path)
			})
			res, err := f.Execute(f.Context(), f.session, f.params(describe, tc.args))
			v, _ := decode(res.StructuredContent)
			const cut = "%s listed more than 10000 %s; only the first 10000 were read."
			want := fmt.Sprintf(cut+" "+cut, tc.name, tc.first, tc.name, tc.second)
			if err != nil || obj(v)["note"] != want {
				t.Fatal(err, obj(v)["note"])
			}
		})
	}
}
