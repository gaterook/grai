package vector

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

func TestQdrant(t *testing.T) {
	f := setup(t, "qdrant", `{"url":"https://db.example:6333"}`, "api-key", "token-secret", func(method, url string, b object) (int, string) {
		switch method + " " + url {
		case "GET /":
			return 200, `{"title":"Qdrant","version":"1.13"}`
		case "GET /collections":
			return 200, `{"result":{"collections":[{"name":"demo"}]}}`
		case "GET /collections/demo":
			return 200, `{"result":{"points_count":3,"config":{"params":{"vectors":{"v":{"size":2,"distance":"Cosine"}},"sparse_vectors":{"s":{}}}},"payload_schema":{"year":{"data_type":"integer"}}}}`
		case "GET /collections/demo2":
			return 404, "{}"
		case "POST /collections/demo/points":
			return 200, `{"result":[{"id":7,"payload":{"year":2025},"vector":[1,2]},{"id":"12345678-1111-1111-1111-123456789abc"}]}`
		case "POST /collections/demo/points/scroll":
			return 200, `{"result":{"points":[{"id":8}],"next_page_offset":1234567890123456789}}`
		case "POST /collections/demo/points/query":
			return 200, `{"result":{"points":[{"id":7,"score":0.5}]}}`
		case "POST /collections/demo/points/count":
			return 200, `{"result":{"count":1}}`
		case "PUT /collections/demo2", "DELETE /collections/demo":
			return 200, `{"result":true}`
		case "PUT /collections/demo/points?wait=true", "POST /collections/demo/points/payload?wait=true", "POST /collections/demo/points/delete?wait=true":
			return 200, `{"result":{"status":"completed","operation_id":50}}`
		}
		return 0, ""
	})
	const target = `{"collection":"demo"}`
	f.run(list, `{}`, `"name":"demo"`)
	f.run(describe, target, `"records":3`, `"sparseVectors":["s"]`, `"year":"integer"`, `"dimension":2`)
	f.run(get, `{"collection":"demo","ids":[7,8,"12345678111111111111123456789ABC"],"includeVectors":true}`, `"missing":[8]`, `"vector":[1,2]`)
	f.run(get, `{"collection":"demo","cursor":"1234567890123456788","filter":{"$or":[{"year":{"$gt":2000}},{"tag":{"$exists":false}}]}}`, `"nextCursor":"1234567890123456789"`)
	f.requestHas(`"offset":1234567890123456788`, `"should":[`, `"is_empty"`, `"range":{"gt":2000}`)
	f.run(query, `{"collection":"demo","id":7,"vectorName":"v"}`, `"score":0.5`)
	f.requestHas(`"using":"v"`, `"query":7`)
	f.run(create, `{"collection":"demo2","dimension":2,"metric":"dot"}`, `"created":true`)
	f.requestHas(`"distance":"Dot"`)
	f.run(upsert, `{"collection":"demo","records":[{"id":7,"vector":{"v":[1,2]},"metadata":{"year":2024}}]}`, `"upserted":1`, `"operation":50`)
	f.requestHas(`"vector":{"v":[1,2]}`, `"payload":{"year":2024}`)
	f.run(remove, `{"collection":"demo","ids":[8]}`, `"deleted":1`)
	f.run(remove, `{"collection":"demo","filter":{"x":{"$ne":1.2}}}`, `"status":"completed"`)
	f.requestHas(`"must_not":[`, `"range":{"gte":1.2,"lte":1.2}`)
	f.run(drop, target, `"deleted":true`)
	f.run(metadata, `{"collection":"demo","id":7,"metadata":{"z":true}}`, `"accepted":true`)
	f.requestHas(`"points":[7]`, `"payload":{"z":true}`)
	f.verify(9)
	f.denied(get, `{"collection":"demo","ids":[-1]}`)
	f.denied(get, `{"collection":"demo","ids":["invalid"]}`)
	f.denied(create, target)
	f.denied(query, `{"collection":"demo","text":"hello"}`)
	f.denied(remove, `{"collection":"demo","filter":{"a/b":"bad"}}`)
}

// qdrantServer answers the server probe, lists collections with the given
// answer and accepts upserts with the given answer.
func qdrantServer(t *testing.T, collections, upserted string) *fixture {
	return setup(t, "qdrant", `{"url":"https://db.example:6333"}`, "api-key", "token-secret", func(method, url string, b object) (int, string) {
		switch method + " " + url {
		case "GET /":
			return 200, `{"title":"Qdrant","version":"1.13"}`
		case "GET /collections":
			return 200, collections
		case "POST /collections/demo/points":
			return 200, `{"result":[]}`
		case "PUT /collections/demo/points?wait=true":
			return 200, upserted
		}
		return 0, ""
	})
}

// An answer with more values than the JSON budget allows is refused with the
// budget's message, by a read and by the connection test.
func TestQdrantRefusesDenseAnswer(t *testing.T) {
	f := qdrantServer(t, dense(`{"result":{"collections":[`, `{"a":0}`, `]}}`, 6<<20), "")
	if _, err := f.Execute(f.Context(), f.session, f.params(list, `{}`)); err == nil || err.Error() != string(jsonbudget.ErrTooLarge) {
		t.Fatal(err)
	}
	if r := f.Test(f.Context(), f.session, gpp.TestParams{Connection: f.conn}); r.OK || r.Error == nil || r.Error.Message != string(jsonbudget.ErrTooLarge) {
		t.Fatal(r.Error)
	}
}

// A listing within the budget can still hold millions of entries. Those that
// are not objects are skipped, the rows stop past maxListed, and every reader
// of the list says it was cut.
func TestQdrantListingCap(t *testing.T) {
	var named strings.Builder
	for i := range maxListed + 50 {
		fmt.Fprintf(&named, `,{"name":"c%d"}`, i)
	}
	f := qdrantServer(t, dense(`{"result":{"collections":[`, `0`, named.String()+`]}}`, 2<<20), "")
	p := f.params(list, `{}`)
	p.Limits.MaxResponseBytes = 4 << 20
	var res gpp.ToolResult
	var err error
	n := allocated(func() { res, err = f.Execute(f.Context(), f.session, p) })
	out := object{}
	if v, e := decode(res.StructuredContent); err == nil && e == nil {
		out = obj(v)
	}
	listed := arr(out["collections"])
	if err != nil || len(listed) != maxListed || str(obj(listed[maxListed-1])["name"]) != fmt.Sprintf("c%d", maxListed-1) || !strings.Contains(str(out["note"]), "only the first 10000 were read") {
		t.Fatal(err, len(listed), out["note"])
	}
	if n > 256<<20 {
		t.Fatalf("allocated %d MiB", n>>20)
	}
	r := f.Test(f.Context(), f.session, gpp.TestParams{Connection: f.conn})
	if !r.OK || len(r.Checks) != 2 || !strings.Contains(r.Checks[1].Detail, "10000 collections agents may use. Qdrant listed more than 10000 collections") {
		t.Fatalf("%+v %+v", r.Error, r.Checks)
	}
	sug := f.Suggest(f.Context(), f.session, gpp.SuggestParams{Connection: f.conn, Scope: gpp.SuggestScopeService})
	if len(sug.Fields["/collections"].Options) != maxListed || !strings.Contains(strings.Join(sug.Notes, " "), "only the first 10000 were read") {
		t.Fatal(len(sug.Fields["/collections"].Options), sug.Notes)
	}
	// A configured name past the cut may exist, so it is not called missing.
	f.conn.Config = []byte(`{"url":"https://db.example:6333","collections":["c10049"]}`)
	sug = f.Suggest(f.Context(), f.session, gpp.SuggestParams{Connection: f.conn, Scope: gpp.SuggestScopeService})
	if strings.Contains(strings.Join(sug.Notes, " "), "missing") {
		t.Fatal(sug.Notes)
	}
}

// A write whose answer the JSON budget refuses may have been applied, so its
// outcome stays unknown rather than reading as the budget's advice.
func TestQdrantWriteOverBudgetIsUnknown(t *testing.T) {
	f := qdrantServer(t, `{"result":{"collections":[{"name":"demo"}]}}`, `{"result":`+strings.Repeat("[", 600)+strings.Repeat("]", 600)+`}`)
	_, err := f.Execute(f.Context(), f.session, f.approval(upsert, `{"collection":"demo","records":[{"id":7,"vector":[1,2]}]}`))
	if err == nil || err.Error() != "The outcome of the change is unknown. Check the store before retrying." {
		t.Fatal(err)
	}
}
