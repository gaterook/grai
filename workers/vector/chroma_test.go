package vector

import (
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

func TestChroma(t *testing.T) {
	const path = "/api/v2/tenants/acme/databases/docs/collections"
	const id = "34567890-1234-1234-1234-123456789abc"
	const rec = path + "/" + id
	currentID := id
	empty := false
	f := setup(t, "chroma", `{"url":"https://db.example","tenant":"acme","database":"docs","collections":["demo*"]}`, "X-Chroma-Token", "token-secret", func(method, url string, b object) (int, string) {
		switch method + " " + url {
		case "GET /api/v2/heartbeat":
			return 200, "{}"
		case "GET /api/v2/auth/identity":
			return 200, `{"tenant":"acme","databases":["docs"]}`
		case "GET " + path + "?limit=1000":
			return 200, `[{"name":"demo","dimension":2},{"name":"other"}]`
		case "GET " + path + "/demo":
			return 200, `{"id":"` + currentID + `","configuration_json":{"hnsw":{"space":"cosine"}}}`
		case "GET " + path + "/demo2":
			return 404, "{}"
		case "GET " + rec + "/count":
			return 200, "4"
		case "POST " + rec + "/get":
			if empty {
				return 200, `{"ids":[]}`
			}
			return 200, `{"ids":["A"],"documents":["doc"],"metadatas":[{"page":1}],"embeddings":[[1,2]]}`
		case "POST " + rec + "/query":
			return 200, `{"ids":[["A"]],"distances":[[0.2]],"embeddings":[[[1,2]]]}`
		case "POST " + path:
			return 201, `{"id":"new"}`
		case "POST " + rec + "/delete":
			return 200, `{"deleted":2}`
		case "DELETE " + path + "/demo", "POST " + rec + "/upsert", "POST " + rec + "/update":
			return 204, ""
		}
		return 0, ""
	})
	const target = `{"collection":"demo"}`
	const update = `{"collection":"demo","id":"A","metadata":{"page":3}}`
	const byFilter = `{"collection":"demo","filter":{"page":{"$gt":0}}}`
	f.run(list, `{"like":"d?mo"}`, `"dimension":2`, `"notListed":1`)
	f.run(describe, target, `"records":4`, `"metric":"cosine"`)
	f.run(get, `{"collection":"demo","ids":["A","B"],"includeVectors":true}`, `"missing":["B"]`, `"vector":[1,2]`, `"document":"doc"`)
	f.run(get, `{"collection":"demo","limit":1,"cursor":"1","filter":{"page":1}}`, `"nextCursor":"2"`)
	f.requestHas(`"where":{"page":{"$eq":1}}`, `"offset":1`)
	f.run(query, `{"collection":"demo","id":"A","topK":2}`, `"score":0.2`)
	f.requestHas(`"query_embeddings":[[1,2]]`, `"n_results":2`)
	f.run(create, `{"collection":"demo2","metric":"dot"}`, `"created":true`, `"id":"new"`)
	f.requestHas(`"space":"ip"`)
	f.run(upsert, `{"collection":"demo","records":[{"id":"A","vector":[1,2],"document":"hello"},{"id":"B","vector":[2,3]}]}`, `"upserted":2`)
	f.requestHas(`"documents":["hello",null]`, `"embeddings":[[1,2],[2,3]]`)
	f.run(remove, `{"collection":"demo","ids":["A"]}`, `"deleted":1`)
	f.run(remove, byFilter, `"deleted":2`)
	f.requestHas(`"where":{"page":{"$gt":0}}`)
	f.run(drop, target, `"deleted":true`)
	f.run(metadata, update, `"accepted":true`)
	f.requestHas("/update", `"metadatas":[{"page":3}]`)
	f.verify(9)

	p := f.approval(metadata, update)
	p.ApprovalID = ""
	if _, err := f.Execute(t.Context(), f.session, p); err == nil {
		t.Fatal("metadata without explicit approval")
	}
	p.ApprovalID = "yes"
	currentID = "11111111-1111-1111-1111-111111111111"
	if _, err := f.Execute(t.Context(), f.session, p); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("stale collection: %v", err)
	}
	currentID = id
	empty = true
	if f.prepare(remove, byFilter).Outcome != gpp.PreparedNoChange || f.prepare(metadata, update).Outcome != gpp.PreparedNoChange {
		t.Fatal("no-change outcome")
	}
	f.denied(get, `{"collection":"other"}`)
	f.denied(query, `{"collection":"demo","text":"bad"}`)
	f.denied(remove, `{"collection":"demo","filter":{}}`)
	f.denied(remove, `{"collection":"demo","filter":{"x":{"$exists":false}}}`)
	f.denied(remove, `{"collection":"demo","ids":["bad","bad"]}`)
	f.denied(upsert, `{"collection":"demo","records":[{"id":"A","metadata":{"x":[]}}]}`)
	f.denied(metadata, `{"collection":"demo","id":"A","metadata":{"x":1},"vector":[1]}`)
	f.denied(create, `{"collection":"demo","dimension":1}`)
}
