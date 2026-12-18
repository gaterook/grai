package vector

import (
	"net/http"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

func TestPinecone(t *testing.T) {
	host := "docs-123.svc.us-east-1.pinecone.io"
	protection := "disabled"
	f := setup(t, "pinecone", `{}`, "Api-Key", "token-secret", func(method, path string, b object) (int, string) {
		switch method + " " + strings.Split(path, "?")[0] {
		case "GET /indexes":
			return 200, `{"indexes":[{"name":"docs","dimension":2,"status":{"ready":true}}]}`
		case "GET /indexes/docs":
			return 200, `{"host":"` + host + `","deletion_protection":"` + protection + `","embed":{"model":"model","field_map":{"text":"body"}}}`
		case "GET /indexes/new":
			return 404, "{}"
		case "POST /describe_index_stats":
			return 200, `{"totalVectorCount":4,"namespaces":{"":{"vectorCount":2}}}`
		case "GET /vectors/list":
			return 200, `{"vectors":[{"id":"A"}],"pagination":{"next":"next-page"}}`
		case "GET /vectors/fetch", "POST /vectors/fetch_by_metadata":
			return 200, `{"vectors":{"A":{"id":"A","metadata":{"k":2},"values":[1,2],"sparseValues":{"indices":[2],"values":[3]}}}}`
		case "POST /query":
			return 200, `{"matches":[{"id":"A","score":0.3}]}`
		case "POST /records/namespaces/__default__/search":
			return 200, `{"result":{"hits":[{"_id":"A","_score":0.8,"fields":{"body":"hello","k":1}}]}}`
		case "POST /indexes":
			return 201, `{"status":{"state":"Creating","ready":false}}`
		case "POST /vectors/delete", "POST /vectors/update", "DELETE /indexes/docs", "POST /vectors/upsert", "POST /records/namespaces/team/upsert":
			return 202, "{}"
		}
		return 0, ""
	})
	do := f.session.Do
	f.session.Do = func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("X-Pinecone-API-Version") != "2025-10" {
			t.Fatal("missing API version")
		}
		if strings.HasSuffix(r.URL.Path, "/team/upsert") && r.Header.Get("Content-Type") != "application/x-ndjson" {
			t.Fatal("expected ndjson")
		}
		return do(r)
	}
	const target = `{"collection":"docs"}`
	const byFilter = `{"collection":"docs","filter":{"k":{"$exists":true}}}`
	f.run(list, `{}`, `"ready":true`)
	f.run(describe, target, `"records":4`, `"(default)":2`, `"textField":"body"`)
	f.run(get, target, `"nextCursor":"next-page"`)
	f.run(get, `{"collection":"docs","ids":["A","B"],"includeVectors":true}`, `"missing":["B"]`, `"sparseVector"`)
	f.run(get, byFilter, `"metadata":{"k":2}`)
	f.requestHas("/vectors/fetch_by_metadata")
	f.run(query, `{"collection":"docs","id":"A","namespace":"team"}`, `"score":0.3`, `"namespace":"team"`)
	f.run(query, `{"collection":"docs","text":"question"}`, `"document":"hello"`, `"metadata":{"k":1}`)
	f.run(create, `{"collection":"new","dimension":2,"metric":"dot","region":"us-east-1","cloud":"aws"}`, `"created":true`, `"ready":false`)
	f.requestHas("https://api.pinecone.io/indexes", `"metric":"dotproduct"`)
	f.run(upsert, `{"collection":"docs","records":[{"id":"A","vector":[1,2]}]}`, `"upserted":1`)
	f.requestHas("https://"+host+"/vectors/upsert", `"values":[1,2]`)
	f.run(upsert, `{"collection":"docs","namespace":"team","records":[{"id":"A","document":"hello","metadata":{"body":"no","_id":"B"}},{"id":"B","document":"hi"}]}`, `"upserted":2`)
	f.requestHas("{\"_id\":\"A\",\"body\":\"hello\"}\n{\"_id\":\"B\",\"body\":\"hi\"}\n")
	f.run(remove, `{"collection":"docs","ids":["B"]}`, `"deleted":1`)
	f.run(remove, byFilter, `"note"`)
	f.requestHas(`"filter":{"k":{"$exists":true}}`)
	f.run(metadata, `{"collection":"docs","id":"A","metadata":{"k":2}}`, `"accepted":true`)
	f.requestHas(`"setMetadata":{"k":2}`)
	f.run(drop, target, `"deleted":true`)
	f.verify(9)
	protection = "enabled"
	if f.prepare(drop, target).Outcome != gpp.PreparedReject {
		t.Fatal("ignored deletion protection")
	}
	host = "not-pinecone.example"
	if _, err := f.Execute(t.Context(), f.session, f.params(get, target)); err == nil {
		t.Fatal("untrusted data host accepted")
	}
	f.denied(create, target)
	f.denied(query, `{"collection":"docs","text":"q","textMode":"hybrid"}`)
}
