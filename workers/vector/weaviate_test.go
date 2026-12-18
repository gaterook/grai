package vector

import (
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

func TestWeaviate(t *testing.T) {
	const id = "12345678-1111-1111-1111-123456789abc"
	const target = `{"collection":"Docs"}`
	const schema = `{"class":"Docs","properties":[{"name":"body","dataType":["text"]},{"name":"rating","dataType":["number"]},{"name":"count","dataType":["int"]},{"name":"ref","dataType":["Other"]}],"vectorConfig":{"emb":{"vectorizer":{"model":{}}}}}`
	bad := false
	f := setup(t, "weaviate", `{"url":"https://db.example"}`, "Authorization", "Bearer token-secret", func(method, path string, b object) (int, string) {
		switch method + " " + path {
		case "GET /v1/meta":
			return 200, `{"version":"1.31"}`
		case "GET /v1/users/own-info":
			return 200, `{"username":"demo"}`
		case "GET /v1/schema":
			return 200, `{"classes":[` + schema + `]}`
		case "GET /v1/schema/Docs":
			return 200, schema
		case "GET /v1/schema/New":
			return 404, "{}"
		case "POST /v1/graphql":
			if bad {
				return 200, `{"errors":[{"message":"invalid filter"}]}`
			}
			q := str(b["query"])
			if strings.Contains(q, "Aggregate") {
				return 200, `{"data":{"Aggregate":{"Docs":[{"meta":{"count":5}}]}}}`
			}
			if strings.Contains(q, "ref ") {
				t.Fatal("selected a reference")
			}
			return 200, `{"data":{"Get":{"Docs":[{"body":"hello","_additional":{"id":"` + id + `","score":"0.9","vectors":{"emb":[1,2]}}}]}}}`
		case "POST /v1/schema", "DELETE /v1/schema/Docs":
			return 200, "{}"
		case "POST /v1/batch/objects":
			return 200, `[{"id":"` + id + `","result":{"status":"SUCCESS"}},{"id":"12345678-1111-1111-1111-123456789aaa","result":{"errors":{"error":[{"message":"bad item"}]}}}]`
		case "DELETE /v1/batch/objects", "DELETE /v1/batch/objects?tenant=team":
			return 200, `{"results":{"successful":1,"matches":1,"limit":1}}`
		}
		return 0, ""
	})
	f.run(list, `{}`, `"properties":4`, `"namedVectors":["emb"]`)
	f.run(describe, target, `"returned":false`, `"records":5`)
	f.run(get, `{"collection":"Docs","limit":1,"includeVectors":true}`, `"nextCursor":"`+id+`"`, `"vector":{"emb":[1,2]}`)
	f.run(get, `{"collection":"Docs","ids":["`+id+`","12345678-1111-1111-1111-123456789aaa"]}`, `"missing":["12345678-1111-1111-1111-123456789aaa"]`)
	f.run(get, `{"collection":"Docs","limit":1,"cursor":"2","filter":{"rating":{"$gte":3},"count":{"$in":[1,2]}}}`, `"nextCursor":"3"`)
	f.requestHas("valueNumber: 3.0", "valueInt: [1,2]", "offset: 2")
	for mode, near := range map[string]string{"keyword": "bm25", "semantic": "nearText", "hybrid": "hybrid"} {
		f.run(query, `{"collection":"Docs","text":"query","textMode":"`+mode+`","namespace":"team"}`, `"tenant":"team"`, `"score":0.9`, `"scoreKind":"score"`)
		f.requestHas(near + ": {")
	}
	f.run(query, `{"collection":"Docs","vector":[1,2],"vectorName":"emb"}`, `"body":"hello"`)
	f.requestHas("nearVector:", "targetVectors:")
	f.run(query, `{"collection":"Docs","id":"`+id+`"}`, `"id":"`+id+`"`)
	f.requestHas("nearObject:")
	f.run(create, `{"collection":"New","metric":"euclidean"}`, `"created":true`)
	f.requestHas(`"distance":"l2-squared"`)
	f.run(upsert, `{"collection":"Docs","records":[{"id":"`+id+`","vector":{"emb":[1,2]}},{"id":"12345678-1111-1111-1111-123456789aaa"}]}`, `"upserted":1`, `"error":"bad item"`)
	f.requestHas(`"vectors":{"emb":[1,2]}`)
	f.run(remove, `{"collection":"Docs","ids":["`+id+`"]}`, `"deleted":1`)
	f.requestHas(`"valueTextArray"`, `"output":"verbose"`)
	const byFilter = `{"collection":"Docs","namespace":"team","filter":{"body":{"$nin":["x"]},"rating":{"$exists":true}}}`
	f.run(remove, byFilter, `"matched":1`, `run the same delete again`)
	f.requestHas("?tenant=team", `"valueTextArray":["x"]`, `"operator":"Not"`, `"operator":"IsNull"`, `"output":"minimal"`)
	f.run(drop, target, `"deleted":true`)
	f.verify(8)
	f.denied(get, `{"collection":"bad"}`)
	f.denied(get, `{"collection":"Docs","ids":[1]}`)
	f.denied(query, `{"collection":"Docs","vector":[1],"filter":{"a b":"x"}}`)
	if f.prepare(remove, `{"collection":"Docs","filter":{"count":"hello"}}`).Outcome != gpp.PreparedReject {
		t.Fatal("type mismatch accepted")
	}
	bad = true
	if f.prepare(remove, byFilter).Outcome != gpp.PreparedReject {
		t.Fatal("GraphQL errors ignored")
	}
}

func TestWeaviatePartialFailure(t *testing.T) {
	c := &call{op: "deleteWhere", writeCredential: "secret"}
	body, _ := decode([]byte(`{"results":{"successful":1,"failed":1,"matches":2,"objects":[{"id":"id","status":"FAILED","errors":{"error":[{"message":"invalid secret"}]}}]}}`))
	out, err := weavChanged(c, body)
	if err != nil || !strings.Contains(string(raw(out)), "invalid [redacted]") {
		t.Fatalf("%v %v", out, err)
	}
	c.op = "upsert"
	c.records = []any{object{}, object{}}
	if _, err := weavChanged(c, []any{object{}}); err == nil {
		t.Fatal("accepted incomplete response")
	}
}
