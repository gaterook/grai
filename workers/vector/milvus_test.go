package vector

import (
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

func TestMilvus(t *testing.T) {
	const target = `{"collection":"docs"}`
	fail := false
	f := setup(t, "milvus", `{"url":"https://milvus.example","auth":{"method":"password","username":"viewer"}}`, "Authorization", "Bearer viewer:token-secret", func(method, url string, b object) (int, string) {
		if method != "POST" || !strings.HasPrefix(url, milvusBase) {
			return 0, ""
		}
		switch strings.TrimPrefix(url, milvusBase) {
		case "collections/list":
			return 200, `{"code":0,"data":["docs"]}`
		case "databases/list":
			return 200, `{"code":0,"data":["default","data"]}`
		case "users/describe":
			return 200, `{"code":0,"data":[{"roleName":"admin"}]}`
		case "collections/describe":
			return 200, `{"code":0,"data":{"fields":[{"name":"pk","type":"Int64","primaryKey":true},{"name":"emb","type":"FloatVector","params":[{"key":"dim","value":"2"}]},{"name":"sparse","type":"SparseFloatVector"}],"functions":[{"type":"BM25","outputFieldNames":["sparse"]}],"enableDynamicField":true}}`
		case "partitions/list":
			return 200, `{"code":0,"data":["a"]}`
		case "entities/query":
			if at(b["outputFields"], 0) == "count(*)" {
				return 200, `{"code":0,"data":[{"count(*)":5}]}`
			}
			return 200, `{"code":0,"data":[{"pk":7,"emb":[1,2],"$meta":{"x":true}}]}`
		case "entities/search":
			return 200, `{"code":200,"data":[{"id":7,"distance":0.5}]}`
		case "collections/has":
			if b["collectionName"] == "new" {
				return 200, `{"code":0,"data":{"has":false}}`
			}
			return 200, `{"code":0,"data":{"has":true}}`
		case "collections/create", "collections/drop":
			return 200, `{"code":0,"data":{}}`
		case "entities/upsert":
			return 200, `{"code":0,"data":{"upsertCount":1}}`
		case "entities/delete":
			if fail {
				return 200, `{"code":1800,"message":"token-secret"}`
			}
			return 200, `{"code":0,"data":{"deleteCount":1}}`
		}
		return 0, ""
	})
	f.run(list, `{}`, `"name":"docs"`)
	f.run(describe, target, `"primaryKey":"pk"`, `"dimension":2`, `"records":5`, `"BM25":"sparse"`)
	f.run(get, `{"collection":"docs","ids":["7",8],"includeVectors":true}`, `"missing":[8]`, `"vector":[1,2]`, `"metadata":{"x":true}`)
	f.requestHas(`"filter":"pk in [7, 8]"`)
	f.run(get, `{"collection":"docs","limit":1,"filter":{"x":{"$gte":3,"$lt":5}}}`, `"nextCursor":"1"`)
	f.requestHas(`(x \u003e= 3) and (x \u003c 5)`)
	f.run(query, `{"collection":"docs","id":7,"namespace":"a"}`, `"score":0.5`, `"partition":"a"`)
	f.requestHas(`"annsField":"emb"`, `"data":[[1,2]]`, `"partitionNames":["a"]`)
	f.run(query, `{"collection":"docs","text":"hello","textMode":"keyword"}`, `"id":7`)
	f.requestHas(`"annsField":"sparse"`, `"data":["hello"]`)
	f.run(create, `{"collection":"new","dimension":2,"metric":"euclidean"}`, `"created":true`)
	f.requestHas(`"metricType":"L2"`, `"autoId":false`)
	f.run(upsert, `{"collection":"docs","records":[{"id":"7","vector":[1,2],"metadata":{"a":1}}]}`, `"upserted":1`)
	f.requestHas(`"data":[{"a":1,"emb":[1,2],"pk":7}]`)
	f.run(remove, `{"collection":"docs","ids":[7]}`, `"deleted":1`)
	f.requestHas(`"filter":"pk in [7]"`)
	const byFilter = `{"collection":"docs","namespace":"a","filter":{"tag":"red"}}`
	f.run(remove, byFilter, `"deleted":1`)
	f.requestHas(`"filter":"tag == \"red\""`, `"partitionName":"a"`)
	f.run(drop, target, `"deleted":true`)
	f.verify(8)
	f.denied(remove, `{"collection":"docs","filter":{"x or true":1}}`)
	f.denied(metadata, target)
	if f.prepare(upsert, `{"collection":"docs","records":[{"id":7,"metadata":{"pk":8}}]}`).Outcome != gpp.PreparedReject {
		t.Fatal("primary key override")
	}
	if _, err := f.Execute(t.Context(), f.session, f.params(get, `{"collection":"docs","cursor":"16384"}`)); err == nil {
		t.Fatal("accepted invalid offset")
	}
	p := f.approval(remove, byFilter)
	fail = true
	if _, err := f.Execute(t.Context(), f.session, p); err == nil || strings.Contains(err.Error(), "token-secret") {
		t.Fatal("application error not handled safely")
	}
}
