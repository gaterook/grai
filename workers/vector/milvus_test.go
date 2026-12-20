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

// milvusDeletes is a Milvus store whose collection docs answers a delete with
// the answer that *answer holds.
func milvusDeletes(t *testing.T, answer *string) *fixture {
	return setup(t, "milvus", `{"url":"https://milvus.example","auth":{"method":"password","username":"viewer"}}`, "Authorization", "Bearer viewer:token-secret", func(method, url string, b object) (int, string) {
		switch strings.TrimPrefix(url, milvusBase) {
		case "collections/describe":
			return 200, `{"code":0,"data":{"fields":[{"name":"pk","type":"Int64","primaryKey":true},{"name":"emb","type":"FloatVector","params":[{"key":"dim","value":"2"}]}]}}`
		case "collections/has":
			return 200, `{"code":0,"data":{"has":true}}`
		case "entities/query":
			return 200, `{"code":0,"data":[{"count(*)":5}]}`
		case "entities/delete":
			return 200, *answer
		}
		return 0, ""
	})
}

// The summary of an approved delete by ids quotes the deleteCount Milvus
// answers, as its result does. Milvus counts the keys the delete names, so a
// count below 0 or above the ids sent does not describe this delete, and the
// summary keeps the number of ids sent, as it does for a count that is not an
// integer and when Milvus answers none.
func TestMilvusDeleteSummary(t *testing.T) {
	var answer string
	f := milvusDeletes(t, &answer)
	for _, tc := range []struct{ name, count, summary, deleted string }{
		{"a count", `1`, "Deleted 1 record from docs.", `"deleted":1`},
		{"nothing deleted", `0`, "Deleted 0 records from docs.", `"deleted":0`},
		{"every id", `2`, "Deleted 2 records from docs.", `"deleted":2`},
		{"a negative count", `-1`, "Deleted 2 records from docs.", `"deleted":-1`},
		{"more than the ids sent", `3`, "Deleted 2 records from docs.", `"deleted":3`},
		{"int64 max", `9223372036854775807`, "Deleted 2 records from docs.", `"deleted":9223372036854775807`},
		{"a fraction", `1.5`, "Deleted 2 records from docs.", `"deleted":1.5`},
		{"a string", `"1"`, "Deleted 2 records from docs.", `"deleted":"1"`},
		{"an object", `{"n":1}`, "Deleted 2 records from docs.", `"deleted":{"n":1}`},
		{"no count", ``, "Deleted 2 records from docs.", `"deleted":2`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer = `{"code":0,"data":{"deleteCount":` + tc.count + `}}`
			if tc.count == "" {
				answer = `{"code":0,"data":{}}`
			}
			res, err := f.Execute(t.Context(), f.session, f.approval(remove, `{"collection":"docs","ids":[7,8]}`))
			if err != nil || len(res.Content) != 1 || res.Content[0].Text == nil || *res.Content[0].Text != tc.summary || !strings.Contains(string(res.StructuredContent), tc.deleted) {
				t.Fatalf("err %v, content %+v, result %s", err, res.Content, res.StructuredContent)
			}
		})
	}
	// A delete by filter has no upper bound, so its summary quotes any count
	// of 0 or more, however large, and leaves out a negative one.
	const matched = "Deleted the records of docs that matched the filter"
	for _, tc := range []struct{ count, summary string }{
		{`0`, matched + " (0 records)."},
		{`1`, matched + " (1 record)."},
		{`10000`, matched + " (10000 records)."},
		{`9223372036854775807`, matched + " (9223372036854775807 records)."},
		{`-1`, matched + "."},
		{`1.5`, matched + "."},
	} {
		answer = `{"code":0,"data":{"deleteCount":` + tc.count + `}}`
		res, err := f.Execute(t.Context(), f.session, f.approval(remove, `{"collection":"docs","filter":{"tag":"red"}}`))
		if err != nil || len(res.Content) != 1 || res.Content[0].Text == nil || *res.Content[0].Text != tc.summary {
			t.Fatalf("filter, count %s: err %v, content %+v, result %s", tc.count, err, res.Content, res.StructuredContent)
		}
	}
}

// Reading the deleteCount of an approved delete costs the same however large
// the value is. A dense list as the count costs about 6 bytes more for each
// byte of the answer than the same list in a field the worker ignores, which
// is what echoing it into the result costs; formatting it to read it cost
// about 20. The bound, 12, is twice the echo.
func TestMilvusDenseDeleteCount(t *testing.T) {
	const size = 512 << 10
	var answer string
	f := milvusDeletes(t, &answer)
	p := f.approval(remove, `{"collection":"docs","ids":[7,8]}`)
	cost := func(prefix, suffix string) (uint64, string) {
		answer = dense(prefix, `{}`, suffix, size)
		var res gpp.ToolResult
		var err error
		n := leastAllocated(func() { res, err = f.Execute(t.Context(), f.session, p) })
		if err != nil || len(res.Content) != 1 || res.Content[0].Text == nil {
			t.Fatalf("err %v, content %+v", err, res.Content)
		}
		return n, *res.Content[0].Text
	}
	ignored, _ := cost(`{"code":0,"data":{"deleteCount":1,"ignored":[`, `]}}`)
	counted, summary := cost(`{"code":0,"data":{"deleteCount":[`, `]}}`)
	if summary != "Deleted 2 records from docs." {
		t.Fatal(summary)
	}
	if extra := int64(counted) - int64(ignored); extra > 12*size {
		t.Fatalf("a dense count allocated %d bytes more than an ignored field (%.1f per answer byte)", extra, float64(extra)/size)
	}
}
