package vector

import "testing"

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
