package search

import (
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

func TestTypesense(t *testing.T) {
	const target = `{"index":"docs"}`
	const read = `{"family":"synonyms","name":"mobile"}`
	const change = `{"family":"synonyms","name":"mobile","action":"set","value":{"items":[{"id":"term","synonyms":["phone","mobile"]}]}}`
	changed := false
	f := setup(t, "typesense", `{"url":"https://db.example"}`, "X-TYPESENSE-API-KEY", "token-secret", func(method, path string, b object) (int, string) {
		switch method + " " + strings.Split(path, "?")[0] {
		case "GET /collections":
			if changed {
				return 200, `[{"name":"elsewhere","synonym_sets":["mobile"]}]`
			}
			return 200, `[{"name":"docs","num_documents":4,"synonym_sets":["mobile"],"curation_sets":[]}]`
		case "GET /collections/docs":
			return 200, `{"name":"docs","num_documents":4,"fields":[{"name":"title","type":"string"},{"name":"vec","type":"float[]","num_dim":2}]}`
		case "GET /collections/new":
			return 404, "{}"
		case "GET /keys":
			return 200, `{"keys":[{"value_prefix":"toke","collections":["*"],"actions":["documents:search"]}]}`
		case "GET /synonym_sets/mobile":
			return 200, `{"name":"mobile","items":[]}`
		case "PUT /synonym_sets/mobile":
			return 200, `{"name":"mobile","items":[{"id":"term","synonyms":["phone","mobile"],"root":""}]}`
		case "POST /multi_search":
			return 200, `{"results":[{"hits":[{"document":{"id":"a","title":"demo"},"vector_distance":0.2}],"found":4,"facet_counts":[{"field_name":"n","counts":[{"value":"red","count":4}]}]}]}`
		case "GET /health":
			return 200, `{"ok":true}`
		case "GET /debug":
			return 403, "{}"
		case "POST /collections":
			return 201, `{"name":"new","fields":[{"name":"year","type":"int64"}]}`
		case "DELETE /collections/docs":
			return 200, `{"num_documents":4}`
		case "PATCH /collections/docs":
			return 200, "{}"
		case "POST /collections/docs/documents/import":
			return 200, "{\"success\":true}\n{\"success\":false,\"error\":\"failed\"}\n"
		case "DELETE /collections/docs/documents":
			return 200, `{"num_deleted":1}`
		}
		return 0, ""
	})
	f.run(list, `{}`, `"documents":4`)
	f.run(describe, target, `"dimension":2`)
	f.run(get, `{"index":"docs","ids":["a","b"]}`, `"missing":["b"]`)
	f.run(query, `{"index":"docs","query":"hello","vector":[1,2],"filter":{"name":"red"},"limit":1}`, `"scoreKind":"distance"`, `"nextOffset":1`, `"facets":{"n":{"red":4}}`)
	f.requestHas("vec:([1,2], k:1)", "name:=\x60red\x60", `"query_by":"title"`)
	f.run(create, `{"index":"new","fields":[{"name":"year","type":"integer"}]}`, `"fields":1`)
	f.requestHas(`"type":"int64"`)
	f.run(index, `{"index":"docs","mode":"merge","documents":[{"id":1},{"id":2}]}`, `"indexed":1`, `"error":"failed"`)
	f.requestHas("action=emplace", "{\"id\":\"1\"}\n{\"id\":\"2\"}\n")
	f.run(remove, `{"index":"docs","ids":["a","b"]}`, `"deleted":1`, `"note"`)
	f.requestHas("filter_by=id%3A%5B%60a%60%2C%60b%60%5D")
	f.run(settings, `{"index":"docs","settings":{"fields":[{"name":"title","drop":true},{"name":"name","type":"string"}]}}`, `"added":["name"]`, `"dropped":["title"]`)
	f.run(drop, target, `"deleted":true`)
	f.run(shared, read, `"affectedIndexes":["docs"]`)
	f.run(updateShared, change, `"applied":true`, `"deleted":false`)
	f.verify(11)
	f.denied(query, `{"index":"docs","filter":{"title":{"$exists":true}}}`)
	f.denied(updateShared, `{"family":"curation","name":"x","action":"set","value":{"items":[{"id":"a","rule":{"query":"x","match":"contains"},"includes":[{"id":"A","position":0}]}]}}`)
	if f.prepare(settings, `{"index":"docs","settings":{"fields":[{"name":"absent","drop":true}]}}`).Outcome != gpp.PreparedReject {
		t.Fatal("unknown field accepted")
	}
	p := f.approval(updateShared, change)
	changed = true
	if _, err := f.Execute(t.Context(), f.session, p); err == nil {
		t.Fatal("changed scope accepted")
	}
	f.conn.Config = raw(object{"url": "https://db.example", "indexes": []string{"docs"}})
	f.denied(updateShared, change)
	if _, err := f.Execute(t.Context(), f.session, f.params(shared, read)); err == nil {
		t.Fatal("revealed an unlisted binding")
	}
}

func TestTypesenseBatchFailureRedactsKey(t *testing.T) {
	c := &call{tool: index, writeCredential: "secret", docs: []any{object{"id": "a"}, object{"id": "b"}}}
	results := []byte(`{"success":true}
{"success":false,"error":"invalid secret"}`)
	out, err := typesChanged(c, results)
	if err != nil || !strings.Contains(string(raw(out)), "invalid [redacted]") {
		t.Fatalf("%v %v", out, err)
	}
}
