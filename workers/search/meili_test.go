package search

import (
	"github.com/gaterook/grai/internal/gpp"
	"strings"
	"testing"
)

func TestMeilisearch(t *testing.T) {
	wrong := false
	f := setup(t, "meilisearch", `{"url":"https://demo.example","indexes":["docs*"]}`, "Authorization", "Bearer token-secret", func(method, path string, b object) (int, string) {
		switch method + " " + path {
		case "GET /indexes?limit=1000":
			return 200, `{"results":[{"uid":"docs","primaryKey":"key"}]}`
		case "GET /stats":
			return 200, `{"indexes":{"docs":{"numberOfDocuments":3}}}`
		case "GET /health":
			return 200, `{"status":"available"}`
		case "GET /version":
			return 200, `{"pkgVersion":"1.2"}`
		case "GET /indexes/docs":
			return 200, `{"primaryKey":"key"}`
		case "GET /indexes/docs/settings":
			return 200, `{"embedders":{"text":{"apiKey":"secret","dimensions":2}}}`
		case "GET /indexes/docs/stats":
			return 200, `{"numberOfDocuments":3}`
		case "GET /indexes/docs2":
			return 404, "{}"
		case "POST /indexes/docs/search":
			return 200, `{"hits":[{"key":"a","_rankingScore":0.9}],"estimatedTotalHits":3}`
		case "POST /indexes/docs/documents/fetch":
			return 200, `{"results":[{"key":"a"}]}`
		case "GET /tasks?uids=42&indexUids=docs&limit=1":
			if wrong {
				return 200, `{"results":[{"uid":42,"indexUid":"elsewhere","status":"failed"}]}`
			}
			return 200, `{"results":[{"uid":42,"indexUid":"docs","status":"succeeded","details":{"hidden":"item"}}]}`
		case "GET /tasks/42":
			return 200, `{"uid":42,"indexUid":"docs","status":"succeeded"}`
		case "PUT /indexes/docs/documents":
			return 202, `{"taskUid":42,"status":"processing"}`
		case "POST /indexes/docs/documents", "POST /indexes", "DELETE /indexes/docs", "POST /indexes/docs/documents/delete-batch", "PATCH /indexes/docs/settings":
			return 202, `{"taskUid":43,"status":"succeeded"}`
		}
		return 0, ""
	})
	f.run(list, `{}`, `"documents":3`)
	if strings.Contains(string(raw(f.run(describe, `{"index":"docs"}`, `"embedders":["text"]`))), "secret") {
		t.Fatal("leaked embedder credentials")
	}
	f.run(get, `{"index":"docs","ids":["a","b"]}`, `"missing":["b"]`)
	f.run(query, `{"index":"docs","query":"fox","filter":{"x":{"$exists":true}},"limit":1,"sort":["name"],"vector":[1,2],"vectorField":"text"}`, `"score":0.9`, `"nextOffset":1`, `"totalIsEstimate":true`)
	f.run(create, `{"index":"docs2"}`, `"primaryKey":"id"`)
	f.run(index, `{"index":"docs","mode":"merge","documents":[{"key":"a","n":1}]}`, `"applied":true`, `"task":42`)
	f.run(index, `{"index":"docs","documents":[{"key":"a","n":1}]}`, `"indexed":1`)
	f.run(remove, `{"index":"docs","ids":[123]}`, `"deleted":1`)
	f.requestHas(`["123"]`)
	f.run(settings, `{"index":"docs","settings":{"sortableAttributes":["name"]}}`, `"updated":["sortableAttributes"]`)
	f.run(drop, `{"index":"docs"}`, `"deleted":true`)
	const taskArgs = `{"index":"docs","task":42}`
	if strings.Contains(string(raw(f.run(task, taskArgs, `"status":"succeeded"`))), "details") {
		t.Fatal("unrelated task details")
	}
	f.verify(10)
	f.denied(settings, `{"index":"docs","settings":{"embedders":{"bad":{"nested":[{"url":"x"}]}}}}`)
	f.denied(get, `{"index":"docs","ids":[-1]}`)
	if f.prepare(index, `{"index":"docs","documents":[{"id":7}]}`).Outcome != gpp.PreparedReject {
		t.Fatal("missing primary key")
	}
	if f.prepare(settings, `{"index":"docs","settings":{"embedders":{"text":{"dimensions":2}}}}`).Outcome != gpp.PreparedNoChange {
		t.Fatal("expected unchanged nested setting")
	}
	wrong = true
	if _, err := f.Execute(t.Context(), f.session, f.params(task, taskArgs)); err == nil {
		t.Fatal("accepted unrelated task")
	}
}
