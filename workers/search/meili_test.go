package search

import (
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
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

// meiliServer answers the probes of a connection test, lists indexes with the
// given answer and accepts new documents with the given answer.
func meiliServer(t *testing.T, indexes, written string) *fixture {
	return setup(t, "meilisearch", `{"url":"https://demo.example"}`, "Authorization", "Bearer token-secret", func(method, path string, b object) (int, string) {
		switch method + " " + path {
		case "GET /indexes?limit=1000":
			return 200, indexes
		case "GET /stats":
			return 200, `{"indexes":{}}`
		case "GET /health":
			return 200, `{"status":"available"}`
		case "GET /version":
			return 200, `{"pkgVersion":"1.2"}`
		case "GET /indexes/docs":
			return 200, `{"primaryKey":"key"}`
		case "POST /indexes/docs/documents/fetch":
			return 200, `{"results":[]}`
		case "POST /indexes/docs/documents":
			return 202, written
		}
		return 0, ""
	})
}

// An answer with more values than the JSON budget allows is refused with the
// budget's message, by a read and by the connection test.
func TestMeilisearchRefusesDenseAnswer(t *testing.T) {
	f := meiliServer(t, dense(`{"results":[`, `{"a":0}`, `]}`, 6<<20), "")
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
func TestMeilisearchListingCap(t *testing.T) {
	f := meiliServer(t, dense(`{"results":[`, `0`, named(`{"uid":"docs%d"}`)+`]}`, 2<<20), "")
	p := f.params(list, `{}`)
	p.Limits.MaxResponseBytes = 4 << 20
	var res gpp.ToolResult
	var err error
	n := allocated(func() { res, err = f.Execute(f.Context(), f.session, p) })
	out := object{}
	if v, e := decode(res.StructuredContent); err == nil && e == nil {
		out = obj(v)
	}
	listed := arr(out["indexes"])
	if err != nil || len(listed) != maxListed || str(obj(listed[maxListed-1])["name"]) != "docs9999" || !strings.Contains(str(out["note"]), "only the first 10000 were read") {
		t.Fatal(err, len(listed), out["note"])
	}
	if n > 256<<20 {
		t.Fatalf("allocated %d MiB", n>>20)
	}
	r := f.Test(f.Context(), f.session, gpp.TestParams{Connection: f.conn})
	detail := ""
	for _, c := range r.Checks {
		if c.Name == "indexes" {
			detail = c.Detail
		}
	}
	if !r.OK || !strings.Contains(detail, "10000 indexes agents may use. Meilisearch listed more than 10000 indexes") {
		t.Fatalf("%+v %+v", r.Error, r.Checks)
	}
	sug := f.Suggest(f.Context(), f.session, gpp.SuggestParams{Connection: f.conn, Scope: gpp.SuggestScopeService})
	if len(sug.Fields["/indexes"].Options) != maxListed || !strings.Contains(strings.Join(sug.Notes, " "), "only the first 10000 were read") {
		t.Fatal(len(sug.Fields["/indexes"].Options), sug.Notes)
	}
	// A configured name past the cut may exist, so it is not called missing.
	f.conn.Config = []byte(`{"url":"https://demo.example","indexes":["docs10049"]}`)
	sug = f.Suggest(f.Context(), f.session, gpp.SuggestParams{Connection: f.conn, Scope: gpp.SuggestScopeService})
	if strings.Contains(strings.Join(sug.Notes, " "), "No index named") {
		t.Fatal(sug.Notes)
	}
}

// A write whose answer the JSON budget refuses may have been applied, so its
// outcome stays unknown rather than reading as the budget's advice.
func TestMeilisearchWriteOverBudgetIsUnknown(t *testing.T) {
	f := meiliServer(t, `{"results":[{"uid":"docs"}]}`, `{"taskUid":`+strings.Repeat("[", 600)+strings.Repeat("]", 600)+`}`)
	_, err := f.Execute(f.Context(), f.session, f.approval(index, `{"index":"docs","documents":[{"key":"a","n":1}]}`))
	if err == nil || err.Error() != "The outcome is unknown. Check the engine before retrying." {
		t.Fatal(err)
	}
}
