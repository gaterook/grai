package search

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

func TestAlgolia(t *testing.T) {
	const target = `{"index":"docs"}`
	const synonym = `{"index":"docs","family":"synonyms","objectID":"mobile","action":"set","value":{"type":"synonym","synonyms":["mobile","phone"]}}`
	existing := false
	f := setup(t, "algolia", `{"applicationId":"APP123","indexes":["docs*"]}`, "X-Algolia-API-Key", "token-secret", func(method, path string, b object) (int, string) {
		switch method + " " + path {
		case "GET /1/indexes?hitsPerPage=1000&page=0":
			return 200, `{"items":[{"name":"docs","entries":3},{"name":"secret"}]}`
		case "GET /1/keys/token-secret":
			return 200, `{"acl":["search"]}`
		case "GET /1/indexes/docs/settings?getVersion=2":
			return 200, `{"searchableAttributes":["name"],"hitsPerPage":2}`
		case "GET /1/indexes/docs2/settings?getVersion=2":
			return 404, "{}"
		case "POST /1/indexes/docs/query":
			return 200, `{"hits":[{"objectID":"A","_highlightResult":{},"name":"item"}],"nbHits":3,"exhaustiveNbHits":false,"facets":{"genre":{"red":1}}}`
		case "POST /1/indexes/*/objects":
			return 200, `{"results":[{"objectID":"A"},null]}`
		case "GET /1/indexes/docs/synonyms/mobile":
			if !existing {
				return 404, "{}"
			}
			return 200, `{"objectID":"mobile","type":"synonym","synonyms":["mobile","phone"]}`
		case "GET /1/indexes/docs/task/123", "GET /1/indexes/docs2/task/123":
			return 200, `{"status":"published"}`
		case "PUT /1/indexes/docs2/settings", "PUT /1/indexes/docs/settings", "PUT /1/indexes/docs/synonyms/mobile?forwardToReplicas=false", "DELETE /1/indexes/docs", "POST /1/indexes/docs/batch":
			return 200, `{"taskID":123}`
		}
		return 0, ""
	})
	f.run(list, `{}`, `"documents":3`, `"notListed":1`)
	f.run(describe, target, `"searchableAttributes":["name"]`, `"documents":3`)
	f.run(get, `{"index":"docs","ids":["A","B"],"fields":["name"]}`, `"missing":["B"]`)
	f.requestHas(`"attributesToRetrieve":["name","objectID"]`)
	page := f.run(query, `{"index":"docs","query":"name","filter":{"genre":"red","num":{"$gt":1}},"limit":1,"facets":["genre"]}`, `"nextOffset":1`, `"totalIsEstimate":true`, `"id":"A"`)
	f.requestHas(`"filters":"genre:\"red\" AND num \u003e 1"`, `"length":1`)
	if strings.Contains(string(raw(page)), "_highlightResult") {
		t.Fatal("unrequested metadata")
	}
	f.run(create, `{"index":"docs2","fields":[{"name":"name","type":"string"}]}`, `"created":true`, `"applied":true`)
	f.run(index, `{"index":"docs","mode":"merge","documents":[{"objectID":"A","name":"new"}]}`, `"indexed":1`)
	f.run(remove, `{"index":"docs","ids":["A"]}`, `"deleted":1`)
	f.run(settings, `{"index":"docs","settings":{"hitsPerPage":3}}`, `"updated":["hitsPerPage"]`)
	f.run(task, `{"index":"docs","task":123}`, `"status":"published"`)
	f.requestHas("https://app123.algolia.net/1/indexes/docs/task/")
	f.run(relevance, `{"index":"docs","family":"synonyms","objectID":"mobile"}`, `"value":null`)
	f.run(update, synonym, `"objectID":"mobile"`)
	f.run(drop, target, `"deleted":true`)
	f.verify(12)
	f.denied(describe, `{"index":"secret"}`)
	f.denied(settings, `{"index":"docs","settings":{"replicas":["hidden"]}}`)
	f.denied(query, `{"index":"docs","filter":{"$or":[{"x":1,"z":2},{"y":3}]}}`)
	f.denied(index, `{"index":"docs","documents":[{"objectID":1},{"objectID":"1"}]}`)
	f.denied(update, `{"index":"docs","family":"rules","objectID":"x","action":"set","value":{"conditions":[]}}`)
	if f.prepare(settings, `{"index":"docs","settings":{"hitsPerPage":2}}`).Outcome != gpp.PreparedNoChange {
		t.Fatal("expected unchanged settings")
	}
	p := f.approval(update, synonym)
	existing = true
	if _, err := f.Execute(t.Context(), f.session, p); err == nil {
		t.Fatal("replaced changed synonym")
	}
	if f.prepare(update, synonym).Outcome != gpp.PreparedNoChange {
		t.Fatal("expected unchanged synonym")
	}
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	if err := os.Mkdir(filepath.Join(dir, "algolia"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "algolia", "config.toml"), []byte("[one]\napplication_id = \"APP123\"\napi_key = \"secret\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	local := f.Suggest(t.Context(), f.session, gpp.SuggestParams{Connection: f.conn})
	if local.Fields["/applicationId"].Value != "APP123" || strings.Contains(string(raw(local)), "secret") {
		t.Fatal("unsafe CLI suggestion")
	}
}
