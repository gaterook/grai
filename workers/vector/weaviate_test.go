package vector

import (
	"fmt"
	"slices"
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

// An approved delete's answer within the write cap can list hundreds of
// thousands of tiny elements, and each listed failure would become a row.
// Elements that are not objects are skipped, an answer that lists more objects
// than the delete could match leaves the outcome unknown, and failures past
// maxListed are not listed, so a dense answer costs about what decoding it
// costs and gives a small result.
func TestWeaviateDenseDeleteAnswers(t *testing.T) {
	const id = "12345678-1111-1111-1111-123456789abc"
	var answer string
	f := setup(t, "weaviate", `{"url":"https://db.example"}`, "Authorization", "Bearer token-secret", func(method, path string, b object) (int, string) {
		switch method + " " + path {
		case "GET /v1/schema/Docs":
			return 200, `{"class":"Docs","properties":[{"name":"body","dataType":["text"]}]}`
		case "POST /v1/graphql":
			if strings.Contains(str(b["query"]), "Aggregate") {
				return 200, `{"data":{"Aggregate":{"Docs":[{"meta":{"count":5}}]}}}`
			}
			return 200, `{"data":{"Get":{"Docs":[{"_additional":{"id":"` + id + `"}}]}}}`
		case "DELETE /v1/batch/objects":
			return 200, answer
		}
		return 0, ""
	})
	byIDs := `{"collection":"Docs","ids":["` + id + `"]}`
	byFilter := `{"collection":"Docs","filter":{"body":"x"}}`
	for _, tc := range []struct {
		name, args, limit, item string
		// failed is the number of failure rows a result lists; unknown means
		// the outcome is reported unknown instead.
		failed  int
		unknown bool
	}{
		{"ids, not objects", byIDs, "1", `0`, 0, false},
		{"ids, empty objects", byIDs, "1", `{}`, 0, true},
		{"filter, not objects", byFilter, "1", `0`, 0, false},
		{"filter, empty objects", byFilter, "1", `{}`, 0, true},
		{"filter, empty objects within a large limit", byFilter, "1000000000", `{}`, maxListed, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer = dense(`{"results":{"successful":1,"matches":1,"limit":`+tc.limit+`,"objects":[`, tc.item, `]}}`, 1<<20-64)
			p := f.approval(remove, tc.args)
			var res gpp.ToolResult
			var err error
			n := allocated(func() { res, err = f.Execute(f.Context(), f.session, p) })
			if n > 128<<20 {
				t.Fatalf("allocated %d MiB", n>>20)
			}
			if tc.unknown {
				if err == nil || err.Error() != errUnknownOutcome.Error() {
					t.Fatalf("err %v, result %d bytes", err, len(res.StructuredContent))
				}
				return
			}
			v, _ := decode(res.StructuredContent)
			out := obj(v)
			if err != nil || fmt.Sprint(out["deleted"]) != "1" || len(arr(out["failed"])) != tc.failed {
				t.Fatalf("err %v, deleted %v, failed rows %d", err, out["deleted"], len(arr(out["failed"])))
			}
			if tc.failed == 0 && len(res.StructuredContent) > 1024 {
				t.Fatalf("result %d bytes", len(res.StructuredContent))
			}
			if cut := fmt.Sprintf("only the first %d are shown.", maxListed); tc.failed == maxListed && !strings.Contains(str(out["note"]), cut) {
				t.Fatal(out["note"])
			}
		})
	}
}

// A legitimate delete answer lists at most what the request could match: one
// object for each id, or, for a filter, the failures within the store's limit
// (10000 when the answer does not say). Every failure it lists is kept, and
// only failures past maxListed go unlisted, with a note. An answer that lists
// more objects than that leaves the outcome unknown.
func TestWeaviateDeleteAnswerBounds(t *testing.T) {
	idOf := func(i int) string { return fmt.Sprintf("12345678-1111-1111-1111-%012d", i) }
	listing := func(statuses ...string) string {
		var items []string
		for i, s := range statuses {
			item := `{"id":"` + idOf(i) + `","status":"` + s + `"}`
			if s == "FAILED" {
				item = `{"id":"` + idOf(i) + `","status":"FAILED","errors":{"error":[{"message":"object is locked"}]}}`
			}
			items = append(items, item)
		}
		return strings.Join(items, ",")
	}
	failures := func(n int) string { return listing(slices.Repeat([]string{"FAILED"}, n)...) }
	ids := func(n int) []any {
		var out []any
		for i := range n {
			out = append(out, idOf(i))
		}
		return out
	}
	more := fmt.Sprintf("Weaviate listed more than %d objects it could not delete; only the first %d are shown.", maxListed, maxListed)
	for _, tc := range []struct {
		name, op string
		ids      int
		results  string
		// rows is the number of failures listed, and note the note, of a
		// result; unknown means the outcome is reported unknown instead.
		rows    int
		note    string
		unknown bool
	}{
		{"every id deleted", "delete", 3, `"matches":3,"limit":10000,"successful":3,"objects":[` + listing("SUCCESS", "SUCCESS", "SUCCESS") + `]`, 0, "", false},
		{"one id failed", "delete", 3, `"matches":3,"limit":10000,"successful":2,"failed":1,"objects":[` + listing("SUCCESS", "FAILED", "SUCCESS") + `]`, 1, "", false},
		{"one id matched nothing", "delete", 3, `"matches":2,"limit":10000,"successful":2,"objects":[` + listing("SUCCESS", "SUCCESS") + `]`, 0, "1 ids matched no object.", false},
		{"elements that are not objects", "delete", 1, `"matches":1,"successful":1,"objects":[0,"x",null,[],` + listing("SUCCESS") + `]`, 0, "", false},
		{"more objects than ids", "delete", 2, `"matches":2,"successful":2,"objects":[` + listing("SUCCESS", "SUCCESS", "SUCCESS") + `]`, 0, "", true},
		{"failures within the limit", "deleteWhere", 0, `"matches":4,"limit":4,"successful":1,"failed":3,"objects":[` + failures(3) + `]`, 3, "Weaviate deletes at most 4 objects per request, so more may match: run the same delete again for the rest.", false},
		{"failures past the limit", "deleteWhere", 0, `"matches":3,"limit":3,"successful":1,"failed":4,"objects":[` + failures(4) + `]`, 0, "", true},
		{"failures within the usual limit", "deleteWhere", 0, `"matches":10001,"successful":1,"failed":10000,"objects":[` + failures(maxListed) + `]`, maxListed, "Weaviate deletes at most 10000 objects per request, so more may match: run the same delete again for the rest.", false},
		{"failures past the usual limit", "deleteWhere", 0, `"matches":10001,"successful":1,"failed":10001,"objects":[` + failures(maxListed+1) + `]`, 0, "", true},
		{"failures past maxListed", "deleteWhere", 0, `"matches":10002,"limit":20000,"successful":1,"failed":10001,"objects":[` + failures(maxListed+1) + `]`, maxListed, more, false},
		{"failures past maxListed and more matching", "deleteWhere", 0, `"matches":20000,"limit":20000,"successful":1,"failed":10001,"objects":[` + failures(maxListed+1) + `]`, maxListed, "Weaviate deletes at most 20000 objects per request, so more may match: run the same delete again for the rest. " + more, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := decode([]byte(`{"results":{` + tc.results + `}}`))
			if err != nil {
				t.Fatal(err)
			}
			c := &call{op: tc.op, ids: ids(tc.ids), store: weaviate}
			out, err := weavChanged(c, body)
			if tc.unknown {
				if err != errUnknownOutcome {
					t.Fatal(err, out)
				}
				return
			}
			failed, _ := out["failed"].(rows)
			if err != nil || len(failed) != tc.rows || str(out["note"]) != tc.note {
				t.Fatalf("err %v, rows %d, note %q", err, len(failed), out["note"])
			}
			for _, r := range failed {
				if r["error"] != "object is locked" || !strings.HasPrefix(str(r["id"]), "12345678-1111-1111-1111-") {
					t.Fatal(r)
				}
			}
		})
	}
}

// weaviateDeletes is a Weaviate store whose class Docs holds the objects ids
// and answers a delete with the answer that *answer holds.
func weaviateDeletes(t *testing.T, answer *string, ids ...string) *fixture {
	var found []string
	for _, id := range ids {
		found = append(found, `{"_additional":{"id":"`+id+`"}}`)
	}
	return setup(t, "weaviate", `{"url":"https://db.example"}`, "Authorization", "Bearer token-secret", func(method, path string, b object) (int, string) {
		switch method + " " + path {
		case "GET /v1/schema/Docs":
			return 200, `{"class":"Docs","properties":[{"name":"body","dataType":["text"]}]}`
		case "POST /v1/graphql":
			if strings.Contains(str(b["query"]), "Aggregate") {
				return 200, `{"data":{"Aggregate":{"Docs":[{"meta":{"count":5}}]}}}`
			}
			return 200, `{"data":{"Get":{"Docs":[` + strings.Join(found, ",") + `]}}}`
		case "DELETE /v1/batch/objects":
			return 200, *answer
		}
		return 0, ""
	})
}

// An approved delete by ids reports how many records Weaviate says it deleted,
// which is fewer than the ids sent when some of them fail. Weaviate deletes at
// most one object for each id, so a count below 0 or above the ids sent does
// not describe this delete, and the summary keeps the number of ids sent. So
// it does when the answer has no integer count, and the result then leaves the
// count out rather than claim that nothing was deleted.
func TestWeaviateDeleteSummary(t *testing.T) {
	ids := []string{"12345678-1111-1111-1111-000000000000", "12345678-1111-1111-1111-000000000001"}
	var answer string
	f := weaviateDeletes(t, &answer, ids...)
	item := func(id, status string) string {
		if status == "FAILED" {
			return `{"id":"` + id + `","status":"FAILED","errors":{"error":[{"message":"object is locked"}]}}`
		}
		return `{"id":"` + id + `","status":"SUCCESS"}`
	}
	for _, tc := range []struct {
		name, first, second string
		// successful is the answer's count as JSON, left out when empty, and
		// deleted the result's, absent when empty.
		successful, deleted string
		failed              int
		want                string
	}{
		{"every id deleted", "SUCCESS", "SUCCESS", `2`, "2", 0, "Deleted 2 records from Docs."},
		{"one id failed", "SUCCESS", "FAILED", `1`, "1", 1, "Deleted 1 record from Docs."},
		{"every id failed", "FAILED", "FAILED", `0`, "0", 2, "Deleted 0 records from Docs."},
		{"a negative count", "SUCCESS", "SUCCESS", `-5`, "-5", 0, "Deleted 2 records from Docs."},
		{"more than the ids sent", "SUCCESS", "SUCCESS", `3`, "3", 0, "Deleted 2 records from Docs."},
		{"int64 max", "SUCCESS", "SUCCESS", `9223372036854775807`, "9223372036854775807", 0, "Deleted 2 records from Docs."},
		{"a fraction", "SUCCESS", "SUCCESS", `1e3`, "", 0, "Deleted 2 records from Docs."},
		{"a string", "SUCCESS", "SUCCESS", `"1"`, "", 0, "Deleted 2 records from Docs."},
		{"no count", "SUCCESS", "SUCCESS", ``, "", 0, "Deleted 2 records from Docs."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			results := fmt.Sprintf(`"failed":%d,"limit":10000,"matches":2,"objects":[%s,%s]`, tc.failed, item(ids[0], tc.first), item(ids[1], tc.second))
			if tc.successful != "" {
				results += `,"successful":` + tc.successful
			}
			answer = `{"dryRun":false,"output":"verbose","results":{` + results + `}}`
			p := f.approval(remove, `{"collection":"Docs","ids":["`+ids[0]+`","`+ids[1]+`"]}`)
			res, err := f.Execute(f.Context(), f.session, p)
			summary := ""
			if len(res.Content) == 1 && res.Content[0].Text != nil {
				summary = *res.Content[0].Text
			}
			if err != nil || summary != tc.want {
				t.Fatalf("err %v, summary %q", err, summary)
			}
			v, _ := decode(res.StructuredContent)
			out := obj(v)
			deleted, counted := out["deleted"]
			if counted != (tc.deleted != "") || counted && fmt.Sprint(deleted) != tc.deleted || len(arr(out["failed"])) != tc.failed {
				t.Fatalf("result %s", res.StructuredContent)
			}
		})
	}
	// A delete by filter has no upper bound, so its summary quotes any count of
	// 0 or more. A negative count describes no deletion, and its number is
	// left out, as for an answer with no count; the result keeps the store's
	// integer, as for a delete by ids.
	const matched = "Deleted the records of Docs that matched the filter"
	for _, tc := range []struct{ successful, summary, deleted string }{
		{``, matched + ".", ""},
		{`0`, matched + " (0 records).", "0"},
		{`1`, matched + " (1 record).", "1"},
		{`3`, matched + " (3 records).", "3"},
		{`10000`, matched + " (10000 records).", "10000"},
		{`9223372036854775807`, matched + " (9223372036854775807 records).", "9223372036854775807"},
		{`-1`, matched + ".", "-1"},
		{`-5`, matched + ".", "-5"},
		{`-9223372036854775808`, matched + ".", "-9223372036854775808"},
		{`1e3`, matched + ".", ""},
		{`"3"`, matched + ".", ""},
	} {
		results := `"failed":0,"limit":10000,"matches":3,"objects":[]`
		if tc.successful != "" {
			results += `,"successful":` + tc.successful
		}
		answer = `{"dryRun":false,"output":"minimal","results":{` + results + `}}`
		res, err := f.Execute(f.Context(), f.session, f.approval(remove, `{"collection":"Docs","filter":{"body":"x"}}`))
		if err != nil || len(res.Content) != 1 || res.Content[0].Text == nil || *res.Content[0].Text != tc.summary {
			t.Fatalf("filter, successful %s: err %v, content %+v", tc.successful, err, res.Content)
		}
		v, _ := decode(res.StructuredContent)
		deleted, counted := obj(v)["deleted"]
		if counted != (tc.deleted != "") || counted && fmt.Sprint(deleted) != tc.deleted {
			t.Fatalf("filter, successful %s: result %s", tc.successful, res.StructuredContent)
		}
	}
}

// Reading the counts of an approved delete's answer costs nothing however
// large they are. A dense list in place of any count costs no more than the
// same list in a field the worker ignores (the bound is one byte for each byte
// of the answer), and the summary keeps the number of ids sent; formatting the
// list to read it cost about 14 bytes for each byte of the answer.
func TestWeaviateDenseCounts(t *testing.T) {
	const size = 128 << 10
	ids := []string{"12345678-1111-1111-1111-000000000000", "12345678-1111-1111-1111-000000000001"}
	var answer string
	f := weaviateDeletes(t, &answer, ids...)
	p := f.approval(remove, `{"collection":"Docs","ids":["`+ids[0]+`","`+ids[1]+`"]}`)
	counts := [][2]string{{"successful", "2"}, {"matches", "2"}, {"limit", "10000"}, {"failed", "0"}}
	// cost returns what the delete allocates when its answer holds a dense list
	// under field, beside the objects and every other count.
	cost := func(field string) uint64 {
		prefix := `{"results":{"objects":[{"id":"` + ids[0] + `","status":"SUCCESS"},{"id":"` + ids[1] + `","status":"SUCCESS"}]`
		for _, c := range counts {
			if c[0] != field {
				prefix += `,"` + c[0] + `":` + c[1]
			}
		}
		answer = dense(prefix+`,"`+field+`":[`, `{}`, `]}}`, size)
		var res gpp.ToolResult
		var err error
		n := leastAllocated(func() { res, err = f.Execute(f.Context(), f.session, p) })
		if err != nil || len(res.Content) != 1 || res.Content[0].Text == nil || *res.Content[0].Text != "Deleted 2 records from Docs." {
			t.Fatalf("%s: err %v, content %+v", field, err, res.Content)
		}
		return n
	}
	ignored := cost("ignored")
	for _, c := range counts {
		extra := int64(cost(c[0])) - int64(ignored)
		if extra > size {
			t.Errorf("a dense %s allocated %d bytes more than an ignored field (%.1f per answer byte)", c[0], extra, float64(extra)/size)
		}
	}
}
