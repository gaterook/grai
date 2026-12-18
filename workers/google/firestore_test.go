package google

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

func identityMask(_ context.Context, p json.RawMessage) (json.RawMessage, error) { return p, nil }

func TestFirestoreEmulator(t *testing.T) {
	base := os.Getenv("GRAI_FIRESTORE_TEST_URL")
	if base == "" {
		t.Skip("set GRAI_FIRESTORE_TEST_URL to a disposable local Firestore emulator")
	}
	coll := fmt.Sprintf("orders%d", time.Now().UnixNano())
	f := setup(t, "firestore", obj{"project": "sample-project", "advanced": obj{"emulator": base}, "collections": []string{coll}}, nil)
	f.s.Mask = identityMask
	f.s.Do = func(r *http.Request) (*http.Response, error) {
		if !strings.HasPrefix(r.URL.String(), base+"/") || r.Header.Get("Authorization") != "Bearer owner" {
			t.Fatalf("unexpected emulator request: %s", r.URL)
		}
		client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, e := client.Do(r)
		if e == nil && resp.StatusCode >= 400 {
			defer resp.Body.Close()
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
			t.Fatalf("Firestore emulator: %s %s", r.URL, data)
		}
		return resp, e
	}
	f.check()
	a, b := coll+"/alice", coll+"/bob"
	f.run("write", obj{"operation": "create", "document": a, "fields": obj{"price": 2, "nested": obj{"x": true}, "tags": []string{"green"}, "at": obj{"timestampValue": "2025-02-01T00:00:00Z"}}})
	f.run("write", obj{"operation": "set", "document": b, "fields": obj{"price": 5, "owner": obj{"referenceValue": a}}})
	f.run("write", obj{"operation": "update", "document": a, "fields": obj{"price": 3}})
	f.run("write", obj{"operation": "set", "merge": true, "document": a, "fields": obj{"x.y": 1}})
	if data := f.json("get_document", obj{"document": a}); at(data, "document", "fields", "nested", "x") != true || at(data, "document", "fields", "price") != 3.0 || at(data, "document", "fields", "x.y") != 1.0 {
		t.Fatalf("doc: %v", data)
	}
	if data := f.json("list_collections", nil); len(array(data["collections"])) != 1 {
		t.Fatalf("list: %v", data)
	}
	args := obj{"collection": coll, "where": []obj{{"field": "price", "op": ">", "value": 0}}, "orderBy": []obj{{"field": "price", "direction": "desc"}}, "limit": 1}
	data := f.json("query", args)
	docs := array(data["documents"])
	if len(docs) != 1 || text(docs[0], "path") != b || text(docs[0], "fields", "owner") != a || str(data["nextCursor"]) == "" {
		t.Fatalf("page 1: %v", data)
	}
	args["cursor"] = data["nextCursor"]
	f.owner = "eve"
	f.reject("query", args)
	f.owner = "alice"
	if data = f.json("query", args); len(array(data["documents"])) != 1 || text(array(data["documents"])[0], "path") != a || data["nextCursor"] != nil {
		t.Fatalf("page 2: %v", data)
	}
	if data = f.json("query", obj{"collection": coll, "where": []obj{{"field": "__name__", "op": "in", "value": []string{"alice"}}}}); data["count"] != 1.0 {
		t.Fatalf("filter: %v", data)
	}
	data = f.json("count", obj{"collectionGroup": coll, "aggregations": []obj{{"op": "count"}, {"op": "sum", "field": "price"}, {"op": "avg", "field": "price"}}})
	aggs := array(data["aggregations"])
	if len(aggs) != 3 || at(aggs[0], "value") != 2.0 || at(aggs[1], "value") != 8.0 || at(aggs[2], "value") != 4.0 {
		t.Fatalf("agg: %v", data)
	}
	data = f.json("batch_write", obj{"writes": []obj{{"operation": "delete", "document": a}, {"operation": "delete", "document": b}}})
	if data["committed"] != true || at(data, "operations", "delete") != 2.0 {
		t.Fatal(data)
	}
	if data = f.json("get_document", obj{"document": b}); data["found"] != false {
		t.Fatal(data)
	}
}

func TestFirestoreAdmin(t *testing.T) {
	const db = "projects/sample-project/databases/users"
	const root = db + "/collectionGroups/orders/indexes"
	const release = "projects/sample-project/releases/cloud.firestore/users"
	const name = "projects/sample-project/rulesets/abcd"
	f := setup(t, "firestore", obj{"project": "sample-project", "database": "users"}, func(r *http.Request) *http.Response {
		path := strings.TrimPrefix(r.URL.Path, "/v1/")
		switch r.Method + " " + path {
		case "GET " + root:
			return response(200, obj{"indexes": []obj{{"name": root + "/id", "state": "READY", "fields": []obj{{"fieldPath": "price"}}}}})
		case "POST " + root:
			var data obj
			if json.NewDecoder(r.Body).Decode(&data) != nil || data["queryScope"] != "COLLECTION_GROUP" || text(array(data["fields"])[1], "arrayConfig") != "CONTAINS" {
				t.Fatal(data)
			}
			return response(200, obj{})
		case "DELETE " + root + "/id":
			return response(200, obj{})
		case "GET " + release:
			return response(200, obj{"name": release, "rulesetName": name})
		case "GET " + name:
			return response(200, obj{"name": name, "source": obj{"files": []obj{{"name": "firestore.rules", "content": "rules"}}}})
		case "POST projects/sample-project:test":
			return response(200, obj{"issues": []obj{{"severity": "ERROR"}}})
		case "GET projects/sample-project/databases":
			return response(200, obj{"databases": []obj{{"name": db}}})
		case "POST " + db + "/documents:listCollectionIds":
			return response(200, obj{"collectionIds": []string{"orders"}})
		case "POST " + db + "/documents:runAggregationQuery":
			return response(200, []obj{{"result": obj{"aggregateFields": obj{"gross": obj{"integerValue": "123"}}}}})
		default:
			t.Fatalf("unexpected %s %s", r.Method, r.URL)
		}
		return nil
	})
	if len(f.d.Tools) != 11 {
		t.Fatal(f.d.Tools)
	}
	f.check()
	if v := f.d.Suggest(f.ctx, f.s, gpp.SuggestParams{Connection: f.c, Scope: gpp.SuggestScopeService}); len(v.Fields["/database"].Options) != 1 || len(v.Fields["/collections"].Options) != 1 {
		t.Fatal(v)
	}
	if v := f.json("list_indexes", obj{"collectionGroup": "orders"}); text(array(v["indexes"])[0], "indexId") != "id" {
		t.Fatal(v)
	}
	f.run("create_index", obj{"collectionGroup": "orders", "queryScope": "COLLECTION_GROUP", "fields": []obj{{"fieldPath": "price", "mode": "DESCENDING"}, {"fieldPath": "tags", "mode": "CONTAINS"}}})
	f.run("delete_index", obj{"collectionGroup": "orders", "indexId": "id"})
	if v := f.json("read_rules", nil); v["ruleset"] != name || len(array(v["files"])) != 1 {
		t.Fatal(v)
	}
	if v := f.json("check_rules", obj{"source": "invalid"}); v["valid"] != false {
		t.Fatal(v)
	}
	f.s.Mask = func(_ context.Context, p json.RawMessage) (json.RawMessage, error) {
		if string(p) != string(raw(obj{"salary": obj{"total": 123}})) {
			t.Fatalf("unexpected mask input %s", p)
		}
		return raw(obj{"salary": "‹masked›"}), nil
	}
	v := f.json("count", obj{"collection": "orders", "aggregations": []obj{{"op": "sum", "field": "salary.total", "alias": "gross"}}})
	if at(array(v["aggregations"])[0], "value") != "‹masked›" {
		t.Fatal(v)
	}
}

func TestFirestoreGuardrails(t *testing.T) {
	f := setup(t, "firestore", obj{"project": "sample-project", "collections": []string{"users/*/orders", "/public"}}, func(*http.Request) *http.Response { t.Fatal("unexpected request"); return nil })
	f.reject("read_rules", nil)
	f.reject("get_document", obj{"document": "users/a/private/id"})
	f.reject("query", obj{"collectionGroup": "orders"})
	f.reject("list_indexes", obj{"collectionGroup": "public"})
	f.reject("query", obj{"collection": "users/alice/public"})
	f.reject("query", obj{"collection": "public", "where": []obj{{"field": "foo.", "op": "==", "value": 2}}})
	f.reject("query", obj{"collection": "public", "where": []obj{{"field": "foo", "op": ">", "value": nil}}})
	f.reject("query", obj{"collection": "public", "where": []obj{{"field": "foo", "op": "==", "value": obj{"referenceValue": "projects/other/db/x"}}}})
	f.reject("count", obj{"collection": "public", "aggregations": []obj{{"op": "count", "upTo": 100001}}})
	write := obj{"operation": "delete", "document": "users/alice/orders/1"}
	f.reject("write", write)
	p := f.approve(f.params("write", write))
	p.Arguments = raw(obj{"operation": "delete", "document": "users/bob/orders/2"})
	if _, e := f.d.Execute(f.ctx, f.s, p); e == nil {
		t.Fatal("changed write accepted")
	}
	cls := f.d.Classify(gpp.ClassifyParams{Connection: f.c, Call: gpp.ToolCall{Tool: "firestore_batch_write", Arguments: raw(obj{"writes": []obj{write, write}})}})
	if cls.Kind != gpp.ClassificationDeny {
		t.Fatal("duplicate document accepted")
	}
}
