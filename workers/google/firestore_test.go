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
	"github.com/gaterook/grai/internal/workertest"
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
	// The policy names the field as an answer with documents shows it, or alone.
	for field, want := range map[string]any{"salary": "‹masked›", "salary.total": "‹masked›", "documents.fields.salary": "‹masked›", "total": "‹masked›", "gross": 123.0, "documents.total": 123.0} {
		f.s.Mask = workertest.Mask(gpp.EnvDev, field)
		v := f.json("count", obj{"collection": "orders", "aggregations": []obj{{"op": "sum", "field": "salary.total", "alias": "gross"}}})
		if got := at(array(v["aggregations"])[0], "value"); got != want {
			t.Errorf("a policy that names %s: %v, want %v", field, got, want)
		}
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

// Exercise the public driver with Firestore's production REST payloads using
// only local responses, including OAuth, typed values and a sealed cursor.
func TestFirestoreDocuments(t *testing.T) {
	const root = "projects/sample-project/databases/users/documents"
	const a, b = root + "/orders/a", root + "/orders/b"
	const stamp = "2026-01-01T00:00:00Z"
	var saved obj
	other := obj{"name": b, "fields": obj{"price": obj{"integerValue": "5"}, "owner": obj{"referenceValue": a}}}
	commits, queries := 0, 0
	f := setup(t, "firestore", obj{"project": "sample-project", "database": "users", "collections": []string{"orders"}}, func(r *http.Request) *http.Response {
		if r.Method != "POST" || r.URL.Host != "firestore.googleapis.com" || r.Header.Get("Content-Type") != "application/json" {
			t.Fatal(r.Method, r.URL)
		}
		var body obj
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		switch r.URL.Path {
		case "/v1/" + root + ":listCollectionIds":
			if body["pageSize"] != float64(100) {
				t.Fatal(body)
			}
			return response(200, obj{"collectionIds": []string{"private", "orders"}})
		case "/v1/" + root + ":commit":
			commits++
			writes := array(body["writes"])
			if commits == 1 {
				if len(writes) != 1 || at(writes[0], "currentDocument", "exists") != false {
					t.Fatal(body)
				}
				saved = object(at(writes[0], "update"))
				if saved["name"] != a || text(saved, "fields", "price", "integerValue") != "2" || at(saved, "fields", "nested", "mapValue", "fields", "valid", "booleanValue") != true {
					t.Fatal(saved)
				}
				return response(200, obj{"commitTime": stamp, "writeResults": []obj{{"updateTime": stamp}}})
			}
			if commits != 2 || len(writes) != 2 || at(writes[0], "delete") != a || at(writes[0], "currentDocument", "exists") != true || at(writes[1], "update", "name") != b || at(writes[1], "currentDocument", "exists") != true || string(raw(at(writes[1], "updateMask", "fieldPaths"))) != `["price"]` {
				t.Fatal(body)
			}
			saved = nil
			return response(200, obj{"commitTime": stamp, "writeResults": []obj{{}, {"updateTime": stamp}}})
		case "/v1/" + root + ":batchGet":
			if docs := array(body["documents"]); len(docs) != 1 || docs[0] != a {
				t.Fatal(body)
			}
			if saved == nil {
				return response(200, []obj{{"missing": a, "readTime": stamp}})
			}
			return response(200, []obj{{"found": saved, "readTime": stamp}})
		case "/v1/" + root + ":runQuery":
			queries++
			query := object(body["structuredQuery"])
			from, order := array(query["from"]), array(query["orderBy"])
			if len(from) != 1 || text(from[0], "collectionId") != "orders" || query["limit"] != float64(2) || len(order) != 2 || text(order[0], "direction") != "DESCENDING" || text(order[1], "field", "fieldPath") != "__name__" || text(query, "where", "fieldFilter", "op") != "GREATER_THAN" {
				t.Fatal(body)
			}
			if queries == 1 {
				if query["startAt"] != nil {
					t.Fatal(body)
				}
				return response(200, []obj{{"document": other, "readTime": stamp}, {"document": saved, "readTime": stamp}})
			}
			values := array(at(query, "startAt", "values"))
			if queries != 2 || len(values) != 2 || text(values[0], "integerValue") != "5" || text(values[1], "referenceValue") != b || at(query, "startAt", "before") != false {
				t.Fatal(body)
			}
			return response(200, []obj{{"document": saved, "readTime": stamp}})
		default:
			t.Fatal(r.URL)
			return nil
		}
	})
	f.s.Mask = identityMask
	if ids := array(f.json("list_collections", nil)["collections"]); len(ids) != 1 || ids[0] != "orders" {
		t.Fatal(ids)
	}
	create := obj{"operation": "create", "document": "orders/a", "fields": obj{"price": 2, "nested": obj{"valid": true}}}
	f.reject("write", create)
	if v := f.json("write", create); v["committed"] != true || v["updateTime"] != stamp || commits != 1 {
		t.Fatal(v)
	}
	doc := obj{"document": "orders/a"}
	if v := f.json("get_document", doc); v["found"] != true || at(v, "document", "fields", "price") != float64(2) || at(v, "document", "fields", "nested", "valid") != true {
		t.Fatal(v)
	}
	args := obj{"collection": "orders", "where": []obj{{"field": "price", "op": ">", "value": 0}}, "orderBy": []obj{{"field": "price", "direction": "desc"}}, "limit": 1}
	page := f.json("query", args)
	if docs := array(page["documents"]); len(docs) != 1 || text(docs[0], "path") != "orders/b" || text(docs[0], "fields", "owner") != "orders/a" || page["nextCursor"] == nil {
		t.Fatal(page)
	}
	args["cursor"] = page["nextCursor"]
	f.owner = "other"
	f.reject("query", args)
	f.owner = "alice"
	page = f.json("query", args)
	if docs := array(page["documents"]); len(docs) != 1 || text(docs[0], "path") != "orders/a" || page["nextCursor"] != nil || queries != 2 {
		t.Fatal(page)
	}
	batch := obj{"writes": []obj{{"operation": "delete", "document": "orders/a"}, {"operation": "update", "document": "orders/b", "fields": obj{"price": 6}}}}
	f.reject("batch_write", batch)
	if v := f.json("batch_write", batch); v["committed"] != true || at(v, "operations", "delete") != float64(1) || at(v, "operations", "update") != float64(1) || commits != 2 {
		t.Fatal(v)
	}
	if v := f.json("get_document", doc); v["found"] != false || v["path"] != "orders/a" {
		t.Fatal(v)
	}
}
