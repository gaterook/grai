package cloudflare

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestChanges(t *testing.T) {
	writes := map[string]int{}
	changedOn := "v1"
	f := setup(t, func(path string, r *http.Request) *http.Response {
		if r.Method == "GET" {
			switch path {
			case zonePath + "/dns_records":
				return success([]obj{})
			case zonePath + "/dns_records/" + record:
				return success(obj{"id": record, "name": "www.example.com", "type": "A", "modified_on": changedOn})
			case scriptPath + "/versions/" + id:
				return success(obj{"id": id})
			case scriptPath + "/deployments":
				return success(obj{"deployments": []obj{{"id": "old"}}})
			case pagesPath + "/deployments/" + id:
				return success(obj{"id": id, "environment": "production", "latest_stage": obj{"status": "success"}})
			case pagesPath:
				return success(obj{"canonical_deployment": obj{"id": "previous"}})
			default:
				t.Fatal(path)
			}
		}
		var data obj
		if r.ContentLength > 0 {
			data = body(t, r)
		}
		switch r.Method + " " + path {
		case "POST " + zonePath + "/dns_records":
			if data["name"] != "www.example.com" || data["content"] != "192.0.2.5" {
				t.Fatal(data)
			}
		case "PATCH " + zonePath + "/dns_records/" + record:
			if data["content"] != "192.0.2.6" {
				t.Fatal(data)
			}
		case "DELETE " + zonePath + "/dns_records/" + record:
			if data != nil {
				t.Fatal(data)
			}
		case "POST " + zonePath + "/purge_cache":
			if len(array(data["files"])) != 1 {
				t.Fatal(data)
			}
		case "POST " + scriptPath + "/deployments":
			if data["strategy"] != "percentage" || at(array(data["versions"])[0], "percentage") != 100.0 {
				t.Fatal(data)
			}
		case "POST " + pagesPath + "/deployments/" + id + "/retry", "POST " + pagesPath + "/deployments/" + id + "/rollback":
			if data != nil {
				t.Fatal(data)
			}
		case "POST " + accountPath + "/queues/" + record + "/messages":
			if data["body"] != "hello" || data["content_type"] != "text" {
				t.Fatal(data)
			}
		default:
			t.Fatal(r.Method, path)
		}
		writes[r.Method+" "+path]++
		return success(obj{"id": record})
	})
	f.run("dns_change", obj{"zone": zone, "action": "create", "type": "A", "name": "www", "content": "192.0.2.5"})
	args := obj{"zone": "example.com", "action": "update", "record": record, "content": "192.0.2.6"}
	p := f.approval(f.params("dns_change", args))
	changedOn = "v2"
	if _, e := f.d.Execute(t.Context(), f.s, p); e == nil {
		t.Fatal("record drift accepted")
	}
	f.run("dns_change", args)
	f.run("dns_change", obj{"zone": zone, "action": "delete", "record": record})
	f.run("cache_purge", obj{"zone": "example.com", "files": []string{"https://cdn.example.com/asset"}})
	f.run("workers_deploy", obj{"script": "app", "versions": []obj{{"version": id, "percentage": 100}}})
	for _, action := range []string{"retry", "rollback"} {
		f.run("pages_deployment", obj{"project": "site", "deployment": id, "action": action})
	}
	args = obj{"queue": record, "message": "hello"}
	p = f.approval(f.params("queue_send", args))
	p.ApprovalID = ""
	if _, e := f.d.Execute(t.Context(), f.s, p); e == nil {
		t.Fatal("missing approval accepted")
	}
	if v := f.json("queue_send", args); v["accepted"] != true {
		t.Fatal(v)
	}
	if len(writes) != 8 {
		t.Fatal(writes)
	}
	for k, n := range writes {
		if n != 1 {
			t.Fatal(k, n)
		}
	}
}
func TestKV(t *testing.T) {
	value := []byte("{\"token\":\"private-value\",\"x\":3}")
	namespace := obj{"id": ns, "title": "store", "supports_url_encoding": true}
	key := "data/key"
	written, deleted := false, false
	f := setup(t, func(path string, r *http.Request) *http.Response {
		switch path {
		case kvRoot:
			return success([]obj{namespace})
		case kvRoot + "/" + ns:
			return success(namespace)
		case kvRoot + "/" + ns + "/keys":
			return reply(200, obj{"result": []obj{{"name": key}}, "result_info": obj{"cursor": "next"}})
		case kvRoot + "/" + ns + "/values/" + key:
			if !strings.Contains(r.URL.EscapedPath(), "data%2Fkey") {
				t.Fatal(r.URL)
			}
			switch r.Method {
			case "GET":
				return reply(200, value)
			case "PUT":
				if written || r.URL.Query().Get("expiration_ttl") != "600" {
					t.Fatal("unexpected put")
				}
				reader, e := r.MultipartReader()
				if e != nil {
					t.Fatal(e)
				}
				parts := map[string]string{}
				for {
					p, e := reader.NextPart()
					if e == io.EOF {
						break
					}
					if e != nil {
						t.Fatal(e)
					}
					data, e := io.ReadAll(p)
					if e != nil {
						t.Fatal(e)
					}
					parts[p.FormName()] = string(data)
				}
				if parts["value"] != "abc" || parts["metadata"] != "{\"a\":1}" {
					t.Fatal(parts)
				}
				written = true
				return success(nil)
			case "DELETE":
				deleted = true
				return success(nil)
			}
		}
		t.Fatal(r.Method, path)
		return nil
	})
	f.run("kv", nil)
	if v := f.json("kv", obj{"view": "keys", "namespace": "store"}); v["nextCursor"] != "next" {
		t.Fatal(v)
	}
	if v := f.json("kv", obj{"view": "value", "namespace": ns, "key": key}); text(v, "item", "json", "token") != mask {
		t.Fatal(v)
	}
	args := obj{"namespace": ns, "key": key, "action": "put", "value": "abc", "metadata": obj{"a": 1}, "expirationTtl": 600}
	p := f.approval(f.params("kv_change", args))
	if strings.Contains(excerpt(value, 1000), "private-value") {
		t.Fatal("KV preview leaked token")
	}
	value = []byte("changed")
	if _, e := f.d.Execute(t.Context(), f.s, p); e == nil || written {
		t.Fatal("KV drift accepted")
	}
	f.run("kv_change", args)
	f.run("kv_change", obj{"namespace": ns, "key": key, "action": "delete"})
	if !written || !deleted {
		t.Fatal("missing mutation")
	}
	namespace["supports_url_encoding"] = false
	if _, e := f.d.Execute(t.Context(), f.s, f.params("kv", obj{"view": "value", "namespace": ns, "key": key})); e == nil {
		t.Fatal("ambiguous KV encoding")
	}
}
func TestGuardrails(t *testing.T) {
	f := setup(t, nil)
	f.reject("zone_security", obj{"zone": "private.example.com"})
	f.reject("dns_change", obj{"zone": zone, "action": "create", "type": "A", "name": "a", "content": "invalid"})
	f.reject("dns_change", obj{"zone": zone, "action": "delete", "record": record, "ttl": 60})
	f.reject("cache_purge", obj{"zone": "example.com", "hosts": []string{"other.com"}})
	f.reject("cache_purge", obj{"zone": "example.com", "everything": true, "tags": []string{"x"}})
	f.reject("workers_deploy", obj{"script": "app", "versions": []obj{{"version": id, "percentage": 99}}})
	f.reject("workers_logs", obj{"groupBy": []string{"a"}})
	f.reject("pages", obj{"view": "deployment", "project": "site"})
	f.reject("kv", obj{"view": "value", "namespace": ns, "key": "api_key"})
	f.reject("kv", obj{"view": "keys", "namespace": ns, "cursor": strings.Repeat("a", 1025)})
	f.reject("kv_change", obj{"action": "delete", "key": "a", "value": "b", "namespace": ns})
	f.reject("analytics", obj{"zone": zone, "dataset": "http_requests", "groupBy": []string{"other (x)"}})
	p := f.params("queue_send", obj{"queue": record, "message": "abc"})
	if _, e := f.d.Execute(t.Context(), f.s, p); e == nil {
		t.Fatal("unapproved")
	}
	p = f.approval(p)
	p.Arguments = raw(obj{"queue": record, "message": "changed"})
	if _, e := f.d.Execute(t.Context(), f.s, p); e == nil {
		t.Fatal("approval mismatch")
	}
	if f.calls != 0 {
		t.Fatal(f.calls)
	}
}
