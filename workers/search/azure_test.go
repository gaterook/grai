package search

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

const azureDemo = `{"endpoint":"https://demo.search.windows.net"}`

func TestAzure(t *testing.T) {
	tag := "0x123"
	const schema = `{"name":"demo","@odata.etag":"0xAB","fields":[{"name":"code","key":true,"type":"Edm.String"},{"name":"tags","type":"Collection(Edm.String)","synonymMaps":["expansion"]}],"semantic":{}}`
	f := setup(t, "azure-ai-search", azureDemo, "api-key", "token-secret", func(method, path string, b object) (int, string) {
		path = strings.Replace(path, azureAPI, "", 1)
		switch method + " " + path {
		case "GET /indexes&$select=name":
			return 200, `{"value":[{"name":"demo"}]}`
		case "GET /indexes":
			return 200, `{"value":[` + schema + `]}`
		case "GET /indexes/demo":
			return 200, schema
		case "GET /indexes/demo/stats":
			return 200, `{"documentCount":10,"storageSize":1000}`
		case "GET /indexes/other":
			return 404, ""
		case "POST /indexes/demo/docs/search":
			return 200, `{"@odata.count":3,"@search.facets":{"tags":[{"value":"hello","count":2}]},"value":[{"code":"x","@search.score":0.5,"@search.rerankerScore":2}]}`
		case "POST /indexes/demo/docs/index":
			if len(arr(b["value"])) == 2 {
				return 207, `{"value":[{"status":true,"key":"x"},{"status":false,"key":"y","statusCode":400,"errorMessage":"bad field"}]}`
			}
			return 200, `{"value":[{"status":true,"key":"x"}]}`
		case "PUT /indexes/demo", "POST /indexes":
			return 200, "{}"
		case "DELETE /indexes/demo":
			return 204, ""
		case "GET /servicestats":
			return 200, `{"counters":{"indexesCount":{"usage":1}}}`
		case "GET /synonymmaps('expansion')":
			return 200, `{"name":"expansion","format":"solr","synonyms":"A,B","@odata.etag":"` + tag + `"}`
		case "PUT /synonymmaps('expansion')":
			return 200, "{}"
		case "DELETE /synonymmaps('expansion')":
			return 204, ""
		}
		return 0, ""
	})
	do := f.session.Do
	f.session.Do = func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "demo.search.windows.net" || req.URL.Query().Get("api-version") != azureVersion {
			t.Fatal(req.URL)
		}
		if req.Method == "PUT" || req.Method == "DELETE" {
			expected := "0xAB"
			if strings.Contains(req.URL.Path, "synonymmaps") {
				expected = tag
			}
			if req.Header.Get("If-Match") != expected {
				t.Fatal(req.Header)
			}
		}
		return do(req)
	}
	f.run(list, `{}`, `"name":"demo"`)
	f.run(describe, `{"index":"demo"}`, `"key":"code"`, `"documents":10`, `"semanticSearch":true`)
	f.run(query, `{"index":"demo","query":"hi","filter":{"tags":{"$nin":["O'Hara","A|B"]},"score":{"$gte":2}},"fields":["title"],"sort":["score:desc"],"facets":["tags"],"vector":[1,2],"vectorField":"embed","offset":1,"limit":1}`, `"score":2`, `"id":"x"`, `"nextOffset":2`, `"hello":2`)
	f.requestHas(`tags/all(t: not search.in(t, 'O''Hara,A|B', ','))`, `score ge 2`, `"orderby":"score desc"`, `"select":"title,code"`, `"k":2`)
	f.run(get, `{"index":"demo","ids":["x","y"]}`, `"missing":["y"]`)
	f.run(index, `{"index":"demo","mode":"merge","documents":[{"code":"x","@search.action":"delete","title":"hi"}]}`, `"indexed":1`)
	f.requestHas(`"@search.action":"mergeOrUpload"`)
	f.run(index, `{"index":"demo","documents":[{"code":"x"},{"code":"y"}]}`, `"indexed":1`, `"error":"bad field"`, `"status":400`)
	f.run(remove, `{"index":"demo","ids":["x"]}`, `"deleted":1`)
	f.requestHas(`"@search.action":"delete"`)
	f.run(create, `{"index":"other","fields":[{"type":"number","name":"price"}]}`, `"key":"id"`, `"created":true`)
	f.requestHas(`"key":true`, `"type":"Edm.Double"`)
	f.run(settings, `{"index":"demo","settings":{"fields":[{"name":"rating","type":"number"}]}}`, `"added":["rating"]`)
	f.requestHas(`"name":"code"`, `"name":"rating"`, `"semantic":{}`)
	f.run(drop, `{"index":"demo"}`, `"deleted":true`)
	f.run(shared, `{"family":"synonyms","name":"expansion"}`, `"affectedIndexes":["demo"]`, `"synonyms":"A,B"`)
	const change = `{"family":"synonyms","name":"expansion","action":"set","value":{"format":"solr","synonyms":"NYC => New York"}}`
	f.run(updateShared, change, `"applied":true`)
	p := f.approval(updateShared, change)
	tag = "0xFFF"
	if _, err := f.Execute(t.Context(), f.session, p); err == nil {
		t.Fatal("stale approval accepted")
	}
	f.run(updateShared, `{"family":"synonyms","name":"expansion","action":"delete"}`, `"applied":true`)
	f.denied(query, `{"index":"demo","vector":[1]}`)
	f.denied(create, `{"index":"demo","fields":[{"name":"id","type":"number"}]}`)
	f.denied(updateShared, `{"family":"synonyms","name":"expansion","action":"set","value":{"format":"solr","synonyms":"one=>two=>three"}}`)
	f.verify(11)
}
func TestAzureEntra(t *testing.T) {
	f := setup(t, "azure-ai-search", `{"endpoint":"https://demo.search.azure.cn","auth":"entraId","tenantId":"demo.example","credentials":{"source":"clientSecret","clientId":"11111111-1111-1111-1111-111111111111"}}`, "Authorization", "Bearer token-response", func(method, path string, b object) (int, string) {
		switch path {
		case "/indexes" + azureAPI + "&$select=name":
			return 200, `{"value":[{"name":"demo"}]}`
		case "/indexes/demo/docs/search" + azureAPI:
			if toInt(b["top"], -1) != 0 {
				t.Fatal(b)
			}
			return 200, "{}"
		case "/indexes/demo" + azureAPI:
			return 403, ""
		}
		return 0, ""
	})
	tainted := false
	f.session.Taint = func(value string) error { tainted = value == "token-response"; return nil }
	do := f.session.Do
	f.session.Do = func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "login.chinacloudapi.cn" {
			if req.FormValue("scope") != "https://search.azure.cn/.default" || req.FormValue("client_secret") != "token-secret" || req.Header.Get("Authorization") != "" {
				t.Fatal("invalid Entra request")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"access_token":"token-response"}`))}, nil
		}
		if req.URL.Host != "demo.search.azure.cn" || !tainted {
			t.Fatal("unexpected service host or unmasked token")
		}
		return do(req)
	}
	if result := f.Test(t.Context(), f.session, gpp.TestParams{Connection: f.conn}); !result.OK || len(result.Hints) == 0 {
		t.Fatal(result)
	}
}
func TestAzureQueryKey(t *testing.T) {
	f := setup(t, "azure-ai-search", `{"endpoint":"https://demo.search.windows.net","indexes":["demo"]}`, "api-key", "token-secret", func(method, path string, b object) (int, string) {
		switch path {
		case "/indexes" + azureAPI + "&$select=name", "/indexes/demo" + azureAPI:
			return 403, ""
		case "/indexes/demo/docs/x" + azureAPI:
			return 200, `{"code":"x"}`
		case "/indexes/demo/docs/missing" + azureAPI:
			return 404, ""
		case "/indexes/demo/docs/search" + azureAPI:
			return 200, `{"value":[]}`
		}
		return 0, ""
	})
	f.run(get, `{"index":"demo","ids":["x","missing"]}`, `"missing":["missing"]`, `"code":"x"`)
	if r := f.Test(t.Context(), f.session, gpp.TestParams{Connection: f.conn}); !r.OK || r.Permissions.Level != "READ" {
		t.Fatal(r)
	}
}

func TestAzureBatchResultSafety(t *testing.T) {
	c := &call{tool: remove, writeCredential: "secret", ids: []any{"a", "b"}}
	result := object{"value": []any{object{"status": true, "key": "a"}, object{"status": false, "key": "b", "errorMessage": "bad secret"}}}
	out, err := azureChanged(c, result)
	if err != nil || !strings.Contains(string(raw(out)), "bad [redacted]") {
		t.Fatalf("%v %v", out, err)
	}
	result["value"] = arr(result["value"])[:1]
	if _, err := azureChanged(c, result); err == nil {
		t.Fatal("accepted incomplete batch result")
	}
}
