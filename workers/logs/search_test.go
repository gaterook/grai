package logs

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
)

func TestElasticsearch(t *testing.T) {
	verifySearch(t, "elasticsearch", "/_query", "FROM products | KEEP price | LIMIT 5")
}

func verifySearch(t *testing.T, service, pipeline, statement string) {
	d := workertest.Track(Drivers())[service]
	j := reference(t)
	if len(d.Tools) != 5 {
		t.Fatal(d.Tools)
	}
	cases := []struct{ op, args, method, path, key string }{
		{"indices", `{"index":"products*","expandWildcards":"all"}`, "GET", "/_resolve/index/products*", "status"},
		{"query", `{"method":"POST","path":"/products/_search","query":{"pretty":true,"filter_path":["hits","took"]},"body":{"size":2,"query":{"match_all":{}}}}`, "POST", "/products/_search", "status"},
		{"query", `{"method":"POST","path":"/_msearch","contentType":"application/x-ndjson","body":"{}\n{\"size\":1}"}`, "POST", "/_msearch", "body"},
		{"query", fmt.Sprintf(`{"method":"POST","path":"%s","body":{"query":"%s"}}`, pipeline, statement), "POST", pipeline, "body"},
		{"query", `{"path":"/данные/_doc/1"}`, "GET", "/данные/_doc/1", "status"},
		{"request", `{"method":"PUT","path":"/products/_settings","body":{"index":{"number_of_replicas":1}}}`, "PUT", "/products/_settings", "status"},
		{"fields", "{" + window + `,"source":"products"}`, "GET", "/products/_field_caps", "names"},
		{"field_values", "{" + window + `,"field":"category","source":"products"}`, "GET", "/products/_field_caps", "values"},
	}
	for _, tc := range cases {
		t.Run(tc.op, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if tc.op == "field_values" && r.URL.Path == "/products/_search" {
					body, _ := io.ReadAll(r.Body)
					if r.Method != "POST" || !strings.Contains(string(body), "category.keyword") || !strings.Contains(string(body), "strict_date_optional_time_nanos") {
						t.Error(string(body))
					}
					io.WriteString(w, `{"aggregations":{"values":{"buckets":[{"key":"books","doc_count":4}]}}}`)
					return
				}
				if r.Method != tc.method || r.URL.Path != tc.path {
					t.Errorf("invalid request: %s %s", r.Method, r.URL)
				}
				if strings.HasSuffix(tc.path, "_field_caps") {
					io.WriteString(w, `{"fields":{"_id":{"keyword":{"aggregatable":true}},"category":{"text":{"aggregatable":false}},"category.keyword":{"keyword":{"aggregatable":true}},"@timestamp":{"date":{"aggregatable":true}}}}`)
					return
				}
				if tc.path == "/_msearch" {
					b, _ := io.ReadAll(r.Body)
					if !strings.HasSuffix(string(b), "\n") || r.Header.Get("Content-Type") != "application/x-ndjson" {
						t.Error("ndjson not transmitted")
					}
				}
				io.WriteString(w, `{"acknowledged":true}`)
			}))
			defer srv.Close()
			x := fixture(service, srv.URL, tc.op, tc.args)
			check(t, d, x, j, (&handles{}).session(srv.Client()), tc.key)
		})
	}
	for _, args := range []string{
		`{"method":"DELETE","path":"/products/_search"}`, `{"method":"POST","path":"/_bulk"}`, `{"path":"//evil.org"}`, `{"path":"/%2e%2e/_search"}`,
		`{"path":"/products/%5fsearch"}`, `{"path":"/products/%252e"}`, `{"path":"/products/_search#x"}`,
		`{"method":"POST","path":"/_sql","body":"{}"}`, `{"path":"/_nodes/reload_secure_settings"}`, `{"path":"/_query"}`,
		`{"path":"/_search","query":{"object":{}}}`, `{"path":"/_search","body":"{} {}"}`,
		fmt.Sprintf(`{"path":"%s","method":"POST","body":{"query":"%s | head 5"}}`, pipeline, statement),
		fmt.Sprintf(`{"path":"%s","method":"POST","body":{"query":"other","query":"%s"}}`, pipeline, statement),
	} {
		x := fixture(service, "https://example.org", "query", args)
		call := gpp.ToolCall{Tool: x.Tool, Arguments: x.Arguments}
		if c := d.Classify(gpp.ClassifyParams{Call: call, Connection: x.Connection}); c.Kind != gpp.ClassificationDeny {
			t.Errorf("unexpected read: %s", args)
		}
		if _, e := d.Execute(t.Context(), worker.Session{}, x); e == nil {
			t.Errorf("execution accepted: %s", args)
		}
	}
	t.Run("authorization", func(t *testing.T) {
		x := fixture(service, "https://example.org", "request", `{"method":"DELETE","path":"/products/_doc/7"}`)
		if _, e := d.Execute(t.Context(), worker.Session{}, x); e == nil {
			t.Fatal("unapproved administrative action")
		}
		x.Approved = true
		pv := d.Preview(gpp.DescribeActionParams{Connection: x.Connection, Call: gpp.ToolCall{Tool: x.Tool, Arguments: x.Arguments}})
		x.ApprovedPayload = pv.Payload
		x.Arguments = raw(obj{"path": "/changed", "method": "PUT"})
		s := worker.Session{Do: func(r *http.Request) (*http.Response, error) {
			if r.Method != "DELETE" || r.URL.Path != "/products/_doc/7" {
				t.Fatal("unapproved request", r.URL)
			}
			return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(strings.Repeat("test", 5000)))}, nil
		}}
		x.Limits.MaxResponseBytes = 1000
		got, e := d.Execute(context.Background(), s, x)
		if e != nil || !got.Truncated || len(got.StructuredContent) > 500 || intArg(object(decode(got.StructuredContent))["status"], 0) != 404 {
			t.Fatal(got, e)
		}
		x.Connection.Config = raw(obj{"url": "https://other.example.org", "auth": obj{"mode": "none"}})
		if _, e = d.Execute(t.Context(), worker.Session{}, x); e == nil {
			t.Fatal("approval reused on another host")
		}
	})
	t.Run("checks", func(t *testing.T) {
		x := fixture(service, "http://localhost", "indices", "{}")
		s := worker.Session{Do: func(r *http.Request) (*http.Response, error) {
			if r.Method != "GET" {
				t.Error("unexpected write in test")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"version":{"number":"8.1"},"indices":[{"name":"products"}]}`))}, nil
		}}
		p := gpp.TestParams{Connection: x.Connection}
		if test := d.Test(t.Context(), s, p); !test.OK || len(test.Checks) != 2 {
			t.Fatal(test)
		}
		if h := d.Health(t.Context(), s, p); h.State != "HEALTHY" {
			t.Fatal(h)
		}
		if desc, e := d.Describe(t.Context(), s, gpp.DescribeConnectionParams{Connection: x.Connection}); e != nil || object(decode(desc.Value))["apiAccess"] != "full" {
			t.Fatal(desc, e)
		}
		if o := d.Suggest(t.Context(), s, gpp.SuggestParams{Connection: x.Connection, Scope: gpp.SuggestScopeService}); len(o.Notes) == 0 {
			t.Fatal(o)
		}
		if d.DiscoverProjects(t.Context(), s, p).Error.Code != "discovery-unavailable" {
			t.Fatal("unsupported discovery")
		}
		if n := len(d.Supports(gpp.SupportsToolParams{Connection: x.Connection, Tools: d.Tools}).Supported); n != 5 {
			t.Fatal(n)
		}
	})
}
