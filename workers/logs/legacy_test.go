package logs

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
)

func legacyFixture(base, tool, args, access string) gpp.ExecuteParams {
	x := fixture("logs", base, "", args)
	x.Tool = tool
	x.Connection.Config = raw(obj{"backend": "opensearch", "apiAccess": access, "url": base, "auth": obj{"mode": "none"}, "indices": []string{"logs-*"}, "scopeQuery": "team:web"})
	return x
}

// Exercise the saved "logs" connection route with the same backend transport
// assertions used by the corresponding standalone connector fixture.
func checkLegacyRoute(t *testing.T, x gpp.ExecuteParams, operation string, session worker.Session, key string) {
	t.Helper()
	switch operation {
	case "labels":
		operation = "fields"
	case "label_values":
		operation = "field_values"
	}
	cfg := object(decode(x.Connection.Config))
	cfg["backend"] = x.Connection.Type
	x.Connection.Type = "logs"
	x.Connection.Config = raw(cfg)
	x.Tool = "logs_" + operation
	d := workertest.Track(Drivers())["logs"]
	supported := d.Supports(gpp.SupportsToolParams{Connection: x.Connection, Tools: d.Tools}).Supported
	if !slices.Contains(supported, x.Tool) {
		t.Fatalf("%s missing on %s", x.Tool, cfg["backend"])
	}
	check(t, d, x, nil, session, key)
}

func TestLegacyLogs(t *testing.T) {
	d := workertest.Track(Drivers())["logs"]
	if len(d.Tools) != 9 || d.EndpointTools == nil {
		t.Fatal(d.Tools)
	}
	j := reference(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/logs-*/_search":
			b, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(b), "team:web") {
				t.Error("lost scope", string(b))
			}
			if strings.Contains(string(b), "aggregations") || strings.Contains(string(b), `"aggs"`) {
				io.WriteString(w, `{"aggregations":{"values":{"buckets":[{"key":"web","doc_count":2}]}}}`)
				return
			}
			io.WriteString(w, `{"hits":{"hits":[{"_index":"logs-2024","_id":"x","sort":[1704067201000000000],"_source":{"@timestamp":"2024-01-01T00:00:01Z","message":"ERROR problem 9","log":{"level":"error"},"service.name":"web"}}]}}`)
		case "/logs-*/_field_caps":
			io.WriteString(w, `{"fields":{"service.name":{"keyword":{"aggregatable":true}},"@timestamp":{"date":{"aggregatable":true}}}}`)
		case "/_resolve/index/logs-*", "/_resolve/index/*":
			io.WriteString(w, `{"indices":[{"name":"logs-2024.01.01"}]}`)
		case "/":
			io.WriteString(w, `{"version":{"distribution":"opensearch","number":"2.0"}}`)
		case "/_plugins/_security/api/account":
			io.WriteString(w, `{"user_name":"logs-reader"}`)
		case "/_cluster/health", "/products/_settings":
			io.WriteString(w, `{"acknowledged":true}`)
		case "/loki/api/v1/labels":
			io.WriteString(w, `{"data":["app"]}`)
		default:
			t.Error(r.URL)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	for _, tc := range []struct{ tool, args, key, access string }{
		{"logs_search", "{" + window + `,"query":"timeout"}`, "entries", "logs"},
		{"logs_tail", `{"since":"2024-01-01T00:00:00Z","wait":0}`, "nextCursor", "logs"},
		{"logs_context", `{"timestamp":"2024-01-01T00:00:00Z"}`, "entries", "logs"},
		{"logs_patterns", "{" + window + "}", "patterns", "logs"},
		{"logs_fields", "{" + window + "}", "names", "logs"},
		{"logs_field_values", "{" + window + `,"field":"service.name"}`, "values", "logs"},
		{"opensearch_indices", "{}", "status", "logs"},
		{"opensearch_query", `{"path":"/_cluster/health"}`, "status", "full"},
		{"opensearch_request", `{"method":"PUT","path":"/products/_settings","body":{"index":{"number_of_replicas":1}}}`, "status", "full"},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			x := legacyFixture(srv.URL, tc.tool, tc.args, tc.access)
			if tc.tool == "logs_tail" {
				x.Limits.MaxRangeMs = 3650 * 86400000
			}
			check(t, d, x, j, (&handles{}).session(srv.Client()), tc.key)
		})
	}
	x := legacyFixture(srv.URL, "logs_fields", "{"+window+"}", "logs")
	s := (&handles{}).session(srv.Client())
	if test := d.Test(t.Context(), s, gpp.TestParams{Connection: x.Connection}); !test.OK || test.Identity != "logs-reader" {
		t.Fatal(test)
	}
	if v, e := d.Describe(t.Context(), s, gpp.DescribeConnectionParams{Connection: x.Connection, Object: "logs-*"}); e != nil || object(decode(v.Value))["matching"] == nil {
		t.Fatal(v, e)
	}
	f := d.Suggest(t.Context(), s, gpp.SuggestParams{Connection: x.Connection, Scope: gpp.SuggestScopeService}).Fields
	if len(f["/indices"].Options) != 1 || f["/indices"].Options[0].Value != "logs-*" || f["/timestampField"].Value != "@timestamp" {
		t.Fatal(f)
	}
	x.Connection.Config = raw(obj{"backend": "loki", "url": srv.URL, "auth": obj{"mode": "none"}})
	check(t, d, x, j, s, "names")
	x.Connection.Config = raw(obj{"backend": "cloudwatch", "region": "us-west-1", "credentials": obj{"accessKeyId": "AKIA1234567890123456"}, "logGroups": []string{"app"}})
	check(t, d, x, j, s, "names")
}
func TestLegacyIsolation(t *testing.T) {
	d := workertest.Track(Drivers())["logs"]
	for _, tc := range []struct{ tool, args string }{
		{"logs_search", `{"source":"private"}`}, {"logs_search", `{"query":"{}"}`}, {"logs_fields", `{"source":"*"}`},
		{"opensearch_indices", `{"index":"other"}`}, {"opensearch_query", `{"path":"/"}`}, {"opensearch_request", `{"path":"/","method":"DELETE"}`},
	} {
		x := legacyFixture("https://example.org", tc.tool, tc.args, "logs")
		if _, e := d.Execute(t.Context(), worker.Session{}, x); e == nil {
			t.Fatal(tc.tool)
		}
	}
	for backend, count := range map[string]int{"cloudwatch": 6, "loki": 6, "gcp-logging": 5, "azure-monitor": 5, "opensearch": 9, "elasticsearch": 0} {
		x := legacyFixture("https://example.org", "logs_search", "{}", "full")
		x.Connection.Config = raw(obj{"backend": backend})
		supported := d.Supports(gpp.SupportsToolParams{Connection: x.Connection, Tools: d.Tools}).Supported
		if len(supported) != count || backend != "opensearch" && slices.Contains(supported, "opensearch_request") {
			t.Fatal(backend, supported)
		}
	}
}
