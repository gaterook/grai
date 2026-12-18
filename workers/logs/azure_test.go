package logs

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
)

const testTenant = "11111111-1111-1111-1111-111111111111"
const testWorkspace = "22222222-2222-2222-2222-222222222222"
const testComponent = "/subscriptions/" + testTenant + "/resourceGroups/logs/providers/Microsoft.Insights/components/app"

func azureFixture(tool, args string) gpp.ExecuteParams {
	return cloudFixture("azure-monitor", tool, args, obj{"tenantId": testTenant, "credentials": obj{"source": "clientSecret", "clientId": testTenant}, "workspaces": []string{testWorkspace}, "applicationInsights": []string{testComponent}})
}
func azureSession(t *testing.T, tenant string, handle func(*http.Request, obj) obj) worker.Session {
	s := (&handles{}).session(nil)
	s.Secret = func(_ context.Context, p string) (string, error) {
		if p != "/credentials/clientSecret" {
			t.Fatal(p)
		}
		return "test", nil
	}
	s.Taint = func(string) error { return nil }
	s.Acquire = func(ctx context.Context, k string, n int) (bool, error) {
		if n != 60 || k != "azure:logs:"+testWorkspace {
			t.Fatal(k, n)
		}
		return true, nil
	}
	token := "x." + base64.RawURLEncoding.EncodeToString(raw(obj{"tid": tenant})) + ".x"
	s.Do = func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "login.microsoftonline.com" {
			if r.FormValue("client_secret") != "test" {
				t.Fatal("missing client secret")
			}
			return fakeHTTP(string(raw(obj{"access_token": token}))), nil
		}
		if r.URL.Host != "api.loganalytics.io" && r.URL.Host != "management.azure.com" || r.Header.Get("Authorization") != "Bearer "+token {
			t.Fatal("unsafe Azure endpoint")
		}
		var m obj
		if r.Body != nil {
			data, _ := io.ReadAll(r.Body)
			m = object(decode(data))
		}
		return fakeHTTP(string(raw(handle(r, m)))), nil
	}
	return s
}

func TestAzureMonitor(t *testing.T) {
	d := workertest.Track(Drivers())["azure-monitor"]
	if len(d.Tools) != 5 || !d.Quota {
		t.Fatal(d.Tools)
	}
	for _, tc := range []struct{ op, args, key, query string }{
		{"search", "{" + window + `,"query":"AppTraces"}`, "entries", "AppTraces"},
		{"search", "{" + window + `,"query":"AppTraces | summarize count()"}`, "aggregate", "take 101"},
		{"tail", `{"since":"-2m","wait":0}`, "nextCursor", " asc"},
		{"context", `{"timestamp":"2024-01-01T00:00:00Z","source":"` + testWorkspace + `"}`, "entries", "where TimeGenerated"},
		{"fields", "{" + window + "}", "names", "by GateRookTable"},
		{"fields", "{" + window + `,"table":"AppTraces"}`, "names", "getschema"},
		{"field_values", "{" + window + `,"table":"AppTraces","field":"customDimensions.Region"}`, "values", "tostring(['customDimensions']['Region'])"},
	} {
		t.Run(tc.op, func(t *testing.T) {
			x := azureFixture(tc.op, tc.args)
			calls := 0
			s := azureSession(t, testTenant, func(r *http.Request, m obj) obj {
				calls++
				timeColumn := "TimeGenerated"
				switch r.URL.Path {
				case "/v1/workspaces/" + testWorkspace + "/query":
				case "/v1" + testComponent + "/query":
					timeColumn = "timestamp"
				default:
					t.Fatal(r.URL)
				}
				q := field(m, "query")
				if !strings.Contains(q, tc.query) || m["timespan"] == nil || r.Header.Get("Prefer") == "" {
					t.Fatal(m)
				}
				columns := []obj{{"name": timeColumn}, {"name": "Message"}, {"name": "SeverityLevel"}}
				row := []any{"2024-01-01T00:00:01.0000000Z", "test", 3}
				if tc.op == "fields" || tc.op == "field_values" {
					row = []any{"AppTraces", 4}
					if strings.Contains(q, "getschema") {
						row = []any{"Message", "string"}
					}
				}
				return obj{"tables": []obj{{"columns": columns, "rows": [][]any{row}}}}
			})
			check(t, d, x, nil, s, tc.key)
			if tc.key == "aggregate" && calls != 1 || tc.key != "aggregate" && calls != 2 {
				t.Fatal(calls)
			}
			expected := calls
			calls = 0
			checkLegacyRoute(t, x, tc.op, s, tc.key)
			if calls != expected {
				t.Fatalf("legacy logs made %d requests, want %d", calls, expected)
			}
		})
	}
}
func TestAzureMonitorChecksAndScope(t *testing.T) {
	d := workertest.Track(Drivers())["azure-monitor"]
	for _, q := range []string{"workspace('x').table", "app// hidden \n ('x')", "externaldata(x:string)", "T | evaluate http_request('x')", ".show tables", "foo; .set a", "['resource']('x')", "clu\u200bster('x')", "macro-expand G as R"} {
		if outsideKQL(q) == "" {
			t.Fatal(q)
		}
	}
	for _, x := range []gpp.ExecuteParams{azureFixture("tail", `{"query":"T | summarize count()"}`), azureFixture("fields", `{"table":"T | getschema"}`), azureFixture("field_values", `{"table":"T","field":"x')"}`), azureFixture("search", `{"source":"other"}`)} {
		if _, e := d.Execute(t.Context(), worker.Session{}, x); e == nil {
			t.Fatal("accepted invalid query")
		}
	}
	x := azureFixture("search", "{}")
	s := azureSession(t, testTenant, func(r *http.Request, m obj) obj {
		switch r.URL.Path {
		case "/subscriptions":
			return obj{"value": []obj{{"subscriptionId": testTenant}}}
		case "/providers/Microsoft.ResourceGraph/resources":
			return obj{"data": []obj{{"subscriptionId": testTenant, "type": "Microsoft.OperationalInsights/workspaces", "customerId": testWorkspace}}}
		default:
			if m["query"] != "print gaterook = 1" {
				t.Fatal(m)
			}
			return obj{}
		}
	})
	p := gpp.TestParams{Connection: x.Connection}
	test := d.Test(t.Context(), s, p)
	if !test.OK || object(decode(test.MetadataUpdate))["tenant"] != testTenant {
		t.Fatal(test, test.Error)
	}
	if d.Health(t.Context(), s, p).State != "HEALTHY" {
		t.Fatal("health")
	}
	if _, e := d.Describe(t.Context(), s, gpp.DescribeConnectionParams{Connection: x.Connection}); e != nil {
		t.Fatal(e)
	}
	o := d.Suggest(t.Context(), s, gpp.SuggestParams{Connection: x.Connection, Scope: gpp.SuggestScopeService})
	if len(o.Fields["/workspaces"].Options) != 1 {
		t.Fatal(o)
	}
	foreign := azureSession(t, testWorkspace, func(*http.Request, obj) obj { t.Fatal("wrong tenant reached data"); return nil })
	if _, e := d.Execute(t.Context(), foreign, x); e == nil {
		t.Fatal("unbound tenant")
	}
	cfg := object(decode(x.Connection.Config))
	cfg["tenantId"] = "example.org"
	x.Connection.Config = raw(cfg)
	if _, e := d.Execute(t.Context(), s, x); e == nil {
		t.Fatal("missing tenant pin")
	}
	x.Connection.Metadata = raw(obj{"tenant": testWorkspace})
	if _, e := d.Execute(t.Context(), s, x); e == nil {
		t.Fatal("mismatched tenant pin")
	}
}
