package monitoring

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
)

var testLimits = gpp.Limits{MaxRows: 100, MaxCellChars: 1024, MaxResponseBytes: 1 << 20, MaxRequestBytes: 1 << 20, ToolTimeoutMs: 5000, MaxRangeMs: 86400000, MaxLines: 1000, MaxOutputBytes: 1 << 20, MaxStderrBytes: 1 << 20, StatementTimeoutMs: 5000, CommandTimeoutMs: 5000}

func testCall(service, rawURL, name, args string) gpp.ExecuteParams {
	u, _ := url.Parse(rawURL)
	return gpp.ExecuteParams{
		Generation: "prometheus@2.1.1", CallID: "fixture", CallToken: "test-token",
		Tool: service + "_" + name, Arguments: json.RawMessage(args),
		Connection: gpp.ConnectionConfig{ID: "fixture", Name: "local", Type: service, Env: gpp.EnvDev, Version: 1, Config: encode(obj{"url": rawURL})},
		Egress:     gpp.EgressGrant{Hosts: []string{u.Hostname()}, TCP: []string{u.Host}, AllowPrivate: []string{"127.0.0.0/8"}},
		TimeoutMs:  5000, Limits: testLimits,
	}
}

// Set GRAI_MONITORING_JVM to a built runtime directory to run the same local
// fixtures through plugin-host.jar and compare the complete structured answers.
func jvmReference(t *testing.T) *gpp.HostProcess {
	t.Helper()
	root := os.Getenv("GRAI_MONITORING_JVM")
	if root == "" {
		return nil
	}
	root, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	m := gpp.NewHostManager(gpp.HostManagerConfig{GraiHome: t.TempDir(), PluginHostJar: filepath.Join(root, "plugin-host.jar"), CoreVersion: "0.1.0", DisableSandbox: true, OnStderrLine: func(_, line string) { t.Log(line) }}, nil)
	t.Cleanup(func() { m.ShutdownAll(context.Background()) })
	h, err := m.GetOrStart(t.Context(), gpp.HostSpec{ID: "prometheus", Version: "2.1.1", JarPath: filepath.Join(root, "modules", "prometheus-2.1.1.jar"), SandboxMode: gpp.SandboxTrustedFirstParty})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func compareRead(t *testing.T, d worker.Driver, x gpp.ExecuteParams, h *gpp.HostProcess, key string) {
	t.Helper()
	call := gpp.ToolCall{CallID: x.CallID, Tool: x.Tool, Arguments: x.Arguments, Connection: x.Connection.Name}
	cp := gpp.ClassifyParams{Generation: x.Generation, Call: call, Connection: x.Connection, Policy: gpp.PolicyView{Env: gpp.EnvDev, Section: json.RawMessage("{}"), Limits: &x.Limits}}
	if c := d.Classify(cp); c.Kind != gpp.ClassificationRead {
		t.Fatal(c)
	}
	pp := gpp.DescribeActionParams{Generation: x.Generation, Call: call, Connection: x.Connection}
	preview := d.Preview(pp)
	if preview.Kind != "HTTP" {
		t.Fatalf("invalid preview: %+v", preview)
	}
	got, e := d.Execute(t.Context(), worker.Session{Do: http.DefaultClient.Do}, x)
	if e != nil {
		t.Fatal(e)
	}
	structured := decode(got.StructuredContent)
	if structured[key] == nil || got.IsError || len(got.Content) != 1 {
		t.Fatalf("missing %s in %s", key, got.StructuredContent)
	}
	if h == nil {
		return
	}
	reference, e := h.Classify(t.Context(), cp)
	if e != nil || reference.Kind != gpp.ClassificationRead {
		t.Fatalf("JVM classification %v: %v", reference, e)
	}
	prev, e := h.DescribeAction(t.Context(), pp)
	if e != nil {
		t.Fatal(e)
	}
	if prev.Text != preview.Text || !reflect.DeepEqual(decode(preview.Payload), decode(prev.Payload)) {
		t.Errorf("preview differs\nGo %s %s\nJVM %s %s", preview.Text, preview.Payload, prev.Text, prev.Payload)
	}
	want, e := h.Execute(t.Context(), x)
	if e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(structured, decode(want.StructuredContent)) || got.Truncated != want.Truncated || got.TruncatedReason != want.TruncatedReason {
		t.Errorf("Go %s\nJVM %s", got.StructuredContent, want.StructuredContent)
	}
}

func TestPrometheusTools(t *testing.T) {
	d := workertest.Track(Drivers())["prometheus"]
	h := jvmReference(t)
	const at = `"time":"2024-01-01T00:00:00Z"`
	const window = `"start":"2024-01-01T00:00:00Z","end":"2024-01-01T01:00:00Z"`
	cases := []struct{ name, path, args, data, key string }{
		{"query", "query", `{"query":"up",` + at + `}`, `{"resultType":"vector","result":[{"metric":{"job":"web"},"value":[1704067200.123,"1"]}]}`, "series"},
		{"query", "query", `{"query":"scalar(up)",` + at + `}`, `{"resultType":"scalar","result":[1704067200,"NaN"]}`, "value"},
		{"query", "query", `{"query":"up","limit":1,` + at + `}`, `{"resultType":"vector","result":[{"metric":{},"histogram":[1704067200,{"count":"1","sum":"2","buckets":[[0,"1","2","1"]]}]},{"metric":{},"value":[1704067201,"1"]}]}`, "series"},
		{"query_range", "query_range", `{"query":"sum(rate(a[1m]))",` + window + `}`, `{"resultType":"matrix","result":[{"metric":{"job":"web"},"values":[[1704067200,"3"],[1704067230,"+Inf"]]}]}`, "series"},
		{"series", "series", `{"match":["up","cpu"],` + window + `}`, `[{"job":"server","__name__":"up"}]`, "series"},
		{"labels", "labels", `{` + window + `,"limit":1}`, `["a","b"]`, "labels"},
		{"label_values", "label/U__a_2f_b/values", `{"label":"a/b",` + window + `}`, `["ok"]`, "values"},
		{"metadata", "metadata", `{"metric":"cpu"}`, `{"cpu":[{"type":"counter","help":"CPU","unit":"s"}]}`, "metrics"},
		{"targets", "targets", `{"state":"any","scrapePool":"local"}`, `{"activeTargets":[{"labels":{"job":"web","instance":"host"},"health":"up","scrapeUrl":"https://user:secret@host/path?leak","lastScrapeDuration":0.356}],"droppedTargets":[{"discoveredLabels":{"__name__":"old"}}],"droppedTargetCounts":{"old":1}}`, "targets"},
		{"rules", "rules", `{"names":["Down"],"groups":["group"],"type":"alert"}`, `{"groups":[{"name":"group","rules":[{"type":"alerting","name":"Down","duration":60,"query":"up == 0","annotations":{"description":"offline"}}]}]}`, "rules"},
		{"alerts", "alerts", `{"state":"firing"}`, `{"alerts":[{"state":"pending"},{"state":"firing","labels":{"job":"web"},"value":"0"}]}`, "alerts"},
		{"status", "status/buildinfo", `{}`, `{"version":"3","hidden":"private"}`, "fields"},
		{"status", "status/runtimeinfo", `{"section":"runtime"}`, `{"goroutineCount":4,"hidden":"private"}`, "fields"},
		{"tsdb_status", "status/tsdb", `{}`, `{"headStats":{"numSeries":2},"seriesCountByMetricName":[{"name":"up","value":2}]}`, "cardinality"},
		{"exemplars", "query_exemplars", `{"query":"up",` + window + `}`, `[{"seriesLabels":{"job":"web"},"exemplars":[{"timestamp":1704067200,"value":"1","labels":{"trace_id":"xyz"}},{"timestamp":9,"value":"outside"}]}]`, "exemplars"},
	}
	seen := map[string]bool{}
	for _, tc := range cases {
		seen["prometheus_"+tc.name] = true
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/prefix/api/v1/"+tc.path || r.Header.Get("Accept") != "application/json" {
					t.Errorf("invalid request %v", r.URL)
				}
				if (tc.name == "query" || tc.name == "query_range") != (r.URL.Query().Get("timeout") != "") {
					t.Errorf("timeout on %s", r.URL)
				}
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, `{"status":"success","data":`+tc.data+`,"warnings":["notice"],"infos":["help"]}`)
			}))
			defer srv.Close()
			x := testCall("prometheus", srv.URL+"/prefix", tc.name, tc.args)
			compareRead(t, d, x, h, tc.key)
		})
	}
	for _, tool := range d.Tools {
		if !seen[tool] {
			t.Error("no fixture for " + tool)
		}
	}
}

func TestPrometheusDenialsAndFrozenTime(t *testing.T) {
	d := workertest.Track(Drivers())["prometheus"]
	for _, c := range []struct{ tool, args, rule string }{
		{"query", `{}`, "bad-argument"}, {"query_range", `{"query":"up","step":"1ms"}`, "too-many-points"},
		{"series", `{"match":[]}`, "bad-argument"}, {"labels", `{"start":"now"}`, "range"},
		{"label_values", `{"label":"a\u0000b"}`, "bad-argument"}, {"alerts", `{"limit":0}`, "bad-argument"},
		{"exemplars", `{"query":"up","start":"-2d"}`, "range"}, {"query", `{"query":"up","time":"1"}`, "time"},
		{"admin", "{}", "unknown-tool"},
	} {
		x := testCall("prometheus", "http://localhost", c.tool, c.args)
		cp := gpp.ClassifyParams{Connection: x.Connection, Call: gpp.ToolCall{Tool: x.Tool, Arguments: x.Arguments}, Policy: gpp.PolicyView{RulePrefix: "dev.prometheus", Limits: &x.Limits}}
		got := d.Classify(cp)
		if got.Kind != gpp.ClassificationDeny || got.RuleID != "dev.prometheus."+c.rule {
			t.Errorf("%s: %+v", c.tool, got)
		}
		if _, err := d.Execute(t.Context(), worker.Session{}, x); err == nil {
			t.Error("executed denied tool")
		}
	}
	for _, u := range []string{"http://example.org", "https://169.254.169.254", "https://user@host", "https://host/../admin", "https://host/%2e/", "https://host/api/v1", "https://host/?a", "https://host/#", "http://127.1"} {
		if _, e := readSettings(gpp.ConnectionConfig{Config: encode(obj{"url": u})}, false); e == nil {
			t.Error("accepted " + u)
		}
	}
	x := testCall("prometheus", "http://localhost", "query_range", `{"query":"up","start":"-1h"}`)
	x.Connection.Config = encode(obj{"url": "http://localhost", "auth": obj{"mode": "bearer"}, "tenant": "acme"})
	p := d.Preview(gpp.DescribeActionParams{Connection: x.Connection, Call: gpp.ToolCall{Tool: x.Tool, Arguments: x.Arguments}})
	args := object(decode(p.Payload)["arguments"])
	if args["step"] != "30" || args["start"] == "-1h" || !strings.Contains(p.Text, "‹masked›") {
		t.Fatal(p)
	}
	x.Approved = true
	x.ApprovedPayload = p.Payload
	x.Arguments = json.RawMessage(`{"query":"other"}`)
	session := worker.Session{
		Secret: func(_ context.Context, k string) (string, error) {
			if k != "/auth/secret" {
				t.Fatal(k)
			}
			return "opaque", nil
		},
		Do: func(r *http.Request) (*http.Response, error) {
			if r.URL.Query().Get("start") != args["start"] || r.URL.Query().Get("query") != "up" || r.Header.Get("X-Scope-OrgID") != "acme" || r.Header.Get("Authorization") != "Bearer opaque" {
				t.Fatal("incorrect request")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"status":"success","data":{"resultType":"matrix","result":[]}}`))}, nil
		}}
	if _, err := d.Execute(t.Context(), session, x); err != nil {
		t.Fatal(err)
	}
}

func TestPrometheusProbesAndLimits(t *testing.T) {
	d := workertest.Track(Drivers())["prometheus"]
	var q []string
	x := testCall("prometheus", "http://localhost", "status", "{}")
	session := worker.Session{Do: func(r *http.Request) (*http.Response, error) {
		v := r.URL.Query().Get("query")
		q = append(q, v)
		b := `{"status":"success","data":{"version":"3"}}`
		if v != "" {
			b = `{"status":"success","data":{"resultType":"vector","result":[]}}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(b))}, nil
	}}
	p := gpp.TestParams{Connection: x.Connection}
	r := d.Test(t.Context(), session, p)
	if !r.OK || r.ServerVersion != "Prometheus 3" || !slices.Equal(q, []string{"", "vector(1)", "count(up)"}) {
		t.Fatal(r)
	}
	if h := d.Health(t.Context(), session, p); h.State != "HEALTHY" {
		t.Fatal(h)
	}
	desc, _ := d.Describe(t.Context(), session, gpp.DescribeConnectionParams{Connection: x.Connection, Object: "up"})
	if decode(desc.Value)["metric"] != "up" {
		t.Fatal(string(desc.Value))
	}
	if o := d.Suggest(t.Context(), session, gpp.SuggestParams{Connection: x.Connection, Scope: gpp.SuggestScopeService}); len(o.Notes) == 0 {
		t.Fatal(o)
	}
	a := reply{body: []byte(`{"status":"success","data":["safe","\u001b","unfinished`), cut: true}
	doc, e := readJSON(a, 1, false)
	if e != nil || !doc.cut || len(array(object(doc.root)["data"])) != 2 {
		t.Fatal(doc, e)
	}
	a.cut = false
	if _, e = readJSON(a, 1, false); e == nil {
		t.Error("malformed response accepted")
	}
	if clean("\x1b\r\n\u202e") != `\e`+"\n"+`\u202E` {
		t.Fatal("output not escaped")
	}
}
