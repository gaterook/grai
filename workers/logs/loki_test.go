package logs

import (
	"context"
	"encoding/json"
	"fmt"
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
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
)

var limits = gpp.Limits{MaxRows: 100, MaxLines: 1000, MaxCellChars: 1024, MaxResponseBytes: 1 << 20, MaxRequestBytes: 1 << 20, MaxOutputBytes: 1 << 20, MaxStderrBytes: 1 << 20, ToolTimeoutMs: 10000, MaxRangeMs: 86400000, StatementTimeoutMs: 5000, CommandTimeoutMs: 5000}

func fixture(service, base, tool, args string) gpp.ExecuteParams {
	u, _ := url.Parse(base)
	return gpp.ExecuteParams{Generation: "logs@2.1.1", CallID: "fixture", CallToken: "token", Tool: service + "_" + tool, Arguments: json.RawMessage(args), Connection: gpp.ConnectionConfig{ID: "fixture", Name: "local", Type: service, Version: 1, Env: gpp.EnvDev, Config: raw(obj{"url": base, "auth": obj{"mode": "none"}})}, TimeoutMs: 10000, Limits: limits, Egress: gpp.EgressGrant{Hosts: []string{u.Hostname()}, TCP: []string{u.Host}, AllowPrivate: []string{"127.0.0.0/8"}}}
}

type handles struct {
	saved   []byte
	purpose string
}

func (h *handles) SealHandle(purpose, id string, payload []byte, ttl ...time.Duration) (string, error) {
	h.saved = payload
	h.purpose = purpose
	return "test-handle", nil
}
func (h *handles) OpenHandle(purpose, id, handle string) ([]byte, error) {
	if handle != "test-handle" || purpose != h.purpose {
		return nil, fmt.Errorf("invalid token")
	}
	return h.saved, nil
}
func (h *handles) session(c *http.Client) worker.Session {
	return worker.Session{Do: c.Do,
		Seal: func(_ context.Context, key string, b json.RawMessage, ttl int64) (string, error) {
			return h.SealHandle(key, "fixture", b, time.Duration(ttl)*time.Second)
		},
		Open: func(_ context.Context, key, token string) (json.RawMessage, error) {
			return h.OpenHandle(key, "fixture", token)
		},
		Mask: func(_ context.Context, b json.RawMessage) (json.RawMessage, error) { return b, nil },
	}
}

type jvm struct {
	host     *gpp.HostProcess
	registry *gpp.SecretCallbackRegistry
}

func reference(t *testing.T) *jvm {
	t.Helper()
	dir := os.Getenv("GRAI_LOGS_JVM")
	if dir == "" {
		return nil
	}
	root, e := filepath.Abs(dir)
	if e != nil {
		t.Fatal(e)
	}
	reg := gpp.NewSecretCallbackRegistry()
	manager := gpp.NewHostManager(gpp.HostManagerConfig{GraiHome: t.TempDir(), PluginHostJar: filepath.Join(root, "plugin-host.jar"), CoreVersion: "0.1.0", DisableSandbox: true}, reg)
	t.Cleanup(func() { manager.ShutdownAll(context.Background()) })
	h, e := manager.GetOrStart(t.Context(), gpp.HostSpec{ID: "logs", Version: "2.1.1", JarPath: filepath.Join(root, "modules", "logs-2.1.1.jar"), SandboxMode: gpp.SandboxTrustedFirstParty})
	if e != nil {
		t.Fatal(e)
	}
	return &jvm{h, reg}
}
func check(t *testing.T, d worker.Driver, x gpp.ExecuteParams, j *jvm, session worker.Session, key string) {
	t.Helper()
	call := gpp.ToolCall{CallID: x.CallID, Tool: x.Tool, Arguments: x.Arguments, Connection: x.Connection.Name}
	cp := gpp.ClassifyParams{Generation: x.Generation, Call: call, Connection: x.Connection, Policy: gpp.PolicyView{Env: gpp.EnvDev, Section: raw(obj{}), Limits: &x.Limits}}
	kind := d.Classify(cp)
	if kind.Kind == gpp.ClassificationDeny {
		t.Fatal(kind)
	}
	pp := gpp.DescribeActionParams{Generation: x.Generation, Call: call, Connection: x.Connection}
	preview := d.Preview(pp)
	if preview.Payload == nil {
		t.Fatalf("missing payload: %+v", preview)
	}
	if kind.Kind == gpp.ClassificationMutation {
		x.Approved = true
		x.ApprovedPayload = preview.Payload
	}
	got, e := d.Execute(t.Context(), session, x)
	if e != nil {
		t.Fatal(e)
	}
	result := object(decode(got.StructuredContent))
	if result[key] == nil || got.IsError {
		t.Fatalf("missing %q: %s", key, got.StructuredContent)
	}
	if j == nil {
		return
	}
	permit, e := j.registry.Open(j.host.Instance, x.Generation, x.Connection.ID, x.CallID, nil, nil, &handles{}, nil, &gpp.CallServices{MaskPreview: func(b json.RawMessage) (json.RawMessage, error) { return b, nil }}, true)
	if e != nil {
		t.Fatal(e)
	}
	defer permit.Close()
	x.CallToken = permit.Token()
	cl, e := j.host.Classify(t.Context(), cp)
	if e != nil || cl.Kind != kind.Kind {
		t.Fatal(cl, e)
	}
	pv, e := j.host.DescribeAction(t.Context(), pp)
	if e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(decode(preview.Payload), decode(pv.Payload)) {
		t.Errorf("Go preview %s JVM preview %s", preview.Payload, pv.Payload)
	}
	want, e := j.host.Execute(t.Context(), x)
	if e != nil {
		t.Fatal(e)
	}
	expected := object(decode(want.StructuredContent))
	delete(result, "waitedMs")
	delete(expected, "waitedMs")
	if !reflect.DeepEqual(result, expected) || got.Truncated != want.Truncated || got.TruncatedReason != want.TruncatedReason {
		t.Errorf("Go %s\nJVM %s", got.StructuredContent, want.StructuredContent)
	}
}

const window = `"from":"2024-01-01T00:00:00Z","to":"2024-01-01T01:00:00Z"`
const selector = `"query":"{job=\"web\"}"`
const streams = `{"data":{"resultType":"streams","result":[{"stream":{"job":"web"},"values":[["1704067202000000000","INFO line",{"structuredMetadata":{"detected_level":"error"},"parsed":{"name":"foo"}}],["1704067201000000000","WARN start"]]}],"stats":{"summary":{"totalBytesProcessed":200,"totalLinesProcessed":2}}}}`

func TestLokiTools(t *testing.T) {
	d := workertest.Track(Drivers())["loki"]
	j := reference(t)
	cases := []struct{ tool, args, path, data, key string }{
		{"search", "{" + window + "," + selector + "}", "query_range", streams, "entries"},
		{"search", "{" + window + "," + selector + `,"limit":1}`, "query_range", streams, "nextCursor"},
		{"search", "{" + window + `,"query":"sum(rate({job=\"web\"}[1m]))"}`, "query_range", `{"data":{"resultType":"matrix","result":[{"metric":{"job":"web"},"values":[[1704067201,"2"]]}]}}`, "aggregate"},
		{"context", `{"timestamp":"2024-01-01T00:00:02Z",` + selector + "}", "query_range", streams, "entries"},
		{"patterns", "{" + window + "," + selector + "}", "patterns", `{"data":[{"pattern":"a <*>","samples":[[1,2],[2,4]]}]}`, "patterns"},
		{"labels", "{" + window + `,"match":"jo"}`, "labels", `{"data":["job","team"]}`, "names"},
		{"label_values", "{" + window + `,"field":"job"}`, "label/job/values", `{"data":["web","api"]}`, "values"},
		{"tail", `{"since":"2024-01-01T00:00:00Z","wait":0,` + selector + "}", "query_range", streams, "nextCursor"},
	}
	for _, tc := range cases {
		t.Run(tc.tool, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/prefix"+lokiBase+tc.path || r.Method != "GET" || r.Header.Get("X-Loki-Response-Encoding-Flags") != "categorize-labels" {
					t.Errorf("request %v", r.URL)
				}
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, tc.data)
			}))
			defer srv.Close()
			x := fixture("loki", srv.URL+"/prefix", tc.tool, tc.args)
			if tc.tool == "tail" {
				x.Limits.MaxRangeMs = 3650 * 86400000
			}
			check(t, d, x, j, (&handles{}).session(srv.Client()), tc.key)
			checkLegacyRoute(t, x, tc.tool, (&handles{}).session(srv.Client()), tc.key)
		})
	}
}

func TestLokiCursorRangeAndMask(t *testing.T) {
	d := workertest.Track(Drivers())["loki"]
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/values") {
			io.WriteString(w, `{"data":["never-show"]}`)
			return
		}
		io.WriteString(w, streams)
	}))
	defer srv.Close()
	x := fixture("loki", srv.URL, "search", "{"+window+","+selector+`,"limit":1}`)
	h := &handles{}
	s := h.session(srv.Client())
	first, e := d.Execute(t.Context(), s, x)
	if e != nil || !first.Truncated {
		t.Fatal(e)
	}
	x.Arguments = raw(obj{"query": `{job="web"}`, "cursor": "lc1.test-handle", "limit": 1})
	second, e := d.Execute(t.Context(), s, x)
	if e != nil || !strings.Contains(string(second.StructuredContent), "WARN start") || strings.Contains(string(second.StructuredContent), "INFO line") {
		t.Fatal(e, string(second.StructuredContent))
	}
	x.Arguments = raw(obj{"query": "other", "cursor": "lc1.test-handle"})
	if _, e = d.Execute(t.Context(), s, x); e == nil {
		t.Error("cursor reused on different query")
	}
	for _, query := range []string{`sum(rate({job="a"}[48h]))`, `{job="a"} /* [5m] */ [2d]`} {
		x.Arguments = raw(obj{"query": query})
		if _, e = d.Execute(t.Context(), worker.Session{}, x); e == nil {
			t.Error("oversized range accepted")
		}
	}
	x = fixture("loki", srv.URL, "label_values", `{"field":"token"}`)
	s.Mask = func(_ context.Context, b json.RawMessage) (json.RawMessage, error) {
		if object(decode(b))["token"] != "never-show" {
			t.Fatal(string(b))
		}
		return raw(obj{"token": "‹masked›"}), nil
	}
	r, e := d.Execute(t.Context(), s, x)
	if e != nil || strings.Contains(string(raw(r)), "never-show") {
		t.Fatal(e, string(raw(r)))
	}
}

func TestLokiProbes(t *testing.T) {
	var requests []string
	s := worker.Session{Do: func(r *http.Request) (*http.Response, error) {
		requests = append(requests, r.URL.Path)
		b := `{"data":["job"]}`
		status := 200
		if strings.HasSuffix(r.URL.Path, "buildinfo") {
			b = `{"version":"3.0"}`
		}
		if r.Method == "POST" {
			data, _ := io.ReadAll(r.Body)
			if string(data) != `{"streams":[]}` {
				t.Fatal("unexpected probe")
			}
			status = 403
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(b))}, nil
	}}
	x := fixture("loki", "http://localhost", "labels", "{}")
	d := workertest.Track(Drivers())["loki"]
	p := gpp.TestParams{Connection: x.Connection}
	result := d.Test(t.Context(), s, p)
	if !result.OK || result.Permissions.Level != "READ" || !slices.Equal(requests, []string{"/ready", lokiBase + "status/buildinfo", lokiBase + "labels", lokiBase + "push"}) {
		t.Fatal(result)
	}
	if h := d.Health(t.Context(), s, p); h.State != "HEALTHY" {
		t.Fatal(h)
	}
	if desc, e := d.Describe(t.Context(), s, gpp.DescribeConnectionParams{Connection: x.Connection, Object: "job"}); e != nil || object(decode(desc.Value))["label"] != "job" {
		t.Fatal(desc, e)
	}
	if suggestion := d.Suggest(t.Context(), s, gpp.SuggestParams{Connection: x.Connection, Scope: gpp.SuggestScopeService}); len(suggestion.Notes) == 0 {
		t.Fatal(suggestion)
	}
}

func TestLokiProjectDiscovery(t *testing.T) {
	r := workertest.Track(Drivers())["loki"].DiscoverProjects(t.Context(), worker.Session{}, gpp.TestParams{})
	if r.OK || r.Error == nil || r.Error.Code != "discovery-unavailable" {
		t.Fatal(r)
	}
}
