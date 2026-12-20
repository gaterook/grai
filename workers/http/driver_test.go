package httpconn

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func config(base string) (gpp.ConnectionConfig, gpp.PolicyView) {
	return gpp.ConnectionConfig{Type: "http", ID: "fixture", Name: "fixture", Version: 1, Env: gpp.EnvDev, Config: raw(object{"baseUrls": []string{base}, "advanced": object{"allowPlainHttp": true, "followRedirects": "same-origin"}, "auth": object{"type": "none"}, "mutatingGetPaths": []string{"/danger"}, "graphqlPaths": []string{"/graphql"}})}, gpp.PolicyView{Env: gpp.EnvDev, Section: raw(object{"allowedBaseUrls": []string{base}}), Limits: &gpp.Limits{MaxRequestBytes: 1 << 20, MaxResponseBytes: 1 << 20, ToolTimeoutMs: 10000, MaxRows: 100, MaxLines: 1000, MaxCellChars: 1024, MaxStderrBytes: 1024, MaxOutputBytes: 1 << 20, StatementTimeoutMs: 5000, CommandTimeoutMs: 5000, MaxRangeMs: 86400000}}
}
func passthrough(_ context.Context, b json.RawMessage) (json.RawMessage, error) { return b, nil }
func TestHTTPTools(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "neverExpose")
		switch r.URL.Path {
		case "/graphql":
			if bytes.Contains(data, []byte("GateRookSchema")) {
				w.Write(raw(object{"data": object{"__schema": object{"queryType": object{"name": "Query", "fields": []any{}}, "types": []any{object{"name": "Widget", "kind": "OBJECT"}}}}}))
				return
			}
			w.Write(raw(object{"data": object{"x": 1}}))
		case "/redirect":
			http.Redirect(w, r, "/items", 302)
		case "/items":
			if r.Method == "PUT" && !bytes.Contains(data, []byte("color")) {
				t.Error("lost body")
			}
			w.Write(raw(object{"items": []any{object{"n": 2}}}))
		default:
			t.Errorf("unexpected route %v", r.URL)
		}
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	cfg, policy := config(server.URL)
	d := workertest.Track(Drivers())["http"]
	sess := worker.Session{Do: http.DefaultTransport.RoundTrip, Mask: passthrough}
	classpath := ""
	if dir := os.Getenv("GRAI_HTTP_JVM"); dir != "" {
		output := t.TempDir()
		classpath = strings.Join([]string{output, filepath.Join(dir, "modules", "http-2.1.1.jar"), filepath.Join(dir, "plugin-host.jar")}, string(os.PathListSeparator))
		fixture := filepath.Join("..", "..", "jvm", "connectors", "http", "src", "test", "java", "com", "gaterook", "connectors", "http", "Fixtures.java")
		cmd := exec.CommandContext(t.Context(), "javac", "-proc:none", "-cp", classpath, "-d", output, fixture, "testdata/Reference.java")
		if data, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("%s %v", data, e)
		}
	}
	for _, tc := range []struct {
		tool   string
		args   object
		key    string
		change bool
	}{
		{get, object{"path": "/items", "query": object{"q": []string{"test", "2"}}}, "json", false},
		{request, object{"method": "PUT", "path": "/items", "json": object{"color": "green"}, "expect": object{"status": 200, "json": []any{object{"path": "$.items[0].n", "equals": 2}}}}, "checks", true},
		{graph, object{"path": "/graphql", "query": "query Sample {x}"}, "data", false},
		{mutation, object{"path": "/graphql", "query": "mutation Set {x}"}, "data", true},
		{schema, object{"path": "/graphql"}, "types", false},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			x := gpp.ExecuteParams{Connection: cfg, Policy: policy, Limits: *policy.Limits, Tool: tc.tool, Arguments: raw(tc.args), TimeoutMs: 10000, CallID: "test", Generation: "http@2.1.1", Egress: gpp.EgressGrant{Hosts: []string{u.Hostname()}, TCP: []string{u.Host}, AllowPrivate: []string{"127.0.0.0/8"}}}
			call := gpp.ToolCall{Tool: tc.tool, Arguments: x.Arguments, CallID: x.CallID, Connection: cfg.Name}
			cp := gpp.ClassifyParams{Connection: cfg, Call: call, Policy: policy, Generation: x.Generation}
			cl := d.Classify(cp)
			if cl.Kind == gpp.ClassificationDeny || (cl.Kind == gpp.ClassificationMutation) != tc.change {
				t.Fatal(cl)
			}
			if tc.change {
				if _, e := d.Execute(t.Context(), sess, x); e == nil {
					t.Fatal("unapproved")
				}
				p, e := d.Prepare(t.Context(), sess, gpp.PrepareParams{Connection: cfg, Call: call, Policy: policy})
				if e != nil || p.Preview == nil {
					t.Fatal(e)
				}
				x.ApprovedPayload = p.Preview.Payload
				x.Approved = true
				x.ApprovalID = "approval"
				bad := x
				bad.Arguments = raw(object{"method": "PUT", "path": "/items", "json": object{"color": "red"}})
				if _, e := d.Execute(t.Context(), sess, bad); e == nil {
					t.Fatal("changed body")
				}
			}
			result, e := d.Execute(t.Context(), sess, x)
			if e != nil {
				t.Fatal(e)
			}
			var got object
			if json.Unmarshal(result.StructuredContent, &got) != nil || got[tc.key] == nil || strings.Contains(string(result.StructuredContent), "neverExpose") {
				t.Fatal(string(result.StructuredContent))
			}
			if classpath != "" {
				cmd := exec.CommandContext(t.Context(), "java", "-cp", classpath, "com.gaterook.connectors.http.Reference", string(cfg.Config), tc.tool, string(x.Arguments), server.URL, string(cl.Kind))
				old, e := cmd.Output()
				if e != nil {
					if failure, ok := e.(*exec.ExitError); ok {
						t.Log(string(failure.Stderr))
					}
					t.Fatal(e)
				}
				var want object
				if json.Unmarshal(old, &want) != nil || !reflect.DeepEqual(want[tc.key], got[tc.key]) || got["status"] != want["status"] {
					t.Errorf("JVM %s Go %s", old, result.StructuredContent)
				}
			}
		})
	}
	x := gpp.ExecuteParams{Connection: cfg, Policy: policy, Limits: *policy.Limits, Tool: get, Arguments: raw(object{"path": "/redirect"})}
	r, e := execute(t.Context(), sess, x)
	if e != nil || !strings.Contains(string(r.StructuredContent), "redirects") {
		t.Fatal(e, string(r.StructuredContent))
	}
}
func TestHTTPRestrictions(t *testing.T) {
	c, policy := config("https://example.test")
	for _, a := range []object{{"path": "//other.test"}, {"path": "/%2e%2e/danger"}, {"path": "/dAnger;id"}, {"path": "/graphql?query=q"}, {"path": "https://other.test/"}, {"path": "/test", "headers": object{"x-Original-URL": "x"}}, {"path": "/test", "headers": object{"Authorization": "x"}}} {
		if _, e := makePlan(c, gpp.ToolCall{Tool: get, Arguments: raw(a)}, &policy); e == nil {
			t.Errorf("accepted %v", a)
		}
	}
	for _, q := range []string{"query Read{x} mutation Write{y}", "subscription Read{x}", "mutation Read{x}", "query Read{x} query Read{y}"} {
		if _, e := makePlan(c, gpp.ToolCall{Tool: graph, Arguments: raw(object{"path": "/graphql", "operationName": "Read", "query": q})}, &policy); e == nil {
			t.Fatal(q)
		}
	}
	if len(supports(gpp.SupportsToolParams{Connection: c, Tools: names}).Supported) != 5 || !slices.Equal(supports(gpp.SupportsToolParams{Tools: names}).Supported, []string{get, request}) {
		t.Fatal("graphql availability")
	}
	sent := false
	session := worker.Session{Do: func(r *http.Request) (*http.Response, error) {
		sent = true
		b, _ := io.ReadAll(r.Body)
		if !bytes.Contains(b, []byte("hello")) {
			t.Error("missing part")
		}
		return &http.Response{Body: io.NopCloser(strings.NewReader("{}")), StatusCode: 200}, nil
	}}
	args := raw(object{"method": "POST", "path": "/items", "multipart": []object{{"name": "a", "filename": "x", "base64": "aGVsbG8="}}})
	p, e := makePlan(c, gpp.ToolCall{Tool: request, Arguments: args}, &policy)
	if e != nil || !p.mandatory {
		t.Fatal(e)
	}
	x := gpp.ExecuteParams{Connection: c, Policy: policy, Limits: *policy.Limits, Approved: true, ApprovedPayload: p.binding(c), Tool: request, Arguments: args}
	if _, e := execute(t.Context(), session, x); e == nil || sent {
		t.Fatal("upload without human")
	}
	x.ApprovalID = "human"
	if _, e := execute(t.Context(), session, x); e != nil || !sent {
		t.Fatal(e)
	}
}

// A JSON body that would decode into more values than the budget allows is
// returned whole as text.
func TestOverBudgetJSONStaysText(t *testing.T) {
	var body bytes.Buffer
	body.WriteString("[")
	for body.Len() < 6<<20 {
		body.WriteString(`{"a":0},`)
	}
	body.WriteString(`{"a":0}]`)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(body.Bytes())
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	cfg, policy := config(server.URL)
	policy.Limits.MaxResponseBytes = 8 << 20
	x := gpp.ExecuteParams{Connection: cfg, Policy: policy, Limits: *policy.Limits, Tool: get, Arguments: raw(object{"path": "/items"}), TimeoutMs: 10000, CallID: "test", Generation: "http@2.1.1", Egress: gpp.EgressGrant{Hosts: []string{u.Hostname()}, TCP: []string{u.Host}, AllowPrivate: []string{"127.0.0.0/8"}}}
	result, e := workertest.Track(Drivers())["http"].Execute(t.Context(), worker.Session{Do: http.DefaultTransport.RoundTrip, Mask: passthrough}, x)
	var got struct {
		JSON      any
		Text      string
		Truncated bool
	}
	if e != nil || json.Unmarshal(result.StructuredContent, &got) != nil || got.JSON != nil || got.Text != body.String() || got.Truncated {
		t.Fatal(e, got.JSON != nil, len(got.Text), got.Truncated)
	}
}
