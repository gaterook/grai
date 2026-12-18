package firebase

import (
	"bytes"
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
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
)

func reference(t *testing.T) *gpp.HostProcess {
	t.Helper()
	root := os.Getenv("GRAI_FIREBASE_JVM")
	if root == "" {
		return nil
	}
	manager := gpp.NewHostManager(gpp.HostManagerConfig{GraiHome: t.TempDir(), PluginHostJar: filepath.Join(root, "plugin-host.jar"), CoreVersion: "0.6.1", DisableSandbox: true}, nil)
	t.Cleanup(func() { manager.ShutdownAll(context.Background()) })
	h, err := manager.GetOrStart(t.Context(), gpp.HostSpec{ID: "gcp", Version: "2.1.1", JarPath: filepath.Join(root, "modules", "gcp-2.1.1.jar"), SandboxMode: gpp.SandboxTrustedFirstParty})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func emulator(endpoint string, paths ...string) gpp.ConnectionConfig {
	return gpp.ConnectionConfig{Type: "firebase-rtdb", Name: "notes", ID: "db", Env: gpp.EnvDev, Version: 1, Config: encode(object{"credentials": object{"source": "adc"}, "databaseUrl": "https://grai-demo.firebaseio.com", "advanced": object{"emulator": endpoint}, "paths": paths})}
}
func TestRealtime(t *testing.T) {
	h := reference(t)
	driver := workertest.Track(Drivers())["firebase-rtdb"]
	seen := map[string]bool{}
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "Bearer owner" || r.URL.Query().Get("ns") != "grai-demo" {
			t.Error("wrong credentials or namespace")
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case "GET":
			switch r.URL.Path {
			case "/.settings/rules.json":
				fmt.Fprint(w, `{"rules":{".read":false}}`)
			case "/.json":
				fmt.Fprint(w, `{"notes":true,"hidden":true}`)
			case "/notes.json":
				if r.URL.Query().Get("limitToFirst") != "3" || r.URL.Query().Get("orderBy") != "\"score\"" {
					t.Error("lost query limits")
				}
				fmt.Fprint(w, `{"abc":{"score":2}}`)
			default:
				t.Errorf("unexpected GET %s", r.URL.Path)
			}
		case "POST":
			body, _ := io.ReadAll(r.Body)
			if r.URL.Path != "/notes.json" || string(body) != "1" {
				t.Errorf("unexpected push %s %s", r.URL.Path, body)
			}
			fmt.Fprint(w, `{"name":"new"}`)
		case "PATCH", "PUT", "DELETE":
			if r.URL.Query().Get("print") != "silent" {
				t.Error("missing print=silent")
			}
			body, _ := io.ReadAll(r.Body)
			expected := map[string]string{"PUT": `/notes.json {"x":42}`, "PATCH": `/.json {"notes/x":null}`, "DELETE": "/notes.json "}
			var compact bytes.Buffer
			if len(body) > 0 && json.Compact(&compact, body) != nil || r.URL.Path+" "+compact.String() != expected[r.Method] {
				t.Errorf("unexpected %s %s %s", r.Method, r.URL.Path, body)
			}
			w.WriteHeader(204)
		default:
			t.Errorf("unexpected method %s", r.Method)
		}
	}))
	defer server.Close()
	session := worker.Session{Do: server.Client().Do, Secret: func(context.Context, string) (string, error) {
		t.Fatal("emulator accessed Google credentials")
		return "", nil
	}}
	uri, _ := url.Parse(server.URL)
	lim := gpp.Limits{MaxRows: 3, MaxLines: 1000, MaxCellChars: 1024, MaxResponseBytes: 1 << 20, MaxRequestBytes: 1 << 20, ToolTimeoutMs: 5000, MaxRangeMs: 86400000, MaxOutputBytes: 1 << 20, MaxStderrBytes: 1 << 20, StatementTimeoutMs: 5000, CommandTimeoutMs: 5000}
	for _, tc := range []struct{ tool, args, part string }{
		{read, `{}`, "notes"},
		{read, `{"path":"/notes","orderBy":"score","limitToFirst":5}`, "score"},
		{rules, `{}`, "rules"},
		{write, `{"path":"notes","operation":"set","value":{"x":42}}`, "written"},
		{write, `{"path":"/notes","operation":"push","value":1}`, "/notes/new"},
		{write, `{"path":"/","operation":"update","value":{"notes/x":null}}`, "written"},
		{write, `{"path":"/notes","operation":"delete"}`, "written"},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			x := gpp.ExecuteParams{Generation: "gcp@2.1.1", CallID: "a", CallToken: "test-token", Connection: emulator(server.URL), Tool: tc.tool, Arguments: json.RawMessage(tc.args), Limits: lim, TimeoutMs: 5000, Egress: gpp.EgressGrant{Hosts: []string{uri.Hostname()}, TCP: []string{uri.Host}, AllowPrivate: []string{"127.0.0.0/8"}}}
			call := gpp.ToolCall{CallID: x.CallID, Connection: x.Connection.Name, Tool: x.Tool, Arguments: x.Arguments}
			p := gpp.ClassifyParams{Generation: x.Generation, Call: call, Connection: x.Connection, Policy: gpp.PolicyView{Section: json.RawMessage("{}"), Env: gpp.EnvDev, Limits: &lim}}
			c := driver.Classify(p)
			if c.Kind == gpp.ClassificationDeny || (c.Kind == gpp.ClassificationMutation) != (tc.tool == write) {
				t.Fatal(c)
			}
			pp := gpp.DescribeActionParams{Generation: x.Generation, Call: call, Connection: x.Connection}
			prev := driver.Preview(pp)
			if x.Tool == write {
				before := requests.Load()
				if _, err := driver.Execute(t.Context(), session, x); err == nil {
					t.Fatal("unapproved")
				}
				x.Approved = true
				x.ApprovalID = "test"
				x.ApprovedPayload = json.RawMessage(`{"operation":"delete","path":"/other"}`)
				if _, err := driver.Execute(t.Context(), session, x); err == nil || requests.Load() != before {
					t.Fatal("payload substitution")
				}
				x.ApprovedPayload = prev.Payload
			}
			got, err := driver.Execute(t.Context(), session, x)
			if err != nil || got.IsError || !strings.Contains(string(got.StructuredContent), tc.part) {
				t.Fatalf("result %s %v", got.StructuredContent, err)
			}
			seen[tc.tool] = true
			if h != nil {
				ref, err := h.Classify(t.Context(), p)
				if err != nil || ref.Kind != c.Kind {
					t.Fatalf("reference %v %v", ref, err)
				}
				expected, err := h.DescribeAction(t.Context(), pp)
				if err != nil {
					t.Fatal(err)
				}
				compare(t, prev.Payload, expected.Payload)
				res, err := h.Execute(t.Context(), x)
				if err != nil {
					t.Fatal(err)
				}
				compare(t, got.StructuredContent, res.StructuredContent)
			}
		})
	}
	for _, tool := range driver.Tools {
		if !seen[tool] {
			t.Errorf("missing successful execution for %s", tool)
		}
	}
	conn := emulator(server.URL, "not*")
	v, err := driver.Execute(t.Context(), session, gpp.ExecuteParams{Tool: read, Arguments: json.RawMessage("{}"), Connection: conn})
	if err != nil || strings.Contains(string(v.StructuredContent), "hidden") {
		t.Fatalf("leaked root: %s", v.StructuredContent)
	}
	if !driver.Test(t.Context(), session, gpp.TestParams{Connection: conn}).OK || driver.Health(t.Context(), session, gpp.TestParams{Connection: conn}).State != "healthy" {
		t.Fatal("probe")
	}
	if got := driver.Suggest(t.Context(), session, gpp.SuggestParams{Connection: conn, Scope: gpp.SuggestScopeService}); len(got.Fields["/paths"].Options) != 1 {
		t.Fatalf("suggestions %+v", got)
	}
	if got, err := driver.Describe(t.Context(), session, gpp.DescribeConnectionParams{Connection: conn}); err != nil || !strings.Contains(string(got.Value), "emulator") {
		t.Fatal("description")
	}
}
func compare(t *testing.T, a, b []byte) {
	t.Helper()
	var x, y any
	if decode(a, &x) != nil || decode(b, &y) != nil || !reflect.DeepEqual(x, y) {
		t.Errorf("Go %s, JVM %s", a, b)
	}
}
func TestDeny(t *testing.T) {
	conn := emulator("http://127.0.0.1:9000", "notes")
	for _, tc := range []struct{ tool, args string }{
		{read, `{"path":"/a%2fb"}`}, {read, `{"path":"notes/../other"}`}, {read, `{"shallow":false}`},
		{read, `{"limitToLast":1}`}, {read, `{"orderBy":"$key","equalTo":null,"endAt":"x"}`}, {rules, `{}`},
		{write, `{"operation":"update","path":"/","value":{"notes/x":1,"hidden":2}}`},
		{write, `{"operation":"delete","path":"/"}`}, {write, `{"operation":"set","path":"notes","value":null}`},
		{write, `{"operation":"set","path":"notes","value":{"bad.key":2}}`},
	} {
		if _, err := plan(conn, tc.tool, json.RawMessage(tc.args), gpp.Limits{}); err == nil {
			t.Error(tc.args)
		}
	}
	conn.Env = gpp.EnvProd
	if _, err := settings(conn); err == nil {
		t.Fatal("prod emulator")
	}
	for _, endpoint := range []string{"http://example.org:9000", "http://localhost:99999", "http://localhost:80@127.0.0.1:22"} {
		if _, err := settings(emulator(endpoint)); err == nil {
			t.Error(endpoint)
		}
	}
}

func TestCredentials(t *testing.T) {
	var contacted, tainted []string
	adc := filepath.Join(t.TempDir(), "credentials.json")
	if err := os.WriteFile(adc, []byte(`{"type":"authorized_user","client_id":"test-id","client_secret":"test-secret","refresh_token":"test-refresh","token_uri":"http://untrusted.invalid/"}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", adc)
	session := worker.Session{Taint: func(v string) error { tainted = append(tainted, v); return nil }, Do: func(r *http.Request) (*http.Response, error) {
		contacted = append(contacted, r.URL.Host)
		var data string
		switch r.URL.Host {
		case "oauth2.googleapis.com":
			data = `{"access_token":"short","expires_in":100,"token_type":"Bearer"}`
		case "iamcredentials.googleapis.com":
			if r.Header.Get("Authorization") != "Bearer short" {
				t.Error("wrong principal")
			}
			data = `{"accessToken":"borrowed"}`
		case "demo.firebaseio.com":
			if r.Header.Get("Authorization") != "Bearer borrowed" {
				t.Error("wrong database token")
			}
			data = `{"a":true}`
		default:
			t.Fatalf("unexpected host %s", r.URL.Host)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data)), Header: http.Header{"Content-Type": []string{"application/json"}}}, nil
	}}
	driver := workertest.Track(Drivers())["firebase-rtdb"]
	conn := gpp.ConnectionConfig{Type: "firebase-rtdb", Config: json.RawMessage(`{"databaseUrl":"https://demo.firebaseio.com","credentials":{"source":"adc","impersonate":"dev@dev.iam.gserviceaccount.com"}}`)}
	if _, err := driver.Execute(t.Context(), session, gpp.ExecuteParams{Tool: read, Connection: conn, Arguments: json.RawMessage("{}")}); err != nil {
		t.Fatal(err)
	}
	if len(contacted) != 3 || strings.Join(tainted, ",") != "short,borrowed" {
		t.Fatal(contacted, tainted)
	}
}
