package vector

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
	"github.com/gaterook/grai/workers/internal/store/storetest"
)

type fixture struct {
	compare storetest.Compare
	*testing.T
	worker.Driver
	conn    gpp.ConnectionConfig
	session worker.Session
	calls   map[string]bool
	last    string
}
type responder func(method, path string, body object) (int, string)

func setup(t *testing.T, kind, config, header, value string, reply responder) *fixture {
	t.Helper()
	f := &fixture{T: t, Driver: workertest.Track(Drivers())[kind], conn: gpp.ConnectionConfig{ID: "db1", Name: "Demo", Version: 5, Type: kind, Config: json.RawMessage(config)}, calls: map[string]bool{}}
	f.session = worker.Session{
		Secret: func(ctx context.Context, ptr string) (string, error) { return "token-secret", nil },
		Do: func(req *http.Request) (*http.Response, error) {
			if header != "" && req.Header.Get(header) != value {
				t.Fatalf("invalid %s header", header)
			}
			var data []byte
			if req.Body != nil {
				data, _ = io.ReadAll(req.Body)
				req.Body.Close()
			}
			v, _ := decode(data)
			f.last = req.Method + " " + req.URL.String() + "\n" + string(data)
			status, response := reply(req.Method, req.URL.RequestURI(), obj(v))
			if status == 0 {
				t.Fatalf("unexpected request %s", f.last)
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(response))}, nil
		},
	}
	f.compare = storetest.JVM(t, reply)
	return f
}
func (f *fixture) params(tool, args string) gpp.ExecuteParams {
	return gpp.ExecuteParams{Tool: tool, Connection: f.conn, Arguments: json.RawMessage(args), Limits: gpp.Limits{MaxRows: 100, MaxResponseBytes: 1048576}}
}
func (f *fixture) classify(tool, args string) gpp.Classification {
	return f.Classify(gpp.ClassifyParams{Connection: f.conn, Call: gpp.ToolCall{Tool: tool, Arguments: json.RawMessage(args)}, Policy: gpp.PolicyView{RulePrefix: "test"}})
}
func (f *fixture) denied(tool, args string) {
	f.Helper()
	if cl := f.classify(tool, args); cl.Kind != gpp.ClassificationDeny || !strings.HasPrefix(cl.RuleID, "test.") {
		f.Fatalf("accepted %s %s", tool, args)
	}
	f.compare(f.conn, tool, args, gpp.ClassificationDeny, nil)
}
func (f *fixture) prepare(tool, args string) gpp.PreparedAction {
	f.Helper()
	a, err := f.Prepare(f.Context(), f.session, gpp.PrepareParams{Connection: f.conn, Call: gpp.ToolCall{Tool: tool, Arguments: json.RawMessage(args)}})
	if err != nil {
		f.Fatal(err)
	}
	return a
}
func (f *fixture) approval(tool, args string) gpp.ExecuteParams {
	f.Helper()
	p := f.params(tool, args)
	if _, err := f.Execute(f.Context(), f.session, p); err == nil {
		f.Fatal("unapproved mutation accepted")
	}
	a := f.prepare(tool, args)
	if a.Outcome != gpp.PreparedApproval || a.Preview == nil || a.Preview.Kind != "HTTP" || strings.Contains(a.Preview.Text, "token-secret") {
		f.Fatalf("invalid approval: %s %s", a.Outcome, a.Message)
	}
	p.Approved = true
	p.ApprovedPayload = a.Preview.Payload
	p.ApprovalID = "yes"
	p.Arguments = json.RawMessage(`{"collection":"changed"}`)
	return p
}
func (f *fixture) run(tool, args string, contains ...string) object {
	f.Helper()
	p := f.params(tool, args)
	cl := f.classify(tool, args)
	if isChange(tool) {
		if cl.Kind != gpp.ClassificationMutation || len(cl.Facts) == 0 {
			f.Fatalf("classification %+v", cl)
		}
		p = f.approval(tool, args)
	} else if cl.Kind != gpp.ClassificationRead {
		f.Fatalf("classification %+v", cl)
	}
	res, err := f.Execute(f.Context(), f.session, p)
	if err != nil || len(res.Content) != 1 || res.IsError {
		f.Fatalf("%s %v %+v", tool, err, res)
	}
	for _, key := range contains {
		if !strings.Contains(string(res.StructuredContent), key) {
			f.Fatalf("%s missing %s in %s", tool, key, res.StructuredContent)
		}
	}
	f.compare(f.conn, tool, args, cl.Kind, res.StructuredContent)
	f.calls[tool] = true
	v, _ := decode(res.StructuredContent)
	return obj(v)
}
func (f *fixture) verify(n int) {
	f.Helper()
	if len(f.Tools) != n {
		f.Fatal(f.Tools)
	}
	for _, tool := range f.Tools {
		if !f.calls[tool] {
			f.Fatal("untested tool", tool)
		}
	}
	r := f.Test(f.Context(), f.session, gpp.TestParams{Connection: f.conn})
	if !r.OK {
		f.Fatalf("connection test failed: %+v", r.Error)
	}
	sug := f.Suggest(f.Context(), f.session, gpp.SuggestParams{Connection: f.conn, Scope: gpp.SuggestScopeService})
	if len(sug.Fields["/collections"].Options) == 0 {
		f.Fatalf("no collection suggestions: %v", sug.Notes)
	}
	d, err := f.Describe(f.Context(), f.session, gpp.DescribeConnectionParams{Connection: f.conn, Object: "demo"})
	if err != nil || !strings.Contains(string(d.Value), describe) {
		f.Fatalf("describe failed %v %s", err, d.Value)
	}
}
func (f *fixture) requestHas(parts ...string) {
	f.Helper()
	for _, v := range parts {
		if !strings.Contains(f.last, v) {
			f.Fatal(fmt.Sprintf("missing %s in %s", v, f.last))
		}
	}
}

func TestMalformedCollectionScopeCannotGrantAccess(t *testing.T) {
	for kind, driver := range workertest.Track(Drivers()) {
		t.Run(kind, func(t *testing.T) {
			s := worker.Session{Do: func(*http.Request) (*http.Response, error) {
				t.Fatal("malformed scope reached transport")
				return nil, nil
			}}
			for _, scope := range []string{`"team*"`, `{}`, `null`, `[""]`, `["*", 1]`} {
				conn := gpp.ConnectionConfig{Type: kind, Config: json.RawMessage(`{"url":"https://db.example","collections":` + scope + `}`)}
				args := json.RawMessage("{}")
				cl := driver.Classify(gpp.ClassifyParams{Connection: conn, Call: gpp.ToolCall{Tool: list, Arguments: args}})
				if cl.Kind != gpp.ClassificationDeny {
					t.Fatalf("accepted %s", scope)
				}
				if _, err := driver.Execute(t.Context(), s, gpp.ExecuteParams{Connection: conn, Tool: list, Arguments: args}); err == nil || !strings.Contains(err.Error(), "collection") {
					t.Fatalf("scope %s: %v", scope, err)
				}
			}
		})
	}
}
