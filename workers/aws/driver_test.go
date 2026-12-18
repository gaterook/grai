package aws

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
)

type fixture struct {
	t         *testing.T
	d         worker.Driver
	s         worker.Session
	c         gpp.ConnectionConfig
	reference *gpp.HostProcess
	seen      map[string]bool
}

var testLimits = gpp.Limits{MaxRows: 100, MaxCellChars: 1024, MaxResponseBytes: 1 << 20, MaxRequestBytes: 1 << 20, ToolTimeoutMs: 10000, StatementTimeoutMs: 5000, CommandTimeoutMs: 5000, MaxRangeMs: 86400000}

func setup(t *testing.T, kind string, config obj) *fixture {
	t.Helper()
	f := &fixture{t: t, d: workertest.Track(Drivers())[kind], c: gpp.ConnectionConfig{ID: "fixture", Name: "local", Type: kind, Version: 1, Env: gpp.EnvDev, Config: raw(config), SecretFields: []string{"/credentials/secretAccessKey"}}, seen: map[string]bool{}}
	handles := map[string]json.RawMessage{}
	f.s = worker.Session{
		Taint: func(string) error { return nil },
		Secret: func(_ context.Context, ptr string) (string, error) {
			if ptr != "/credentials/secretAccessKey" {
				t.Fatal(ptr)
			}
			return "testing-only", nil
		},
		Seal: func(_ context.Context, purpose string, b json.RawMessage, ttl int64) (string, error) {
			if ok, _ := regexp.MatchString("^[a-z][a-z0-9.-]{0,47}$", purpose); !ok || ttl != 86400 {
				t.Fatal(purpose, ttl)
			}
			h := fmt.Sprintf("handle-%d", len(handles))
			handles[purpose+h] = b
			return h, nil
		},
		Open: func(_ context.Context, purpose, h string) (json.RawMessage, error) { return handles[purpose+h], nil },
		DoAWS: func(q *http.Request) (*http.Response, error) {
			if q.URL.Host != "sts.eu-west-1.amazonaws.com" || q.FormValue("Action") != "GetCallerIdentity" {
				t.Fatal("unexpected STS call")
			}
			r := reply(`<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/alice</Arn><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
			r.Header.Set("Content-Type", "text/xml")
			return r, nil
		},
	}
	if root := os.Getenv("GRAI_AWS_JVM"); root != "" {
		manager := gpp.NewHostManager(gpp.HostManagerConfig{GraiHome: t.TempDir(), PluginHostJar: filepath.Join(root, "plugin-host.jar"), CoreVersion: "0.1.0", DisableSandbox: true}, gpp.NewSecretCallbackRegistry())
		t.Cleanup(func() { manager.ShutdownAll(context.Background()) })
		h, e := manager.GetOrStart(t.Context(), gpp.HostSpec{ID: "aws", Version: "2.1.1", JarPath: filepath.Join(root, "modules", "aws-2.1.1.jar"), SandboxMode: gpp.SandboxTrustedFirstParty})
		if e != nil {
			t.Fatal(e)
		}
		f.reference = h
	}
	return f
}
func reply(body string) *http.Response {
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}
func (f *fixture) params(op string, args obj) gpp.ExecuteParams {
	if args == nil {
		args = obj{}
	}
	return gpp.ExecuteParams{Tool: f.c.Type + "_" + op, Arguments: raw(args), Connection: f.c, Generation: "aws@2.1.1", CallID: "fixture", Limits: testLimits, Policy: gpp.PolicyView{Env: f.c.Env, Section: raw(obj{}), Limits: &testLimits}}
}
func (f *fixture) classify(p gpp.ExecuteParams) gpp.Classification {
	f.t.Helper()
	x := gpp.ClassifyParams{Generation: p.Generation, Call: gpp.ToolCall{CallID: p.CallID, Connection: f.c.Name, Tool: p.Tool, Arguments: p.Arguments}, Connection: p.Connection, Policy: p.Policy}
	got := f.d.Classify(x)
	if f.reference != nil {
		want, e := f.reference.Classify(f.t.Context(), x)
		if e != nil || want.Kind != got.Kind {
			f.t.Fatal(p.Tool, got, want, e)
		}
	}
	return got
}
func (f *fixture) prepare(p gpp.ExecuteParams) gpp.PreparedAction {
	f.t.Helper()
	a, e := f.d.Prepare(f.t.Context(), f.s, gpp.PrepareParams{Connection: p.Connection, Call: gpp.ToolCall{Tool: p.Tool, Arguments: p.Arguments}, Limits: p.Limits, Policy: p.Policy})
	if e != nil {
		f.t.Fatal(e)
	}
	return a
}
func (f *fixture) approve(p gpp.ExecuteParams) gpp.ExecuteParams {
	f.t.Helper()
	a := f.prepare(p)
	if a.Outcome != gpp.PreparedApproval || a.Preview == nil || a.Preview.Payload == nil {
		f.t.Fatal(p.Tool, a)
	}
	p.Approved = true
	p.ApprovalID = "fixture-approval"
	p.ApprovedPayload = a.Preview.Payload
	p.PreparedState = a.PreparedState
	return p
}
func (f *fixture) run(op string, args obj) obj {
	f.t.Helper()
	p := f.params(op, args)
	c := f.classify(p)
	if c.Kind == gpp.ClassificationDeny {
		f.t.Fatal(op, c)
	}
	v := f.d.Preview(gpp.DescribeActionParams{Connection: p.Connection, Call: gpp.ToolCall{Tool: p.Tool, Arguments: p.Arguments}})
	if v.Text == "" {
		f.t.Fatal(op, v)
	}
	if c.Kind == gpp.ClassificationMutation {
		f.reject(p)
		p = f.approve(p)
	}
	res, e := f.d.Execute(f.t.Context(), f.s, p)
	if e != nil || res.IsError {
		f.t.Fatal(op, e, res.Content)
	}
	var data obj
	if json.Unmarshal(res.StructuredContent, &data) != nil {
		f.t.Fatal(op, string(res.StructuredContent))
	}
	f.seen[p.Tool] = true
	return data
}
func (f *fixture) reject(p gpp.ExecuteParams) {
	f.t.Helper()
	if _, e := f.d.Execute(f.t.Context(), f.s, p); e == nil {
		f.t.Fatal("accepted", p.Tool)
	}
}
func (f *fixture) check() {
	f.t.Helper()
	p := gpp.TestParams{Connection: f.c, Limits: testLimits}
	if v := f.d.Test(f.t.Context(), f.s, p); !v.OK {
		f.t.Fatal(v.Error)
	}
	if v := f.d.Health(f.t.Context(), f.s, p); v.State != "healthy" {
		f.t.Fatal(v)
	}
	if _, e := f.d.Describe(f.t.Context(), f.s, gpp.DescribeConnectionParams{Connection: f.c}); e != nil {
		f.t.Fatal(e)
	}
	for _, k := range f.d.Tools {
		if !f.seen[k] {
			f.t.Fatal("missing operation", k)
		}
	}
}
