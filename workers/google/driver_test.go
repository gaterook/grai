package google

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
)

type fixture struct {
	t      *testing.T
	d      worker.Driver
	c      gpp.ConnectionConfig
	s      worker.Session
	owner  string
	ctx    context.Context
	policy gpp.PolicyView
}

func response(status int, v any) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(raw(v)))}
}
func setup(t *testing.T, kind string, cfg obj, do func(*http.Request) *http.Response) *fixture {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	t.Cleanup(cancel)
	f := &fixture{t: t, d: workertest.Track(Drivers())[kind], ctx: ctx, c: gpp.ConnectionConfig{Type: kind, ID: "test", Name: "test", Version: 1, Env: gpp.EnvDev, Config: raw(cfg)}, owner: "alice"}
	adc := filepath.Join(t.TempDir(), "adc.json")
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", adc)
	if e := os.WriteFile(adc, raw(obj{"type": "authorized_user", "client_id": "test", "client_secret": "secret", "quota_project_id": "sample-project", "refresh_token": "refresh"}), 0600); e != nil {
		t.Fatal(e)
	}
	handles := map[string]json.RawMessage{}
	f.s = worker.Session{
		CallerScope: func(context.Context) (string, error) { return f.owner, nil },
		Taint:       func(string) error { return nil },
		Seal: func(_ context.Context, purpose string, payload json.RawMessage, ttl int64) (string, error) {
			if !regexp.MustCompile("^[a-z][a-z0-9.-]{0,47}$").MatchString(purpose) || ttl <= 0 {
				t.Fatalf("purpose %s ttl %d", purpose, ttl)
			}
			token := fmt.Sprintf("%s-%d", purpose, len(handles))
			handles[token] = payload
			return token, nil
		},
		Open: func(_ context.Context, purpose, token string) (json.RawMessage, error) { return handles[token], nil },
		Do: func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == "oauth2.googleapis.com" {
				if r.FormValue("refresh_token") != "refresh" {
					t.Error("invalid token exchange")
				}
				return response(200, obj{"access_token": "access"}), nil
			}
			if r.URL.Host == "cloudresourcemanager.googleapis.com" && r.URL.Path == "/v3/projects:search" {
				return response(200, obj{"projects": []obj{{"projectId": "sample-project"}}}), nil
			}
			if r.URL.Scheme == "http" {
				if r.Header.Get("Authorization") != "" {
					t.Fatal("credential leak to emulator")
				}
			} else if r.Header.Get("Authorization") != "Bearer access" && regexp.MustCompile("[.]googleapis[.]com$").MatchString(r.URL.Host) {
				t.Fatal("missing access token")
			}
			return do(r), nil
		},
	}
	return f
}
func (f *fixture) params(op string, args obj) gpp.ExecuteParams {
	if args == nil {
		args = obj{}
	}
	return gpp.ExecuteParams{Connection: f.c, Tool: f.c.Type + "_" + op, Arguments: raw(args), Policy: f.policy, Limits: gpp.Limits{MaxRows: 100, MaxCellChars: 2000, MaxResponseBytes: 1 << 20}}
}
func (f *fixture) approve(p gpp.ExecuteParams) gpp.ExecuteParams {
	f.t.Helper()
	call := gpp.ToolCall{Tool: p.Tool, Arguments: p.Arguments}
	if f.d.Prepare == nil {
		p.ApprovedPayload = f.d.Preview(gpp.DescribeActionParams{Connection: f.c, Call: call}).Payload
	} else {
		v, e := f.d.Prepare(f.ctx, f.s, gpp.PrepareParams{Connection: f.c, Call: call, Policy: f.policy, Limits: p.Limits})
		if e != nil || v.Outcome != gpp.PreparedApproval || v.Preview == nil {
			f.t.Fatalf("prepare %s: %+v %v", p.Tool, v, e)
		}
		p.ApprovedPayload = v.Preview.Payload
		p.PreparedState = v.PreparedState
	}
	p.Approved = true
	p.ApprovalID = "approval"
	return p
}
func (f *fixture) run(op string, args obj) gpp.ToolResult {
	f.t.Helper()
	p := f.params(op, args)
	cls := f.d.Classify(gpp.ClassifyParams{Connection: f.c, Call: gpp.ToolCall{Tool: p.Tool, Arguments: p.Arguments}, Policy: f.policy})
	if cls.Kind == gpp.ClassificationDeny {
		f.t.Fatalf("classify %s %v: %s", op, args, cls.Reason)
	}
	if cls.Kind == gpp.ClassificationMutation {
		p = f.approve(p)
	}
	res, e := f.d.Execute(f.ctx, f.s, p)
	if e != nil || res.IsError {
		f.t.Fatalf("execute %s %v: %v %+v", op, args, e, res.Content)
	}
	return res
}
func (f *fixture) json(op string, args obj) obj {
	f.t.Helper()
	v := f.run(op, args)
	var out obj
	if json.Unmarshal(v.StructuredContent, &out) != nil {
		f.t.Fatalf("invalid JSON result: %s", v.StructuredContent)
	}
	return out
}
func (f *fixture) reject(op string, args obj) {
	f.t.Helper()
	if _, e := f.d.Execute(f.ctx, f.s, f.params(op, args)); e == nil {
		f.t.Fatalf("accepted %s %v", op, args)
	}
}
func (f *fixture) check() {
	f.t.Helper()
	p := gpp.TestParams{Connection: f.c}
	if got := f.d.Test(f.ctx, f.s, p); !got.OK {
		f.t.Fatalf("test: %+v", got.Error)
	}
	if got := f.d.Health(f.ctx, f.s, p); got.State != "healthy" {
		f.t.Fatalf("health: %+v", got)
	}
	if _, e := f.d.Describe(f.ctx, f.s, gpp.DescribeConnectionParams{Connection: f.c}); e != nil {
		f.t.Fatal(e)
	}
}
