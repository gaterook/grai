package warehouses

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
)

type fixture struct {
	t     *testing.T
	d     worker.Driver
	c     gpp.ConnectionConfig
	s     worker.Session
	owner string
	ctx   context.Context
}

func setup(t *testing.T, kind string, settings obj) *fixture {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	f := &fixture{t: t, ctx: ctx, owner: "alice", d: workertest.Track(Drivers())[kind], c: gpp.ConnectionConfig{Type: kind, ID: "warehouse", Version: 1, Config: raw(settings)}}
	f.s = worker.Session{Do: http.DefaultClient.Do, CallerScope: func(context.Context) (string, error) { return f.owner, nil }, Secret: func(context.Context, string) (string, error) { return "test-secret", nil }}
	return f
}
func (f *fixture) params(op string, args obj) gpp.ExecuteParams {
	if args == nil {
		args = obj{}
	}
	return gpp.ExecuteParams{Connection: f.c, Tool: f.c.Type + "_" + op, Arguments: raw(args), Limits: gpp.Limits{MaxRows: 100, MaxCellChars: 1000, MaxResponseBytes: 1 << 20}}
}
func (f *fixture) approve(p gpp.ExecuteParams) gpp.ExecuteParams {
	f.t.Helper()
	v, e := f.d.Prepare(f.ctx, f.s, gpp.PrepareParams{Connection: f.c, Call: gpp.ToolCall{Tool: p.Tool, Arguments: p.Arguments}, Limits: p.Limits})
	if e != nil || v.Outcome != gpp.PreparedApproval || v.Preview == nil {
		f.t.Fatalf("prepare %s: %+v %v", p.Tool, v, e)
	}
	p.Approved = true
	p.ApprovalID = "approval"
	p.ApprovedPayload = v.Preview.Payload
	p.PreparedState = v.PreparedState
	return p
}
func (f *fixture) run(op string, args obj) gpp.ToolResult {
	f.t.Helper()
	p := f.params(op, args)
	cls := f.d.Classify(gpp.ClassifyParams{Connection: f.c, Call: gpp.ToolCall{Tool: p.Tool, Arguments: p.Arguments}})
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
func (f *fixture) kind(op string, args obj) gpp.ClassificationKind {
	f.t.Helper()
	p := f.params(op, args)
	return f.d.Classify(gpp.ClassifyParams{Connection: f.c, Call: gpp.ToolCall{Tool: p.Tool, Arguments: p.Arguments}}).Kind
}

// readsSeeAllSQL checks that statements are read as the engine reads them: the
// refused ones must not run as reads, and the accepted ones must stay reads.
func (f *fixture) readsSeeAllSQL(refused, accepted []string) {
	f.t.Helper()
	for _, q := range refused {
		if k := f.kind("query", obj{"sql": q}); k != gpp.ClassificationDeny {
			f.t.Errorf("expected %q to be refused, got %s", q, k)
		}
		f.reject("query", obj{"sql": q})
	}
	for _, q := range accepted {
		if k := f.kind("query", obj{"sql": q}); k != gpp.ClassificationRead {
			f.t.Errorf("expected %q to be a read, got %s", q, k)
		}
	}
}
func (f *fixture) reject(op string, args obj) {
	f.t.Helper()
	if _, e := f.d.Execute(f.ctx, f.s, f.params(op, args)); e == nil {
		f.t.Fatalf("accepted %s %v", op, args)
	}
}
func (f *fixture) jobs() {
	f.t.Helper()
	rows := array(f.json("job_history", nil)["jobs"])
	if len(rows) == 0 {
		f.t.Fatal("no job history")
	}
	h := obj{"handle": object(rows[0])["handle"]}
	f.owner = "bob"
	f.reject("job_status", h)
	f.owner = "alice"
	f.c.Version++
	f.reject("job_status", h)
	f.c.Version--
	if state := f.json("job_status", h)["state"]; state != "RUNNING" {
		f.t.Fatalf("state %v", state)
	}
	if f.json("job_cancel", h)["cancellationRequested"] != true {
		f.t.Fatal("missing cancellation")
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
