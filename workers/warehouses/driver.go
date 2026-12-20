// Package warehouses implements the SQL warehouse protocol adapters. All I/O goes
// through the host session, including status checks, OAuth and cancellation.
package warehouses

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

type obj = map[string]any

const (
	invalid   = worker.PublicError("Invalid warehouse settings or arguments.")
	denied    = worker.PublicError("This statement is outside the connection's allowed scope.")
	malformed = worker.PublicError("The warehouse returned an invalid or incomplete response.")
	failed    = worker.PublicError("The warehouse request failed. Check credentials, permissions and service availability.")
	// unconfirmed reports a change whose answer was too large to read: it may
	// have happened, so it must be checked before it is retried.
	unconfirmed = worker.PublicError("The change could not be confirmed. Check its result before retrying.")
)

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

// decode returns the budget's refusal as it is and malformed for invalid JSON.
func decode(b []byte, v any) error {
	if e := jsonbudget.Check(b); e != nil {
		return e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		return malformed
	}
	return nil
}
func str(v any) string           { s, _ := v.(string); return s }
func get(m obj, k string) string { return strings.TrimSpace(str(m[k])) }
func object(v any) obj           { o, _ := v.(obj); return o }
func array(v any) []any          { a, _ := v.([]any); return a }
func message(err error) string {
	var e worker.PublicError
	if errors.As(err, &e) {
		return e.Error()
	}
	return failed.Error()
}
func result(o obj, summary string) gpp.ToolResult {
	return gpp.ToolResult{StructuredContent: raw(o), Content: []gpp.Content{gpp.TextContent(summary)}}
}
func truncated(r gpp.ToolResult, reason string) gpp.ToolResult {
	r.Truncated = reason != ""
	r.TruncatedReason = reason
	return r
}
func options(values []string, source string) gpp.SuggestedField {
	f := gpp.SuggestedField{Source: source, Complete: true}
	for _, v := range values {
		f.Options = append(f.Options, gpp.SuggestedOption{Value: v})
	}
	return f
}

type request struct {
	ctx               context.Context
	session           worker.Session
	cfg               gpp.ConnectionConfig
	limits            gpp.Limits
	op                string
	args              obj
	sql               statement
	jobs              *history
	owner, approvalID string
}

func (r *request) limit(def, cap int) int {
	if r.limits.MaxRows > 0 {
		cap = min(cap, r.limits.MaxRows)
	}
	if n, ok := r.args["limit"].(json.Number); ok {
		if x, e := n.Int64(); e == nil {
			def = int(x)
		}
	}
	return max(1, min(def, cap))
}
func (r *request) secret(path string) (string, error) {
	if r.session.Secret != nil {
		v, err := r.session.Secret(r.ctx, path)
		if err == nil && v != "" {
			return v, nil
		}
	}
	return "", worker.PublicError("The warehouse credential is missing.")
}

// Only fixed service endpoints or validated continuations are passed to send.
func (r *request) send(ctx context.Context, method, endpoint, body string, headers http.Header) (obj, int, error) {
	req, e := http.NewRequestWithContext(ctx, method, endpoint, strings.NewReader(body))
	if e != nil || r.session.Do == nil {
		return nil, 0, invalid
	}
	if headers != nil {
		req.Header = headers.Clone()
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "GateRook")
	resp, e := r.session.Do(req)
	if e != nil {
		return nil, 0, failed
	}
	defer resp.Body.Close()
	status := resp.StatusCode
	if (status < 200 || status >= 300) && status != http.StatusUnprocessableEntity {
		return nil, status, worker.PublicError(fmt.Sprintf("Warehouse request failed (HTTP %d).", status))
	}
	const cap = 32 << 20
	b, e := io.ReadAll(io.LimitReader(resp.Body, cap+1))
	if e != nil || len(b) > cap {
		return nil, status, malformed
	}
	if len(b) == 0 && (method == "DELETE" || status == 204) {
		return obj{}, status, nil
	}
	var data obj
	if e := decode(b, &data); e != nil {
		return nil, status, e
	}
	if data == nil {
		return nil, status, malformed
	}
	if status == http.StatusUnprocessableEntity {
		return data, status, worker.PublicError("The service rejected the statement (HTTP 422).")
	}
	return data, status, nil
}
func pause(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type backend interface {
	validate(*request) error
	prepare(*request, *gpp.ActionPreview) error
	run(*request) (gpp.ToolResult, error)
	status(*request, string) (obj, error)
	cancel(*request, string) error
	test(*request, bool) (gpp.TestResult, error)
	suggest(*request, gpp.SuggestScope) gpp.Suggestions
	describe(string) obj
}
type adapter struct {
	kind  string
	tools []string
	open  func(gpp.ConnectionConfig) (backend, error)
	jobs  history
}

// Each provider registers a factory so independent hosts never share job history.
var factories = map[string]func() worker.Driver{}

func addDriver(kind string, open func(gpp.ConnectionConfig) (backend, error), ops ...string) {
	if factories[kind] != nil {
		panic("duplicate warehouse driver")
	}
	factories[kind] = func() worker.Driver { return driver(kind, open, ops...) }
}
func Drivers() map[string]worker.Driver {
	drivers := map[string]worker.Driver{
		"databricks": driver("databricks", openDatabricks, "list_catalogs", "list_schemas", "list_tables", "describe_table", "query", "execute", "warehouse_action"),
		"trino":      driver("trino", openTrino, "list_catalogs", "list_schemas", "list_tables", "describe_table", "query", "execute"),
	}
	for name, newDriver := range factories {
		drivers[name] = newDriver()
	}
	return drivers
}
func driver(kind string, open func(gpp.ConnectionConfig) (backend, error), ops ...string) worker.Driver {
	a := &adapter{kind: kind, open: open}
	for _, op := range append(ops, "job_history", "job_status", "job_cancel") {
		a.tools = append(a.tools, kind+"_"+op)
	}
	return worker.Driver{Tools: a.tools, Classify: a.classify, Preview: a.preview, Prepare: a.prepare, Execute: a.execute,
		Test: func(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.TestResult {
			return a.check(ctx, s, p, false)
		},
		Health: func(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.HealthResult {
			t := a.check(ctx, s, p, true)
			h := gpp.HealthResult{State: "healthy", LatencyMs: t.LatencyMs}
			if !t.OK {
				h.State = "unreachable"
				h.Message = t.Error.Message
			}
			return h
		},
		Describe: func(_ context.Context, _ worker.Session, p gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
			b, e := open(p.Connection)
			if e != nil {
				return gpp.DescribeConnectionResult{}, e
			}
			return gpp.DescribeConnectionResult{Value: raw(b.describe(p.Object))}, nil
		},
		Suggest: func(ctx context.Context, s worker.Session, p gpp.SuggestParams) gpp.Suggestions {
			if kind == "athena" || kind == "redshift" {
				return awsSuggestions(&request{ctx: ctx, session: s, cfg: p.Connection, limits: p.Limits}, p.Scope)
			}
			if kind == "snowflake" && p.Scope != gpp.SuggestScopeService {
				return localSnow(s, p.Connection)
			}
			if kind == "databricks" && p.Scope != gpp.SuggestScopeService {
				return localProfiles(s, p.Connection)
			}
			b, e := open(p.Connection)
			if e != nil {
				return gpp.Suggestions{Notes: []string{message(e)}}
			}
			return b.suggest(&request{ctx: ctx, session: s, cfg: p.Connection, limits: p.Limits}, p.Scope)
		},
	}
}
func (a *adapter) check(ctx context.Context, s worker.Session, p gpp.TestParams, health bool) gpp.TestResult {
	start := time.Now()
	b, err := a.open(p.Connection)
	var t gpp.TestResult
	if err == nil {
		t, err = b.test(&request{ctx: ctx, session: s, cfg: p.Connection, limits: p.Limits}, health)
	}
	t.OK = err == nil
	if err != nil {
		t.Error = &gpp.TestError{Code: a.kind + ".connection", Message: message(err)}
	}
	t.LatencyMs = time.Since(start).Milliseconds()
	return t
}
func (a *adapter) build(ctx context.Context, s worker.Session, c gpp.ConnectionConfig, tool string, args json.RawMessage, l gpp.Limits) (*request, backend, error) {
	r := &request{ctx: ctx, session: s, cfg: c, limits: l, op: strings.TrimPrefix(tool, a.kind+"_"), jobs: &a.jobs}
	if !slices.Contains(a.tools, tool) || decode(args, &r.args) != nil || r.args == nil {
		return r, nil, invalid
	}
	b, e := a.open(c)
	if e != nil {
		return r, nil, e
	}
	if strings.HasPrefix(r.op, "job_") {
		if r.op != "job_history" && get(r.args, "handle") == "" {
			return r, nil, invalid
		}
	} else if e = b.validate(r); e != nil {
		return r, nil, e
	}
	return r, b, nil
}
func (r *request) mutation() bool {
	return r.op == "execute" || r.op == "job_cancel" || r.op == "warehouse_action"
}
func (a *adapter) classify(p gpp.ClassifyParams) gpp.Classification {
	r, _, err := a.build(context.Background(), worker.Session{}, p.Connection, p.Call.Tool, p.Call.Arguments, gpp.Limits{})
	if err != nil {
		return gpp.Classification{Kind: gpp.ClassificationDeny, RuleID: p.Policy.Rule("invalid"), Reason: message(err)}
	}
	if r.mutation() {
		return gpp.Classification{Kind: gpp.ClassificationMutation, Reason: "Changes the warehouse or a running job.", Facts: raw(obj{"statement": r.sql.kind, "target": r.sql.target})}
	}
	return gpp.Classification{Kind: gpp.ClassificationRead}
}
func (r *request) preview() gpp.ActionPreview {
	v := gpp.ActionPreview{Kind: "TEXT", Language: "text", Target: r.cfg.Name, Text: r.op, Summary: r.op + " on " + r.cfg.Name,
		Payload: raw(obj{"operation": r.op, "arguments": r.args, "id": r.cfg.ID, "version": r.cfg.Version})}
	if r.sql.text != "" {
		v.Kind = "CODE"
		v.Language = "sql"
		v.Text = r.sql.text
	}
	if a := get(r.args, "action"); a != "" {
		v.Text = a + " warehouse"
	}
	if n := get(r.args, "note"); n != "" {
		v.Fields = append(v.Fields, gpp.ActionField{Label: "Reason", Value: n})
	}
	if q := r.args["parameters"]; q != nil {
		v.Fields = append(v.Fields, gpp.ActionField{Label: "Parameters", Value: string(raw(q))})
	}
	return v
}
func (a *adapter) preview(p gpp.DescribeActionParams) gpp.ActionPreview {
	r, _, _ := a.build(context.Background(), worker.Session{}, p.Connection, p.Call.Tool, p.Call.Arguments, gpp.Limits{})
	return r.preview()
}
func (a *adapter) prepare(ctx context.Context, s worker.Session, p gpp.PrepareParams) (gpp.PreparedAction, error) {
	r, b, err := a.build(ctx, s, p.Connection, p.Call.Tool, p.Call.Arguments, p.Limits)
	v := r.preview()
	if err == nil {
		if r.op == "job_cancel" {
			_, err = r.job(b, &v)
		} else {
			err = b.prepare(r, &v)
		}
	}
	if err != nil {
		return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: message(err)}, nil
	}
	return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &v, PreparedState: v.Payload}, nil
}
func (a *adapter) execute(ctx context.Context, s worker.Session, p gpp.ExecuteParams) (gpp.ToolResult, error) {
	r, b, err := a.build(ctx, s, p.Connection, p.Tool, p.Arguments, p.Limits)
	if err != nil {
		return gpp.ToolResult{}, err
	}
	r.approvalID = p.ApprovalID
	if r.mutation() {
		var expected, approved obj
		if !p.Approved || p.ApprovalID == "" || decode(r.preview().Payload, &expected) != nil || decode(p.ApprovedPayload, &approved) != nil || !reflect.DeepEqual(expected, approved) {
			return gpp.ToolResult{}, worker.PublicError("A matching approved warehouse action is required.")
		}
	}
	var res gpp.ToolResult
	if strings.HasPrefix(r.op, "job_") {
		res, err = r.job(b, nil)
	} else {
		res, err = b.run(r)
	}
	// Backends report their own unconfirmed statements. This covers every other
	// approved action, such as a cancellation, whose answer was refused.
	if r.mutation() && jsonbudget.Refused(err) {
		return gpp.ToolResult{}, unconfirmed
	}
	return res, err
}
