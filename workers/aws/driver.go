// Package aws contains standalone AWS protocol workers. Credentials are
// resolved only within one validated operation and never stored in cursors.
package aws

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/awsauth"
)

type obj = map[string]any

const (
	invalid       = worker.PublicError("Check the AWS connection settings and tool arguments.")
	denied        = worker.PublicError("This operation is outside the approved AWS scope.")
	invalidCursor = worker.PublicError("Invalid or expired cursor. Use the original connection and arguments.")
	malformed     = awsauth.InvalidResponse
)

var factories = map[string]func() worker.Driver{}

func Drivers() map[string]worker.Driver {
	out := map[string]worker.Driver{}
	for name, f := range factories {
		out[name] = f()
	}
	return out
}
func decode(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		return invalid
	}
	return nil
}
func raw(v any) json.RawMessage  { b, _ := json.Marshal(v); return b }
func object(v any) obj           { m, _ := v.(obj); return m }
func array(v any) []any          { a, _ := v.([]any); return a }
func str(v any) string           { s, _ := v.(string); return s }
func get(m obj, k string) string { return strings.TrimSpace(str(m[k])) }
func integer(v any, d int) int {
	if n, ok := v.(json.Number); ok {
		if i, e := n.Int64(); e == nil {
			return int(i)
		}
	}
	return d
}
func texts(v any) []string {
	out := []string{}
	for _, x := range array(v) {
		if s := str(x); s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}
func clip(s string, n int) string {
	if n <= 0 || len(s) <= n {
		return s
	}
	l := utf8.RuneCountInString(s)
	if l <= n {
		return s
	}
	return fmt.Sprintf("%s…‹%d characters›", string([]rune(s)[:n]), l)
}
func allows(globs []string, s string) bool {
	for _, g := range globs {
		if ok, e := path.Match(g, s); e == nil && ok {
			return true
		}
	}
	return len(globs) == 0
}
func message(e error) string {
	var public worker.PublicError
	if errors.As(e, &public) {
		return public.Error()
	}
	return "The AWS operation failed. Check the account, region and permissions."
}
func result(out obj, text string) gpp.ToolResult {
	return gpp.ToolResult{Content: []gpp.Content{gpp.TextContent(text)}, StructuredContent: raw(out)}
}
func options(values []string, source string) gpp.SuggestedField {
	f := gpp.SuggestedField{Source: source, Complete: true}
	for _, s := range values {
		f.Options = append(f.Options, gpp.SuggestedOption{Value: s})
	}
	return f
}

type request struct {
	ctx          context.Context
	s            worker.Session
	cfg          gpp.ConnectionConfig
	config, args obj
	tool, region string
	limits       gpp.Limits
	approved     obj
	approvalID   string
}

func (r *request) limit(d, cap int) int {
	if r.limits.MaxRows > 0 {
		cap = min(r.limits.MaxRows, cap)
	}
	return min(max(1, integer(r.args["limit"], d)), cap)
}
func (r *request) remaining() time.Duration {
	if d, ok := r.ctx.Deadline(); ok {
		return time.Until(d)
	}
	return 30 * time.Second
}
func (r *request) cursorDomain() string { return strings.ReplaceAll(r.tool, "_", ".") }
func (r *request) binding(extra string) string {
	a := obj{}
	for k, v := range r.args {
		if k != "limit" && k != "cursor" {
			a[k] = v
		}
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw([]any{r.cfg.ID, r.cfg.Version, r.tool, a, extra})))
}
func (r *request) open(prefix, extra string) (any, error) {
	token := get(r.args, "cursor")
	if token == "" {
		return nil, nil
	}
	h, ok := strings.CutPrefix(token, prefix)
	if !ok || r.s.Open == nil || h == "" {
		return nil, invalidCursor
	}
	b, e := r.s.Open(r.ctx, r.cursorDomain(), h)
	var m obj
	if e != nil || decode(b, &m) != nil || m["hash"] != r.binding(extra) || m["position"] == nil {
		return nil, invalidCursor
	}
	return m["position"], nil
}
func (r *request) seal(out obj, prefix, extra string, next any) error {
	if r.s.Seal == nil {
		return invalidCursor
	}
	h, e := r.s.Seal(r.ctx, r.cursorDomain(), raw(obj{"hash": r.binding(extra), "position": next}), 86400)
	if e != nil || h == "" {
		return invalidCursor
	}
	out["nextCursor"] = prefix + h
	return nil
}
func (r *request) payload(extra obj) json.RawMessage {
	return raw(obj{"operation": r.tool, "connection": r.cfg.ID, "version": r.cfg.Version, "arguments": r.args, "details": extra})
}
func (r *request) matches(payload json.RawMessage) bool {
	var m obj
	return decode(payload, &m) == nil && reflect.DeepEqual(m, r.approved)
}

type action struct {
	preview  gpp.ActionPreview
	mutation bool
	facts    obj
	run      func() (gpp.ToolResult, error)
	prepare  func(*gpp.ActionPreview) error
}
type backend interface {
	plan(*request) (action, error)
	test(*request, bool) (gpp.TestResult, error)
	suggest(*request, gpp.SuggestScope) gpp.Suggestions
	describe(string) obj
}
type provider struct {
	kind  string
	tools []string
	open  func(*request) (backend, error)
}

func (p provider) request(ctx context.Context, s worker.Session, c gpp.ConnectionConfig, limits gpp.Limits) (*request, backend, error) {
	r := &request{ctx: ctx, s: s, cfg: c, limits: limits}
	if decode(c.Config, &r.config) != nil || r.config == nil || c.Type != "" && c.Type != p.kind {
		return r, nil, invalid
	}
	r.region = get(r.config, "region")
	b, e := p.open(r)
	return r, b, e
}
func (p provider) plan(ctx context.Context, s worker.Session, c gpp.ConnectionConfig, call gpp.ToolCall, l gpp.Limits, x *gpp.ExecuteParams) (action, error) {
	r, b, e := p.request(ctx, s, c, l)
	if e != nil {
		return action{}, e
	}
	r.tool = call.Tool
	if !slices.Contains(p.tools, r.tool) || decode(call.Arguments, &r.args) != nil || r.args == nil {
		return action{}, invalid
	}
	if x != nil && x.Approved && x.ApprovalID != "" && decode(x.ApprovedPayload, &r.approved) == nil {
		r.approvalID = x.ApprovalID
	}
	a, e := b.plan(r)
	if e != nil {
		return action{}, e
	}
	if a.preview.Payload == nil {
		a.preview.Payload = r.payload(nil)
	}
	if x != nil && a.mutation && (r.approvalID == "" || !r.matches(a.preview.Payload)) {
		return action{}, denied
	}
	return a, nil
}
func (p provider) driver() worker.Driver {
	return worker.Driver{Tools: p.tools,
		Classify: func(x gpp.ClassifyParams) gpp.Classification {
			var l gpp.Limits
			if x.Policy.Limits != nil {
				l = *x.Policy.Limits
			}
			a, e := p.plan(context.Background(), worker.Session{}, x.Connection, x.Call, l, nil)
			if e != nil {
				return gpp.Classification{Kind: gpp.ClassificationDeny, Reason: message(e), RuleID: x.Policy.Rule("invalid")}
			}
			if a.mutation {
				return gpp.Classification{Kind: gpp.ClassificationMutation, Reason: a.preview.Summary, Facts: raw(a.facts)}
			}
			return gpp.Classification{Kind: gpp.ClassificationRead}
		},
		Preview: func(x gpp.DescribeActionParams) gpp.ActionPreview {
			a, e := p.plan(context.Background(), worker.Session{}, x.Connection, x.Call, gpp.Limits{}, nil)
			if e != nil {
				return gpp.ActionPreview{Kind: "TEXT", Language: "text", Text: message(e), Summary: message(e)}
			}
			return a.preview
		},
		Prepare: func(ctx context.Context, s worker.Session, x gpp.PrepareParams) (gpp.PreparedAction, error) {
			a, e := p.plan(ctx, s, x.Connection, x.Call, x.Limits, nil)
			if e == nil && a.prepare != nil {
				e = a.prepare(&a.preview)
			}
			if e != nil {
				return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: message(e)}, nil
			}
			return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &a.preview, PreparedState: a.preview.Payload}, nil
		},
		Execute: func(ctx context.Context, s worker.Session, x gpp.ExecuteParams) (gpp.ToolResult, error) {
			a, e := p.plan(ctx, s, x.Connection, gpp.ToolCall{Tool: x.Tool, Arguments: x.Arguments}, x.Limits, &x)
			if e != nil {
				return gpp.ToolResult{}, e
			}
			return a.run()
		},
		Test: func(ctx context.Context, s worker.Session, x gpp.TestParams) gpp.TestResult {
			start := time.Now()
			r, b, e := p.request(ctx, s, x.Connection, x.Limits)
			var out gpp.TestResult
			if e == nil {
				out, e = b.test(r, false)
			}
			out.LatencyMs = time.Since(start).Milliseconds()
			if e != nil {
				out.Error = &gpp.TestError{Code: p.kind + ".test", Message: message(e)}
			} else {
				out.OK = true
			}
			return out
		},
		Health: func(ctx context.Context, s worker.Session, x gpp.TestParams) gpp.HealthResult {
			start := time.Now()
			r, b, e := p.request(ctx, s, x.Connection, x.Limits)
			if e == nil {
				_, e = b.test(r, true)
			}
			out := gpp.HealthResult{State: "healthy", LatencyMs: time.Since(start).Milliseconds()}
			if e != nil {
				out.State = "unreachable"
				out.Message = message(e)
			}
			return out
		},
		Describe: func(ctx context.Context, s worker.Session, x gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
			_, b, e := p.request(ctx, s, x.Connection, gpp.Limits{})
			if e != nil {
				return gpp.DescribeConnectionResult{}, e
			}
			return gpp.DescribeConnectionResult{Value: raw(b.describe(x.Object))}, nil
		},
		Suggest: func(ctx context.Context, s worker.Session, x gpp.SuggestParams) gpp.Suggestions {
			r, b, e := p.request(ctx, s, x.Connection, x.Limits)
			creds := object(r.config["credentials"])
			profiles, region, process := awsauth.Profiles(ctx, s.UserHome, get(creds, "profile"))
			if x.Scope != gpp.SuggestScopeService {
				fields := map[string]gpp.SuggestedField{}
				if len(profiles) > 0 {
					fields["/credentials/profile"] = options(profiles, "~/.aws")
				}
				if region != "" {
					f := options([]string{region}, "~/.aws/config")
					f.Value = region
					fields["/region"] = f
				}
				return gpp.Suggestions{Fields: fields}
			}
			if e != nil {
				return gpp.Suggestions{Notes: []string{message(e)}}
			}
			if get(creds, "source") == "profile" && process {
				return gpp.Suggestions{Notes: []string{"The selected profile uses a credential process. Use Test connection to sign in."}}
			}
			return b.suggest(r, x.Scope)
		},
	}
}
