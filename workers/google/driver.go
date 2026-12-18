// Package google implements isolated workers for Google Cloud services.
package google

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/gcpauth"
)

type obj = map[string]any

const (
	invalid   = worker.PublicError("Check the Google Cloud connection settings and arguments.")
	denied    = worker.PublicError("The action is outside this connection's scope.")
	malformed = worker.PublicError("The Google service returned an incomplete or invalid response.")
	failed    = worker.PublicError("The request failed. Check the destination, sign-in and permissions.")
	badCursor = worker.PublicError("Use a current cursor for this connection, caller and request.")
)

var projectID = regexp.MustCompile("^[a-z][a-z0-9-]{4,28}[a-z0-9]$")

func raw(v any) json.RawMessage { p, _ := json.Marshal(v); return p }
func decode(data []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		return malformed
	}
	return nil
}
func object(v any) obj  { o, _ := v.(obj); return o }
func array(v any) []any { a, _ := v.([]any); return a }
func str(v any) string  { s, _ := v.(string); return s }
func at(v any, keys ...string) any {
	for _, k := range keys {
		v = object(v)[k]
	}
	return v
}
func text(v any, keys ...string) string { return str(at(v, keys...)) }
func num(v any, def int64) int64 {
	n, e := strconv.ParseInt(fmt.Sprint(v), 10, 64)
	if e == nil {
		return n
	}
	return def
}
func integer(v any) any {
	if n, e := strconv.ParseInt(fmt.Sprint(v), 10, 64); e == nil && n >= -9007199254740991 && n <= 9007199254740991 {
		return n
	}
	return fmt.Sprint(v)
}
func clip(s string, limit int) string {
	if limit <= 0 || len(s) <= limit {
		return s
	}
	count := utf8.RuneCountInString(s)
	if count <= limit {
		return s
	}
	return fmt.Sprintf("%s…‹%d characters›", string([]rune(s)[:limit]), count)
}
func msg(e error) string {
	var public worker.PublicError
	if errors.As(e, &public) {
		return public.Error()
	}
	return failed.Error()
}
func result(o obj, summary string) gpp.ToolResult {
	return gpp.ToolResult{StructuredContent: raw(o), Content: []gpp.Content{gpp.TextContent(summary)}}
}
func options(values []string, source string) gpp.SuggestedField {
	f := gpp.SuggestedField{Source: source, Complete: true}
	for _, v := range values {
		f.Options = append(f.Options, gpp.SuggestedOption{Value: v})
	}
	return f
}
func wait(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type request struct {
	ctx                                  context.Context
	s                                    worker.Session
	conn                                 gpp.ConnectionConfig
	limits                               gpp.Limits
	cfg, args                            obj
	tool, op, approvalID, caller, callID string
	policy                               gpp.PolicyView
	auth                                 gcpauth.Spec
	scope, token, emulator               string
	write                                bool
	preview                              gpp.ActionPreview
	state                                obj
}

func (r *request) limit(def, cap int) int {
	if r.limits.MaxRows > 0 {
		cap = min(cap, r.limits.MaxRows)
	}
	return max(1, min(cap, int(num(r.args["limit"], int64(def)))))
}
func (r *request) budget() int {
	if r.limits.MaxResponseBytes <= 0 {
		return 16 << 20
	}
	return max(4096, int(r.limits.MaxResponseBytes*3/4)-2048)
}
func (r *request) owner() string {
	if r.caller == "" && r.s.CallerScope != nil {
		if v, e := r.s.CallerScope(r.ctx); e == nil {
			r.caller = v
		}
	}
	return r.caller
}
func (r *request) purpose() string { return strings.ReplaceAll(r.tool, "_", "-") }
func (r *request) binding() string {
	args := obj{}
	for k, v := range r.args {
		if k != "connection" && k != "cursor" && k != "limit" {
			args[k] = v
		}
	}
	hash := sha256.Sum256(raw([]any{r.conn.Version, r.owner(), args}))
	return hex.EncodeToString(hash[:])
}
func (r *request) open() (obj, error) {
	if r.args["cursor"] == nil {
		return nil, nil
	}
	if r.s.Open == nil {
		return nil, badCursor
	}
	data, e := r.s.Open(r.ctx, r.purpose(), str(r.args["cursor"]))
	var envelope obj
	if e != nil || decode(data, &envelope) != nil || str(envelope["hash"]) != r.binding() || object(envelope["at"]) == nil {
		return nil, badCursor
	}
	return object(envelope["at"]), nil
}
func (r *request) seal(pos obj) (string, error) {
	if r.s.Seal == nil {
		return "", badCursor
	}
	return r.s.Seal(r.ctx, r.purpose(), raw(obj{"hash": r.binding(), "at": pos}), 3600)
}
func (r *request) emulate() error {
	endpoint := text(r.cfg, "advanced", "emulator")
	if endpoint == "" {
		return nil
	}
	u, e := url.Parse(endpoint)
	if r.conn.Env != gpp.EnvDev || e != nil || u.User != nil || u.Scheme != "http" || u.Fragment != "" || u.RawQuery != "" || u.Path != "" && u.Path != "/" {
		return denied
	}
	host := u.Hostname()
	if host == "localhost" {
		host = "127.0.0.1"
	}
	if host != "127.0.0.1" && host != "::1" || num(u.Port(), 0) < 1 || num(u.Port(), 0) > 65535 {
		return denied
	}
	r.emulator = "http://" + net.JoinHostPort(host, u.Port())
	return nil
}
func (r *request) do(method, endpoint string, body any) (*http.Response, error) {
	var data []byte
	if body != nil {
		data = raw(body)
	}
	req, e := http.NewRequestWithContext(r.ctx, method, endpoint, bytes.NewReader(data))
	if e != nil || r.s.Do == nil {
		return nil, invalid
	}
	req.Header.Set("User-Agent", "GateRook")
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return r.authorized(req)
}

func (r *request) authorized(req *http.Request) (*http.Response, error) {
	if r.s.Do == nil {
		return nil, invalid
	}
	if r.emulator == "" {
		if req.URL.Scheme != "https" || req.URL.User != nil || !strings.HasSuffix(req.URL.Host, ".googleapis.com") {
			return nil, denied
		}
		if r.token == "" {
			scope := r.scope
			if scope == "" {
				scope = gcpauth.CloudPlatform
			}
			token, e := r.auth.Token(r.ctx, r.s, strings.Fields(scope)...)
			if e != nil {
				return nil, e
			}
			r.token = token
		}
		req.Header.Set("Authorization", "Bearer "+r.token)
		if r.auth.QuotaProject != "" {
			req.Header.Set("X-Goog-User-Project", r.auth.QuotaProject)
		}
	} else if !strings.HasPrefix(req.URL.String(), r.emulator+"/") {
		return nil, denied
	} else if r.conn.Type == "firestore" {
		// The local emulator expects a fixed administrator token, never Google credentials.
		req.Header.Set("Authorization", "Bearer owner")
	}
	resp, e := r.s.Do(req)
	if e != nil {
		return nil, failed
	}
	return resp, nil
}
func (r *request) send(method, endpoint string, body any) ([]byte, int, error) {
	resp, e := r.do(method, endpoint, body)
	if e != nil {
		return nil, 0, e
	}
	defer resp.Body.Close()
	status := resp.StatusCode
	const cap = 32 << 20
	data, e := io.ReadAll(io.LimitReader(resp.Body, cap+1))
	if e != nil || len(data) > cap {
		return nil, status, malformed
	}
	if status < 200 || status >= 300 {
		return data, status, worker.PublicError(fmt.Sprintf("Google service rejected the request (HTTP %d).", status))
	}
	return data, status, nil
}
func (r *request) api(method, endpoint string, body any) (obj, error) {
	data, _, e := r.send(method, endpoint, body)
	if e != nil {
		return nil, e
	}
	if len(data) == 0 {
		return obj{}, nil
	}
	var out obj
	if decode(data, &out) != nil || out == nil {
		return nil, malformed
	}
	return out, nil
}

type provider interface {
	validate(*request) error
	prepare(*request) error
	run(*request) (gpp.ToolResult, error)
	test(*request, bool) (gpp.TestResult, error)
	describe(*request, string) obj
	suggest(*request, gpp.SuggestScope) gpp.Suggestions
}
type adapter struct {
	kind  string
	tools []string
	build func(*request) (provider, error)
}

func Drivers() map[string]worker.Driver {
	return map[string]worker.Driver{
		"bigquery":  bigqueryDriver(),
		"spanner":   spannerDriver(),
		"firestore": firestoreDriver(),
		"gcp":       gcpDriver(),
	}
}
func driver(kind string, build func(*request) (provider, error), ops ...string) worker.Driver {
	a := &adapter{kind: kind, build: build}
	for _, op := range ops {
		if strings.HasPrefix(op, "logs_") {
			a.tools = append(a.tools, op)
		} else {
			a.tools = append(a.tools, kind+"_"+op)
		}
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
		Describe: func(ctx context.Context, s worker.Session, p gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
			r, b, e := a.make(ctx, s, p.Connection, p.Limits, gpp.ToolCall{}, gpp.PolicyView{})
			if e != nil {
				return gpp.DescribeConnectionResult{}, e
			}
			return gpp.DescribeConnectionResult{Value: raw(b.describe(r, p.Object))}, nil
		},
		Suggest: func(ctx context.Context, s worker.Session, p gpp.SuggestParams) gpp.Suggestions {
			r, b, e := a.make(ctx, s, p.Connection, p.Limits, gpp.ToolCall{}, gpp.PolicyView{})
			if e != nil {
				return gpp.Suggestions{Notes: []string{msg(e)}}
			}
			return b.suggest(r, p.Scope)
		},
	}
}
func (a *adapter) make(ctx context.Context, s worker.Session, c gpp.ConnectionConfig, l gpp.Limits, call gpp.ToolCall, policy gpp.PolicyView) (*request, provider, error) {
	r := &request{ctx: ctx, s: s, conn: c, limits: l, tool: call.Tool, op: strings.TrimPrefix(call.Tool, a.kind+"_"), policy: policy}
	if l.MaxRequestBytes == 0 && policy.Limits != nil {
		r.limits = *policy.Limits
	}
	if decode(c.Config, &r.cfg) != nil || r.cfg == nil {
		return r, nil, invalid
	}
	if call.Tool != "" && (!slices.Contains(a.tools, call.Tool) || decode(call.Arguments, &r.args) != nil || r.args == nil) {
		return r, nil, invalid
	}
	if r.cfg["credentials"] == nil {
		r.cfg["credentials"] = obj{}
	}
	spec, e := gcpauth.Parse(raw(r.cfg["credentials"]), "/credentials")
	if e != nil {
		return r, nil, e
	}
	r.auth = spec
	b, e := a.build(r)
	if e != nil {
		return r, nil, e
	}
	if call.Tool == "" {
		return r, b, nil
	}
	r.preview = gpp.ActionPreview{Kind: "TEXT", Language: "text", Target: c.Name, Summary: r.op + " on " + c.Name, Text: r.op,
		Payload: raw(obj{"connection": c.ID, "version": c.Version, "operation": r.op, "arguments": r.args})}
	if sql := str(r.args["sql"]); sql != "" {
		r.preview.Kind = "CODE"
		r.preview.Language = "sql"
		r.preview.Text = sql
	}
	if note := str(r.args["note"]); note != "" {
		r.preview.Fields = append(r.preview.Fields, gpp.ActionField{Label: "Reason", Value: note})
	}
	return r, b, b.validate(r)
}
func (a *adapter) check(ctx context.Context, s worker.Session, p gpp.TestParams, health bool) gpp.TestResult {
	start := time.Now()
	r, b, e := a.make(ctx, s, p.Connection, p.Limits, gpp.ToolCall{}, gpp.PolicyView{})
	var t gpp.TestResult
	if e == nil {
		t, e = b.test(r, health)
	}
	t.LatencyMs = time.Since(start).Milliseconds()
	t.OK = e == nil
	if e != nil {
		t.Error = &gpp.TestError{Code: a.kind + ".connection", Message: msg(e)}
	}
	return t
}
func (a *adapter) classify(p gpp.ClassifyParams) gpp.Classification {
	r, _, e := a.make(context.Background(), worker.Session{}, p.Connection, gpp.Limits{}, p.Call, p.Policy)
	if e != nil {
		return gpp.Classification{Kind: gpp.ClassificationDeny, RuleID: p.Policy.Rule("invalid"), Reason: msg(e)}
	}
	if r.write {
		return gpp.Classification{Kind: gpp.ClassificationMutation, Reason: r.preview.Summary, Facts: raw(obj{"action": r.op})}
	}
	return gpp.Classification{Kind: gpp.ClassificationRead}
}
func (a *adapter) preview(p gpp.DescribeActionParams) gpp.ActionPreview {
	r, _, _ := a.make(context.Background(), worker.Session{}, p.Connection, gpp.Limits{}, p.Call, gpp.PolicyView{})
	return r.preview
}
func (a *adapter) prepare(ctx context.Context, s worker.Session, p gpp.PrepareParams) (gpp.PreparedAction, error) {
	r, b, e := a.make(ctx, s, p.Connection, p.Limits, p.Call, p.Policy)
	if e == nil {
		e = b.prepare(r)
	}
	if e != nil {
		return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: msg(e)}, nil
	}
	return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &r.preview, PreparedState: r.preview.Payload}, nil
}
func (a *adapter) execute(ctx context.Context, s worker.Session, p gpp.ExecuteParams) (gpp.ToolResult, error) {
	r, b, e := a.make(ctx, s, p.Connection, p.Limits, gpp.ToolCall{Tool: p.Tool, Arguments: p.Arguments}, p.Policy)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	if r.write {
		var actual, expected obj
		if !p.Approved || decode(p.ApprovedPayload, &actual) != nil || decode(r.preview.Payload, &expected) != nil {
			return gpp.ToolResult{}, denied
		}
		r.state = object(actual["prepared"])
		delete(actual, "prepared")
		if !reflect.DeepEqual(actual, expected) {
			return gpp.ToolResult{}, denied
		}
		r.approvalID = p.ApprovalID
		r.callID = p.CallID
	}
	return b.run(r)
}
