// Package amazon implements the AWS control-plane, metrics, Cloud Control
// and pinned Lambda tools using only the built-in protocol model catalog.
package amazon

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/awsauth"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

type obj = map[string]any

const (
	invalid   = worker.PublicError("Check the AWS operation, parameters, region and connection settings.")
	denied    = worker.PublicError("The operation is outside this connection's AWS policy.")
	malformed = awsauth.InvalidResponse
	badCursor = worker.PublicError("Invalid or expired AWS cursor. Repeat the original request.")
)

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

// decode returns the budget's refusal as it is and invalid for invalid JSON.
func decode(b []byte, v any) error {
	if e := jsonbudget.Check(b); e != nil {
		return e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		return invalid
	}
	return nil
}
func object(v any) obj           { m, _ := v.(obj); return m }
func array(v any) []any          { a, _ := v.([]any); return a }
func str(v any) string           { s, _ := v.(string); return s }
func get(m obj, k string) string { return strings.TrimSpace(str(m[k])) }
func put(m obj, k, v string) {
	if v != "" {
		m[k] = v
	}
}
func integer(v any, d int) int {
	switch n := v.(type) {
	case int:
		return n
	case json.Number:
		if i, e := n.Int64(); e == nil {
			return int(i)
		}
	}
	return d
}
func texts(a any) []string {
	var out []string
	for _, v := range array(a) {
		if s, ok := v.(string); ok && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}
func equal(a, b json.RawMessage) bool {
	var x, y any
	return decode(a, &x) == nil && decode(b, &y) == nil && reflect.DeepEqual(x, y)
}
func message(e error) string {
	var p worker.PublicError
	if errors.As(e, &p) {
		return p.Error()
	}
	return "AWS request failed. Check the account and permissions."
}
func result(m obj, text string) gpp.ToolResult {
	return gpp.ToolResult{Content: []gpp.Content{gpp.TextContent(text)}, StructuredContent: raw(m)}
}
func glob(pattern, s string) bool {
	if !strings.Contains(pattern, "*") {
		return pattern == s
	}
	r, e := regexp.Compile("(?s)^" + strings.ReplaceAll(regexp.QuoteMeta(pattern), "\\*", ".*") + "$")
	return e == nil && r.MatchString(s)
}
func within(patterns []string, s string) bool {
	return len(patterns) == 0 || s != "" && slices.ContainsFunc(patterns, func(p string) bool { return glob(p, s) })
}
func clean(s string) bool { return !invisible.MatchString(s) }

var (
	invisible = regexp.MustCompile("[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
	accountID = regexp.MustCompile("^[0-9]{12}$")
	regionRE  = regexp.MustCompile("^[a-z]{2}(-[a-z]+)+-[0-9]+$")
	iamName   = regexp.MustCompile("^[a-z0-9-]{1,40}$")
	quotaChar = regexp.MustCompile("[^a-z0-9:._/-]")
)

func accountOf(arn string) string {
	x := strings.SplitN(arn, ":", 6)
	if len(x) > 4 && x[0] == "arn" && accountID.MatchString(x[4]) {
		return x[4]
	}
	return ""
}

type request struct {
	awsauth.Client
	ctx                                       context.Context
	s                                         worker.Session
	cfg                                       gpp.ConnectionConfig
	limits                                    gpp.Limits
	tool, callID, region, account, pin, alias string
	regions, services, resources              []string
	args                                      obj
	maxPoints, maxItems, maxDays              int
	previewOnly, restricted, withinDefault    bool
	approved, prepared                        json.RawMessage
}

func open(ctx context.Context, s worker.Session, c gpp.ConnectionConfig) (*request, error) {
	var config, meta obj
	if decode(c.Config, &config) != nil || c.Type != "" && c.Type != "aws" {
		return nil, invalid
	}
	r := &request{ctx: ctx, s: s, cfg: c, regions: texts(config["regions"]), pin: get(config, "accountId"), alias: get(config, "accountAlias")}
	if len(r.regions) == 0 || r.pin != "" && !accountID.MatchString(r.pin) {
		return nil, invalid
	}
	for _, reg := range r.regions {
		if !regionRE.MatchString(reg) {
			return nil, invalid
		}
	}
	r.region = r.regions[0]
	creds := object(config["credentials"])
	spec, e := awsauth.Parse(raw(creds), "/credentials", r.region)
	if e != nil {
		return nil, e
	}
	mode := cmp.Or(get(creds, "sessionPolicy"), "generated")
	if !slices.Contains([]string{"none", "generated"}, mode) || c.Env == gpp.EnvProd && (mode == "none" || spec.RoleARN == "") {
		return nil, denied
	}
	r.Client = awsauth.Client{Spec: spec, Label: c.Name, NoPolicy: mode == "none"}
	r.account = cmp.Or(accountOf(spec.RoleARN), r.pin)
	if r.pin != "" && r.account != r.pin {
		return nil, denied
	}
	if r.account == "" && decode(c.Metadata, &meta) == nil && accountID.MatchString(get(meta, "account")) {
		r.account = get(meta, "account")
	}
	r.policy(nil)
	return r, nil
}
func (r *request) policy(m obj) {
	prod := r.cfg.Env == gpp.EnvProd
	days, points, items := 14, 2000, 100
	if prod {
		days, points, items = 7, 1000, 50
	}
	r.maxPoints = min(100000, max(10, integer(m["maxPoints"], points)))
	r.maxItems = min(100, max(1, integer(m["maxItems"], items)))
	r.maxDays = min(455, max(1, integer(m["maxRangeDays"], days)))
	services := texts(m["allowedServices"])
	r.restricted = len(services) > 0
	r.withinDefault = slices.Contains(services, "\x00within-default")
	for _, v := range services {
		id := strings.ToLower(strings.TrimSpace(v))
		id = cmp.Or(synonyms[id], id)
		if iamName.MatchString(id) && !(r.withinDefault && sensitiveSvc[id]) {
			r.services = append(r.services, id)
		}
	}
	r.resources = texts(m["resources"])
}
func (r *request) service(id string) bool {
	if r.previewOnly {
		return true
	}
	if !r.restricted {
		return !sensitiveSvc[id]
	}
	return slices.Contains(r.services, id)
}
func (r *request) generated() bool { return !r.NoPolicy && r.Spec.RoleARN != "" }
func (r *request) readPolicy() string {
	services := r.services
	if !r.restricted {
		services = slices.Sorted(maps.Keys(defaultSession))
	}
	actions := "cloudformation:ListResources cloudformation:GetResource"
	if !slices.Contains(services, "cloudwatch") {
		actions += " cloudwatch:GetMetricData cloudwatch:ListMetrics cloudwatch:DescribeAlarms"
	}
	for _, id := range services {
		if !r.withinDefault || defaultSession[id] {
			actions += " " + id + ":Describe* " + id + ":List* " + id + ":Get*"
		}
	}
	return awsauth.Policy(awsauth.Allow(actions), awsauth.Deny(strings.Join(slices.Sorted(maps.Keys(sessionDeny)), " ")))
}
func (r *request) check() error {
	if r.pin == "" || r.Spec.RoleARN != "" {
		return nil
	}
	_, account, e := r.Identity(r.ctx, r.s, "")
	if e != nil {
		return e
	}
	if account != r.pin {
		return worker.PublicError("The AWS account changed. Check the connection account ID.")
	}
	return nil
}
func (r *request) quota(api string, n int) error {
	account := r.account
	if account == "" {
		account = "key-" + r.Spec.AccessKeyID
		if r.Spec.Source == "profile" {
			account = "profile-" + r.Spec.Profile
		}
	}
	key := quotaChar.ReplaceAllString(strings.ToLower("aws:"+account+":"+r.region+":"+api), "-")
	if r.s.Acquire == nil {
		return denied
	}
	ok, e := r.s.Acquire(r.ctx, key, n)
	if e != nil || !ok {
		return worker.PublicError("AWS request quota exhausted. Try again later.")
	}
	return nil
}
func (r *request) limit(d int) int {
	cap := r.maxItems
	if r.limits.MaxRows > 0 {
		cap = min(cap, r.limits.MaxRows)
	}
	return min(cap, max(1, integer(r.args["limit"], d)))
}
func (r *request) budget() int {
	if r.limits.MaxResponseBytes == 0 {
		return 1 << 20
	}
	return max(4096, int(r.limits.MaxResponseBytes*3/4)-2048)
}
func (r *request) remaining() time.Duration {
	if d, ok := r.ctx.Deadline(); ok {
		return time.Until(d)
	}
	return 30 * time.Second
}

type cursor struct {
	Token      string
	Skip, Size int
	Hash       string
	Extra      obj
}

func (r *request) hash() string {
	a := maps.Clone(r.args)
	delete(a, "cursor")
	return fmt.Sprintf("%x", sha256.Sum256(raw([]any{r.cfg.ID, r.cfg.Version, r.tool, r.region, a})))
}
func (r *request) position(purpose string) (cursor, error) {
	p := cursor{}
	v := get(r.args, "cursor")
	if v == "" {
		return p, nil
	}
	h, ok := strings.CutPrefix(v, "ac1.")
	if !ok || h == "" || r.s.Open == nil {
		return p, badCursor
	}
	b, e := r.s.Open(r.ctx, purpose, h)
	if e != nil || decode(b, &p) != nil || p.Hash != r.hash() || p.Skip < 0 || p.Size < 0 {
		return cursor{}, badCursor
	}
	return p, nil
}
func (r *request) seal(out obj, purpose string, p cursor) error {
	if r.s.Seal == nil {
		return badCursor
	}
	p.Hash = r.hash()
	h, e := r.s.Seal(r.ctx, purpose, raw(p), 86400)
	if e != nil || h == "" {
		return badCursor
	}
	out["nextCursor"] = "ac1." + h
	return nil
}

type action struct {
	preview gpp.ActionPreview
	facts   obj
	prepare func(*gpp.ActionPreview) (json.RawMessage, error)
	run     func() (gpp.ToolResult, error)
}

func plan(ctx context.Context, s worker.Session, c gpp.ConnectionConfig, call gpp.ToolCall, l gpp.Limits, p gpp.PolicyView, preview bool, x *gpp.ExecuteParams) (*request, action, error) {
	r, e := open(ctx, s, c)
	if e != nil {
		return nil, action{}, e
	}
	r.tool = call.Tool
	r.callID = call.CallID
	r.limits = l
	r.previewOnly = preview
	if decode(call.Arguments, &r.args) != nil || r.args == nil {
		return nil, action{}, invalid
	}
	var m obj
	if len(p.Section) > 0 && decode(p.Section, &m) != nil {
		return nil, action{}, denied
	}
	for _, key := range []string{"regions", "allowedServices", "resources"} {
		if v := m[key]; v != nil {
			if array(v) == nil {
				return nil, action{}, denied
			}
			for _, x := range array(v) {
				if str(x) == "" {
					return nil, action{}, denied
				}
			}
		}
	}
	r.policy(m)
	if r.tool == "aws_lambda_invoke" {
		if parts := lambdaName.FindStringSubmatch(get(r.args, "function")); parts != nil && parts[2] != "" {
			r.region = parts[2]
		}
	}
	r.region = cmp.Or(get(r.args, "region"), r.region)
	allowedRegions := texts(m["regions"])
	for i, v := range allowedRegions {
		allowedRegions[i] = strings.ToLower(v)
	}
	if !slices.Contains(r.regions, r.region) || !within(allowedRegions, r.region) {
		return nil, action{}, denied
	}
	if token := get(r.args, "cursor"); token != "" && (!strings.HasPrefix(token, "ac1.") || len(token) > 4096) {
		return nil, action{}, badCursor
	}
	if x != nil && x.Approved {
		r.approved = x.ApprovedPayload
		r.prepared = x.PreparedState
	}
	var a action
	switch r.tool {
	case "aws_api_read", "aws_api_change":
		a, e = r.api()
	case "aws_lambda_invoke":
		a, e = r.lambda()
	case "aws_describe":
		a, e = r.describe()
	case "aws_metrics":
		a, e = r.metrics()
	default:
		return nil, a, invalid
	}
	if e != nil {
		return nil, a, e
	}
	if (r.tool == "aws_metrics" || r.tool == "aws_describe") && r.generated() && len(r.readPolicy()) > 2048 {
		return nil, a, denied
	}
	if x != nil && a.facts != nil {
		if !x.Approved || x.ApprovalID == "" || len(x.ApprovedPayload) == 0 {
			return nil, a, denied
		}
		if r.tool != "aws_lambda_invoke" && !equal(a.preview.Payload, x.ApprovedPayload) {
			return nil, a, denied
		}
	}
	return r, a, nil
}
func (r *request) preview(payload obj, summary string) gpp.ActionPreview {
	out := gpp.ActionPreview{Kind: "JSON", Language: "json", Text: string(raw(payload)), Payload: raw(payload), Target: r.cfg.Name + " · " + r.region, Summary: summary}
	if r.account != "" {
		out.Fields = append(out.Fields, gpp.ActionField{Label: "Account", Value: r.account})
	}
	if !r.generated() {
		out.Warnings = []string{"The credentials' own permissions apply without an AWS session policy."}
	}
	return out
}
func Drivers() map[string]worker.Driver {
	return map[string]worker.Driver{"aws": {
		Tools: []string{"aws_describe", "aws_metrics", "aws_api_read", "aws_api_change", "aws_lambda_invoke"}, Quota: true, Masked: true, EndpointTools: endpointTools,
		Test: test, Health: health, Suggest: suggest, Describe: describeConnection,
		Classify: func(x gpp.ClassifyParams) gpp.Classification {
			var l gpp.Limits
			if x.Policy.Limits != nil {
				l = *x.Policy.Limits
			}
			_, a, e := plan(context.Background(), worker.Session{}, x.Connection, x.Call, l, x.Policy, false, nil)
			if e != nil {
				return gpp.Classification{Kind: gpp.ClassificationDeny, RuleID: x.Policy.Rule("invalid"), Reason: message(e)}
			}
			if a.facts != nil {
				return gpp.Classification{Kind: gpp.ClassificationMutation, Reason: a.preview.Summary, Facts: raw(a.facts)}
			}
			return gpp.Classification{Kind: gpp.ClassificationRead}
		},
		Preview: func(x gpp.DescribeActionParams) gpp.ActionPreview {
			_, a, e := plan(context.Background(), worker.Session{}, x.Connection, x.Call, gpp.Limits{}, gpp.PolicyView{}, true, nil)
			if e != nil {
				return gpp.ActionPreview{Kind: "TEXT", Text: message(e), Summary: message(e)}
			}
			return a.preview
		},
		Prepare: func(ctx context.Context, s worker.Session, x gpp.PrepareParams) (gpp.PreparedAction, error) {
			r, a, e := plan(ctx, s, x.Connection, x.Call, x.Limits, x.Policy, false, nil)
			var state json.RawMessage
			if e == nil && a.prepare != nil {
				if e = r.check(); e == nil {
					state, e = a.prepare(&a.preview)
				}
			}
			if e != nil {
				return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: message(e)}, nil
			}
			return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &a.preview, PreparedState: state}, nil
		},
		Execute: func(ctx context.Context, s worker.Session, x gpp.ExecuteParams) (gpp.ToolResult, error) {
			r, a, e := plan(ctx, s, x.Connection, gpp.ToolCall{Tool: x.Tool, Arguments: x.Arguments, CallID: x.CallID}, x.Limits, x.Policy, false, &x)
			if e != nil {
				return gpp.ToolResult{}, e
			}
			if e = r.check(); e != nil {
				return gpp.ToolResult{}, e
			}
			return a.run()
		},
	}}
}
