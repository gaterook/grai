// Package httpconn implements the HTTP and GraphQL tools in a standalone worker.
package httpconn

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
)

var names = []string{get, request, graph, mutation, schema}

func Drivers() map[string]worker.Driver {
	return map[string]worker.Driver{"http": {Tools: names, TemplateCompile: templateCompile, TemplatePreview: templatePreview, Masked: true, Classify: classify, Prepare: prepare, Preview: preview, Execute: execute, Test: test, Health: health, Supports: supports, Describe: describe, Suggest: suggest}}
}
func supports(p gpp.SupportsToolParams) gpp.SupportsToolResult {
	var cfg settings
	json.Unmarshal(p.Connection.Config, &cfg)
	a := gpp.SupportsToolResult{Supported: []string{}}
	for _, name := range p.Tools {
		if !strings.HasPrefix(name, "http_graphql") || len(cfg.GraphqlPaths) > 0 {
			a.Supported = append(a.Supported, name)
		}
	}
	return a
}
func classify(v gpp.ClassifyParams) gpp.Classification {
	p, e := makePlan(v.Connection, v.Call, &v.Policy)
	if e != nil {
		return gpp.Classification{Kind: gpp.ClassificationDeny, RuleID: v.Policy.Rule("invalid-request"), Reason: e.Error()}
	}
	facts := object{"method": p.method, "host": p.target.Hostname(), "path": p.path}
	if p.operation != "" {
		facts["operation"] = p.operation
		if p.name != "" {
			facts["operationName"] = p.name
		}
	}
	if p.mandatory {
		facts["requiresHumanApproval"] = true
	}
	if p.change {
		return gpp.Classification{Kind: gpp.ClassificationMutation, Reason: p.method + " changes data on " + v.Connection.Name, Facts: raw(facts)}
	}
	return gpp.Classification{Kind: gpp.ClassificationRead, Facts: raw(facts)}
}
func (p *plan) binding(c gpp.ConnectionConfig) json.RawMessage {
	b := raw([]any{c.ID, c.Version, digest(c.Config), p.tool, p.args, p.method, p.target.String(), p.headers, p.contentType, digest(p.body)})
	payload := object{"sha256": digest(b), "requiresHumanApproval": p.mandatory}
	if t := p.template; t != nil {
		payload["operation"] = object{"template": t.id, "version": t.version, "opKey": t.OpKey}
		payload["bindingSHA256"] = digest(raw([]any{t.tool, t.operation}))
	}
	return raw(payload)
}
func (p *plan) preview(c gpp.ConnectionConfig) gpp.ActionPreview {
	text := p.method + " " + p.target.String()
	if p.contentType != "" {
		text += "\nContent-Type: " + p.contentType
	}
	for _, k := range slices.Sorted(maps.Keys(p.headers)) {
		text += "\n" + k + ": " + p.headers.Get(k)
	}
	switch p.Auth.Type {
	case "bearer", "basic", "oauthClient", "sigv4":
		text += "\nAuthorization: ‹masked›"
	case "apiKeyHeader":
		text += "\n" + p.Auth.HeaderName + ": ‹masked›"
	}
	for _, h := range p.SecretHeaders {
		if len(h.Methods) == 0 || slices.ContainsFunc(h.Methods, func(m string) bool { return strings.EqualFold(p.method, m) }) {
			text += "\n" + h.Name + ": ‹masked›"
		}
	}
	if p.contentType != "" {
		text += "\n\n"
	}
	if p.args["base64"] != nil || p.args["multipart"] != nil {
		text += fmt.Sprintf("%d bytes, SHA-256 %s\n%s", len(p.body), digest(p.body), raw(p.args))
	} else {
		text += string(p.body)
	}
	a := gpp.ActionPreview{Kind: "HTTP", Language: "http", Text: text, Target: c.Name + " · " + p.target.Host, Summary: p.method + " " + p.path, Payload: p.binding(c), AuditFacets: map[string]string{"method": p.method, "path": p.path}}
	a.Fields = []gpp.ActionField{{Label: "Authentication", Value: p.Auth.Type}}
	if p.operation != "" {
		a.Fields = append(a.Fields, gpp.ActionField{Label: "GraphQL", Value: p.operation + " " + p.name})
	}
	if t := p.template; t != nil {
		op := fallback(t.OperationID, t.OpKey)
		label := fmt.Sprintf("%s · %s (template v%d)", op, t.Template, t.version)
		a.Fields = append([]gpp.ActionField{{Label: "Operation", Value: label}}, a.Fields...)
		a.AuditFacets["template"] = fmt.Sprintf("%s@v%d", t.Template, t.version)
		a.AuditFacets["http.operation"] = t.OpKey
	}
	if p.change {
		a.Warnings = []string{"This request can change data. It will not be retried."}
	}
	return a
}
func preview(v gpp.DescribeActionParams) gpp.ActionPreview {
	p, e := makePlan(v.Connection, v.Call, nil)
	if e != nil {
		return gpp.ActionPreview{Kind: "TEXT", Text: e.Error()}
	}
	return p.preview(v.Connection)
}
func prepare(_ context.Context, _ worker.Session, v gpp.PrepareParams) (gpp.PreparedAction, error) {
	p, e := makePlan(v.Connection, v.Call, &v.Policy)
	if e != nil {
		return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: e.Error()}, nil
	}
	a := p.preview(v.Connection)
	return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &a}, nil
}
func execute(ctx context.Context, s worker.Session, v gpp.ExecuteParams) (gpp.ToolResult, error) {
	var result gpp.ToolResult
	call := gpp.ToolCall{Tool: v.Tool, Arguments: v.Arguments, Template: v.Template}
	policy := v.Policy
	policy.Limits = &v.Limits
	p, e := makePlan(v.Connection, call, &policy)
	if e != nil {
		return result, e
	}
	if p.change || v.Approved {
		p.follow = false
		var payload object
		if !v.Approved || p.mandatory && v.ApprovalID == "" || json.Unmarshal(v.ApprovedPayload, &payload) != nil || !bytes.Equal(raw(payload), p.binding(v.Connection)) {
			return result, blocked
		}
	}
	return p.send(ctx, s, v.Connection, &policy, v.Limits)
}
func (p *plan) send(ctx context.Context, s worker.Session, c gpp.ConnectionConfig, policy *gpp.PolicyView, limits gpp.Limits) (gpp.ToolResult, error) {
	var result gpp.ToolResult
	started := time.Now()
	for hops := 0; ; hops++ {
		r, e := http.NewRequestWithContext(ctx, p.method, p.target.String(), bytes.NewReader(p.body))
		if e != nil {
			return result, invalid
		}
		r.Header = p.headers.Clone()
		if p.contentType != "" {
			r.Header.Set("Content-Type", p.contentType)
		}
		if e = p.authenticate(ctx, s, c, r); e != nil {
			return result, e
		}
		res, e := s.Do(r)
		if e != nil {
			return result, worker.PublicError("HTTP exchange failed. Verify the destination before retrying a change.")
		}
		if p.follow && hops < 3 && slices.Contains([]int{301, 302, 303, 307, 308}, res.StatusCode) {
			loc, e := parse(res.Header.Get("Location"))
			if e == nil && res.Header.Get("Location") != "" {
				target := p.target.ResolveReference(loc)
				if within(p.base, target) {
					next, e := makePlan(c, gpp.ToolCall{Tool: get, Arguments: raw(object{"method": p.method, "path": target.String(), "headers": p.args["headers"]})}, policy)
					if e == nil && !next.change && within(p.base, next.target) {
						res.Body.Close()
						next.check = p.check
						p = next
						continue
					}
				}
			}
		}
		return p.read(ctx, s, res, limits, started, hops)
	}
}
func test(ctx context.Context, s worker.Session, v gpp.TestParams) gpp.TestResult {
	start := time.Now()
	var cfg settings
	json.Unmarshal(v.Connection.Config, &cfg)
	p, e := makePlan(v.Connection, gpp.ToolCall{Tool: get, Arguments: raw(object{"method": cfg.Advanced.Test.Method, "path": fallback(cfg.Advanced.Test.Path, "/")})}, nil)
	if e == nil {
		if p.Auth.Type == "oauthClient" {
			token, err := base(p.Auth.TokenURL)
			if err != nil || token.Scheme != "https" {
				e = invalid
			}
		}
		if e == nil {
			r, err := p.send(ctx, s, v.Connection, nil, gpp.Limits{MaxResponseBytes: 8192})
			e = err
			if e == nil {
				var m object
				json.Unmarshal(r.StructuredContent, &m)
				code, _ := m["status"].(float64)
				return gpp.TestResult{OK: code >= 200 && code < 400, Identity: p.target.Host, LatencyMs: time.Since(start).Milliseconds(), Details: raw(object{"status": code})}
			}
		}
	}
	return gpp.TestResult{Error: &gpp.TestError{Code: "HTTP_ERROR", Message: e.Error()}, LatencyMs: time.Since(start).Milliseconds()}
}
func health(ctx context.Context, s worker.Session, v gpp.TestParams) gpp.HealthResult {
	t := test(ctx, s, v)
	state := "healthy"
	if !t.OK {
		state = "unhealthy"
	}
	return gpp.HealthResult{State: state, LatencyMs: t.LatencyMs}
}
func describe(_ context.Context, _ worker.Session, v gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
	var cfg settings
	if json.Unmarshal(v.Connection.Config, &cfg) != nil {
		return gpp.DescribeConnectionResult{}, invalid
	}
	return gpp.DescribeConnectionResult{Value: raw(object{"baseUrls": cfg.BaseURLs, "auth": fallback(cfg.Auth.Type, "bearer"), "allowedPaths": cfg.AllowedPaths, "mutatingGetPaths": cfg.MutatingGetPaths, "graphqlPaths": cfg.GraphqlPaths, "followRedirects": fallback(cfg.Advanced.FollowRedirects, "off")})}, nil
}
func suggest(ctx context.Context, s worker.Session, v gpp.SuggestParams) gpp.Suggestions {
	var cfg settings
	if json.Unmarshal(v.Connection.Config, &cfg) != nil {
		return gpp.Suggestions{}
	}
	if v.Scope == gpp.SuggestScopeService {
		return serviceSuggestions(ctx, s, v, cfg)
	}
	return localSuggestions(v.Connection, cfg)
}
