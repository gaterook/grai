package logs

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

// One source per GPP operation. In particular the credentials and effective
// grants of a page never survive the operation that resolved them.
type dataSource interface {
	validate(*plan) (string, string)
	fetch(context.Context, plan, worker.Session, gpp.Limits, pageWindow, obj) (batch, error)
	discover(context.Context, plan, worker.Session, gpp.Limits) (gpp.ToolResult, error)
}
type pageWindow struct {
	from, to     int64
	want         int
	forward      bool
	continuation string
}
type grouper interface {
	patterns(context.Context, plan, worker.Session, gpp.Limits) (gpp.ToolResult, error)
}
type sourceFactory func(gpp.ConnectionConfig) (config, error)

func cloudSettings(name string, cfg gpp.ConnectionConfig) (config, error) {
	m := object(decode(cfg.Config))
	s := config{service: name, cfg: cfg, settings: m, delay: 5 * time.Second, interval: 2 * time.Second}
	if m == nil || cfg.Type != name || m["backend"] != nil && m["backend"] != name {
		return s, worker.PublicError("The selected log backend does not match the connection.")
	}
	if field(m, "caCertificate") != "" || field(object(m["advanced"]), "caCertificate") != "" || field(object(m["sshTunnel"]), "host") != "" {
		return s, worker.PublicError("The cloud logs API requires HTTPS with system certificates.")
	}
	return s, nil
}

func logPrefix(name string) string {
	switch name {
	case "cloudwatch":
		return "cloudwatch_logs"
	case "gcp-logging":
		return "gcp_logging"
	case "azure-monitor":
		return "azure_logs"
	default:
		return name
	}
}
func cloud(name string, factory sourceFactory) worker.Driver {
	cache := decisions{byCall: map[string]decision{}}
	prefix := logPrefix(name)
	tools := []string{prefix + "_search", prefix + "_tail", prefix + "_context", prefix + "_fields", prefix + "_field_values"}
	if name == "cloudwatch" || name == "opensearch" {
		tools = append(tools, prefix+"_patterns")
	}
	op := func(tool string) string { return "logs" + strings.TrimPrefix(tool, prefix) }
	prepare := func(cfg gpp.ConnectionConfig, call gpp.ToolCall, policy gpp.PolicyView, d decision) (plan, gpp.Classification) {
		s, e := factory(cfg)
		if e != nil {
			return plan{}, deny(policy, "config_invalid", e.Error())
		}
		if !slices.Contains(tools, call.Tool) {
			return plan{}, deny(policy, "unsupported_tool", "Unknown log operation.")
		}
		return cloudPlan(s, op(call.Tool), object(decode(call.Arguments)), policy, d)
	}
	return worker.Driver{
		Masked: true, Quota: true, Tools: tools, Supports: supports(name, tools), DiscoverProjects: noProjects,
		Classify: func(x gpp.ClassifyParams) gpp.Classification {
			_, c := prepare(x.Connection, x.Call, x.Policy, cache.policy(x.Connection, x.Call.CallID, &x.Policy))
			return c
		},
		Preview: func(x gpp.DescribeActionParams) gpp.ActionPreview {
			p, c := prepare(x.Connection, x.Call, gpp.PolicyView{}, cache.policy(x.Connection, x.Call.CallID, nil))
			if c.Kind != gpp.ClassificationRead {
				return invalidPreview(x)
			}
			return p.preview(x.Call.Tool)
		},
		Execute: func(ctx context.Context, s worker.Session, x gpp.ExecuteParams) (gpp.ToolResult, error) {
			call := gpp.ToolCall{Tool: x.Tool, Arguments: x.Arguments}
			if x.Approved {
				a := object(decode(x.ApprovedPayload))
				if a["tool"] != op(x.Tool) || object(a["arguments"]) == nil {
					return gpp.ToolResult{}, worker.PublicError("The approved log request is missing or for another tool.")
				}
				call.Arguments = raw(a["arguments"])
			}
			p, c := prepare(x.Connection, call, gpp.PolicyView{Limits: &x.Limits}, cache.policy(x.Connection, x.CallID, nil))
			if c.Kind != gpp.ClassificationRead {
				return gpp.ToolResult{}, worker.PublicError(c.Reason)
			}
			if p.discovery() {
				return p.cloud.discover(ctx, p, s, x.Limits)
			}
			if p.op == "logs_patterns" {
				if g, ok := p.cloud.(grouper); ok {
					return g.patterns(ctx, p, s, x.Limits)
				}
				return p.sample(ctx, s, x.Limits)
			}
			return p.entries(ctx, client{p.config, s}, x.Limits)
		},
	}
}

func cloudPlan(s config, op string, a obj, policy gpp.PolicyView, d decision) (plan, gpp.Classification) {
	p := plan{config: s, op: op, query: str(a["query"]), source: field(a, "source"), cursor: field(a, "cursor")}
	bad := func(rule, msg string) (plan, gpp.Classification) { return p, deny(policy, rule, msg) }
	if a == nil {
		return bad("query", "Provide a log request.")
	}
	if op == "logs_patterns" || op == "logs_context" {
		if _, ok := a["cursor"]; ok {
			return bad("range", "This operation has no cursor.")
		}
		if p.source == "" {
			if len(s.sources) != 1 {
				return bad("source_not_allowed", "Choose one configured log source.")
			}
			p.source = s.sources[0]
		}
	}
	if p.source != "" && !slices.Contains(s.sources, p.source) {
		return bad("source_not_allowed", "Choose a log source in this connection.")
	}
	if p.discovery() {
		p.table = field(a, "table")
		p.cursor = ""
		if p.table != "" && p.service != "azure-monitor" || strings.TrimSpace(p.query) != "" {
			return bad("discovery_argument", "Use only the discovery fields for this backend.")
		}
		if p.values() {
			p.field = field(a, "field")
			if p.field == "" {
				return bad("discovery_name", "Name the field whose values to list.")
			}
		} else {
			p.match = field(a, "match")
			if length(p.match) > 256 {
				return bad("discovery_argument", "match is at most 256 characters.")
			}
		}
	} else if length(p.query) > 20000 {
		return bad("query_too_long", "The query exceeds 20000 characters.")
	}
	if rule, msg := s.cloud.validate(&p); rule != "" {
		return bad(rule, msg)
	}
	return p.bounds(a, policy, d)
}
func (p plan) selected() []string {
	if p.source != "" {
		return []string{p.source}
	}
	return p.sources
}

func cloudResponse(s worker.Session, r *http.Request) (obj, error) {
	resp, e := s.Do(r)
	if e != nil {
		return nil, worker.PublicError("The cloud logs API could not be reached.")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, worker.PublicError(fmt.Sprintf("The cloud logs API returned HTTP %d. Check credentials, permissions, quota and query.", resp.StatusCode))
	}
	data, e := io.ReadAll(io.LimitReader(resp.Body, 32<<20+1))
	if e != nil || len(data) > 32<<20 {
		return nil, worker.PublicError("Incomplete response or more than 32 MB. Narrow the query.")
	}
	v, e := parse(data)
	if e != nil {
		return nil, e
	}
	m := object(v)
	if m == nil {
		return nil, worker.PublicError("Invalid response from the cloud logs API.")
	}
	return m, nil
}

func (p plan) unsupported(reason string) gpp.ToolResult {
	data := obj{"backend": p.service, "count": 0, "field": p.field, "supported": false, "reason": reason, "values": []any{}, "stats": obj{"requests": 0}}
	if p.source != "" {
		data["source"] = p.source
	}
	if len(p.notes) > 0 {
		data["notes"] = p.notes
	}
	return finish(data, reason, "")
}
func sortEntries(v []entry, forward bool) {
	slices.SortFunc(v, func(a, b entry) int {
		if forward || a.ns == b.ns {
			return oldest(a, b)
		}
		return oldest(b, a)
	})
}

var simpleWord = regexp.MustCompile(`^\p{L}{1,24}$`)
var templateFields = regexp.MustCompile(`\s+`)

func (p plan) sample(ctx context.Context, s worker.Session, l gpp.Limits) (gpp.ToolResult, error) {
	limit := min(500, max(1, l.MaxLines))
	page, e := p.cloud.fetch(ctx, p, s, l, pageWindow{from: p.from.UnixNano(), to: p.to.UnixNano(), want: limit + 1}, obj{"requests": 0})
	if e != nil {
		return gpp.ToolResult{}, e
	}
	counts := map[string]int64{}
	used := 0
	for _, v := range page.entries {
		if v.ns < p.from.UnixNano() || v.ns > p.to.UnixNano() || used >= limit {
			continue
		}
		words := templateFields.Split(strings.TrimSpace(str(v.row["message"])), 65)
		for i, w := range words {
			if !simpleWord.MatchString(w) {
				words[i] = "<*>"
			}
		}
		counts[strings.Join(words, " ")]++
		used++
	}
	var list []pattern
	for k, v := range counts {
		list = append(list, pattern{k, v})
	}
	reason := page.partial
	if reason == "" && (len(page.entries) > limit || page.more) {
		reason = "sample_limit"
	}
	return p.patternResult(l, list, "sample", used, reason), nil
}
