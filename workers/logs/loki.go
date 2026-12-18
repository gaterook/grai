package logs

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

const lokiBase = "/loki/api/v1/"

var lokiTools = []string{"loki_search", "loki_tail", "loki_context", "loki_patterns", "loki_labels", "loki_label_values"}
var label = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,127}$`)
var rel = regexp.MustCompile(`^(?:now)?-([0-9]{1,6})([smhdw])$`)
var part = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)(ns|us|µs|ms|s|m|h|d|w|y)`)
var units = map[string]time.Duration{"ns": 1, "us": 1000, "µs": 1000, "ms": 1e6, "s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour, "w": 7 * 24 * time.Hour, "y": 365 * 24 * time.Hour}

func timestamp(value string, now, dflt time.Time) (time.Time, bool) {
	if value == "" {
		return dflt, true
	}
	if strings.EqualFold(value, "now") {
		return now, true
	}
	if m := rel.FindStringSubmatch(value); m != nil {
		n, _ := strconv.Atoi(m[1])
		if n > int(math.MaxInt64/units[m[2]]) {
			return time.Time{}, false
		}
		dflt = now.Add(-time.Duration(n) * units[m[2]])
	} else {
		t, e := time.Parse(time.RFC3339Nano, value)
		if e != nil {
			return time.Time{}, false
		}
		dflt = t
	}
	return dflt, time.Unix(0, dflt.UnixNano()).Equal(dflt) && dflt.UnixNano() != math.MaxInt64
}
func duration(s string) time.Duration {
	var ns float64
	for len(s) > 0 {
		m := part.FindStringSubmatch(s)
		if m == nil {
			return 0
		}
		v, _ := strconv.ParseFloat(m[1], 64)
		ns += v * float64(units[m[2]])
		if ns >= math.MaxInt64 {
			return math.MaxInt64
		}
		s = s[len(m[0]):]
	}
	return time.Duration(ns)
}

// Loki accepts both quoted and raw strings. Check with and without Go
// comments so a comment cannot hide an oversized range selector.
func excessiveRange(q string, cap time.Duration, comments bool) bool {
	for i := 0; i < len(q); i++ {
		switch {
		case q[i] == '#' || comments && strings.HasPrefix(q[i:], "//"):
			n := strings.IndexByte(q[i:], '\n')
			if n < 0 {
				return false
			}
			i += n
		case comments && strings.HasPrefix(q[i:], "/*"):
			n := strings.Index(q[i+2:], "*/")
			if n < 0 {
				return false
			}
			i += n + 3
		case q[i] == '"' || q[i] == 96:
			quote := q[i]
			i++
			for i < len(q) && q[i] != quote {
				if q[i] == '\\' && quote == '"' {
					i++
				}
				i++
			}
		case q[i] == '[':
			n := strings.IndexByte(q[i:], ']')
			if n < 0 {
				return false
			}
			span, _, _ := strings.Cut(q[i+1:i+n], ":")
			if duration(strings.TrimSpace(span)) > cap {
				return true
			}
			i += n
		}
	}
	return false
}

type decision struct {
	limit, wait int
	at          time.Time
}
type decisions struct {
	mu     sync.Mutex
	byCall map[string]decision
}

func (d *decisions) policy(cfg gpp.ConnectionConfig, id string, policy *gpp.PolicyView) decision {
	v := decision{100, 8, time.Now()}
	if cfg.Env == gpp.EnvProd {
		v.limit = 50
		v.wait = 3
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	key := cfg.ID + "\x00" + id
	if policy != nil {
		m := object(decode(policy.Section))
		v.limit = max(1, intArg(m["defaultLimit"], v.limit))
		v.wait = max(0, min(8, intArg(m["maxTailWaitSeconds"], v.wait)))
		if id != "" {
			if len(d.byCall) >= 4096 {
				clear(d.byCall)
			}
			d.byCall[key] = v
		}
	} else if prev, ok := d.byCall[key]; ok && time.Since(prev.at) < 10*time.Minute {
		return prev
	}
	return v
}

func loki() worker.Driver {
	cache := decisions{byCall: map[string]decision{}}
	return worker.Driver{
		Tools: lokiTools, Masked: true, Supports: supports("loki", lokiTools),
		DiscoverProjects: noProjects,
		Classify: func(x gpp.ClassifyParams) gpp.Classification {
			_, c := lokiPlan(x.Connection, x.Call, x.Policy, cache.policy(x.Connection, x.Call.CallID, &x.Policy))
			return c
		},
		Preview: func(x gpp.DescribeActionParams) gpp.ActionPreview {
			p, c := lokiPlan(x.Connection, x.Call, gpp.PolicyView{}, cache.policy(x.Connection, x.Call.CallID, nil))
			if c.Kind != gpp.ClassificationRead {
				return invalidPreview(x)
			}
			return p.preview(x.Call.Tool)
		},
		Execute: func(ctx context.Context, s worker.Session, x gpp.ExecuteParams) (gpp.ToolResult, error) {
			a := x.Arguments
			if x.Approved {
				approved := object(decode(x.ApprovedPayload))
				if approved["tool"] != internal(x.Tool) {
					return gpp.ToolResult{}, worker.PublicError("The approved log request is missing or for another tool.")
				}
				a = raw(approved["arguments"])
			}
			p, c := lokiPlan(x.Connection, gpp.ToolCall{Tool: x.Tool, Arguments: a}, gpp.PolicyView{Limits: &x.Limits}, cache.policy(x.Connection, x.CallID, nil))
			if c.Kind != gpp.ClassificationRead {
				return gpp.ToolResult{}, worker.PublicError(c.Reason)
			}
			cl := client{p.config, s}
			switch p.op {
			case "logs_fields", "logs_field_values":
				return p.discoverLoki(ctx, cl, x.Limits)
			case "logs_patterns":
				return p.patterns(ctx, cl, x.Limits)
			default:
				return p.entries(ctx, cl, x.Limits)
			}
		}, Test: testLoki, Describe: describeLoki, Suggest: suggestLoki, Health: healthLoki,
	}
}
func internal(tool string) string {
	switch tool {
	case "loki_labels":
		return "logs_fields"
	case "loki_label_values":
		return "logs_field_values"
	default:
		return strings.Replace(tool, "loki_", "logs_", 1)
	}
}

type plan struct {
	table, continuation, cloudAction string
	extraStats                       obj
	sampled                          int
	config
	op, query, source, cursor, field, match, partial string
	from, to                                         time.Time
	limit, wait                                      int
	notes                                            []string
}

func lokiPlan(cfg gpp.ConnectionConfig, call gpp.ToolCall, policy gpp.PolicyView, d decision) (plan, gpp.Classification) {
	s, e := settings("loki", cfg)
	a := object(decode(call.Arguments))

	p := plan{config: s, op: internal(call.Tool), query: str(a["query"]), cursor: field(a, "cursor")}
	bad := func(rule, msg string) (plan, gpp.Classification) { return p, deny(policy, rule, msg) }
	if e != nil {
		return bad("config_invalid", e.Error())
	}
	if !slices.Contains(lokiTools, call.Tool) {
		return bad("unsupported_tool", "Unknown Loki tool.")
	}
	if field(a, "source") != "" {
		return bad("source_not_allowed", "Loki uses a stream selector instead of source.")
	}
	discovery := p.discovery()
	if discovery {
		p.query = strings.TrimSpace(p.query)
		if field(a, "table") != "" {
			return bad("discovery_argument", "Loki has no tables.")
		}
		if p.values() {
			p.field = field(a, "field")
			if !label.MatchString(p.field) {
				return bad("discovery_name", "Give a valid label name.")
			}
		} else {
			p.match = field(a, "match")
			if length(p.match) > 256 {
				return bad("discovery_argument", "match is at most 256 characters.")
			}
		}
	}
	if p.op == "logs_patterns" || p.op == "logs_context" || discovery && p.query != "" {
		if _, ok := a["cursor"]; ok && !discovery {
			return bad("range", "This operation has no cursor.")
		}
		p.query = strings.TrimSpace(p.query)
		if !strings.HasPrefix(p.query, "{") || !strings.HasSuffix(p.query, "}") || length(p.query) > 2000 || strings.ContainsAny(p.query, "\n\r") {
			rule := "query"
			if discovery {
				rule = "discovery_argument"
			}
			return bad(rule, "Use a single-line Loki stream selector.")
		}
	}
	if length(p.query) > 20000 {
		return bad("query_too_long", "The query exceeds 20000 characters.")
	}
	return p.bounds(a, policy, d)
}
func (p plan) bounds(a obj, policy gpp.PolicyView, d decision) (plan, gpp.Classification) {
	now := time.Now().UTC()
	bad := func(rule, msg string) (plan, gpp.Classification) { return p, deny(policy, rule, msg) }
	var ok, ok2 bool
	switch p.op {
	case "logs_context":
		radius := 30
		if v, exists := a["windowSeconds"]; exists {
			if _, stringArg := v.(string); stringArg {
				return bad("range", "windowSeconds must be a number.")
			}
			radius = intArg(v, 0)
		}
		anchor, e := time.Parse(time.RFC3339Nano, field(a, "timestamp"))
		if e != nil || radius < 1 || radius > 300 {
			return bad("range", "Give an RFC 3339 timestamp and windowSeconds between 1 and 300.")
		}
		p.from = anchor.Add(-time.Duration(radius) * time.Second)
		p.to = anchor.Add(time.Duration(radius) * time.Second)
		ok = time.Unix(0, p.from.UnixNano()).Equal(p.from)
		ok2 = time.Unix(0, p.to.UnixNano()).Equal(p.to) && p.to.UnixNano() != math.MaxInt64
	case "logs_tail":
		p.from, ok = timestamp(field(a, "since"), now, now)
		p.to = now
		ok2 = !p.from.After(now)
		maxWait := d.wait
		if policy.Limits != nil {
			maxWait = min(maxWait, max(0, int(policy.Limits.ToolTimeoutMs/1000)-2))
		}
		p.wait = max(0, intArg(a["wait"], 5))
		if p.wait > maxWait {
			p.wait = maxWait
			p.notes = append(p.notes, fmt.Sprintf("wait lowered to %d s by the %s policy", maxWait, p.cfg.Env))
		}
	default:
		back := time.Hour
		if p.service == "cloudwatch" && p.values() {
			back = 15 * time.Minute
		}
		p.from, ok = timestamp(field(a, "from"), now, now.Add(-back))
		p.to, ok2 = timestamp(field(a, "to"), now, now)
		ok2 = ok2 && p.from.Before(p.to)
	}
	if !ok || !ok2 {
		return bad("range", "Invalid time range. Use ISO-8601 with an offset, -1h or now.")
	}
	if !p.applyLimits(a, d.limit, policy.Limits) {
		return bad("range", "The time window exceeds the current limit.")
	}
	if p.service == "loki" && !p.discovery() && policy.Limits != nil && policy.Limits.MaxRangeMs > 0 {
		cap := policy.Limits.MaxRange()
		if excessiveRange(p.query, cap, false) || excessiveRange(p.query, cap, true) {
			return bad("range", "Shorten the LogQL range selector.")
		}
	}
	return p, gpp.Classification{Kind: gpp.ClassificationRead}
}
func (p plan) discovery() bool { return p.op == "logs_fields" || p.values() }
func (p plan) values() bool    { return p.op == "logs_field_values" }
func (p *plan) applyLimits(a obj, dflt int, l *gpp.Limits) bool {
	span := p.to.Sub(p.from)
	maxItems := 1000
	if p.discovery() {
		dflt = 200
		if p.values() {
			dflt = 20
			maxItems = 100
		}
		if span > 7*24*time.Hour || p.values() && span > 24*time.Hour {
			return false
		}
	}
	if l != nil && l.MaxRangeMs > 0 && span > l.MaxRange() {
		return false
	}
	p.limit = max(1, intArg(a["limit"], dflt))
	if p.discovery() && p.limit > maxItems {
		tool := logPrefix(p.service) + strings.TrimPrefix(p.op, "logs")
		if p.service == "loki" {
			tool = strings.Replace(tool, "field", "label", 1)
		}
		p.notes = append(p.notes, fmt.Sprintf("limit lowered to %d, the most %s returns", maxItems, tool))
		p.limit = maxItems
	}
	if l != nil {
		maxItems = min(maxItems, max(1, l.MaxLines))
	}
	if p.limit > maxItems {
		p.limit = maxItems
		p.notes = append(p.notes, fmt.Sprintf("limit lowered to %d by the %s policy", maxItems, p.cfg.Env))
	}
	return true
}

func invalidPreview(x gpp.DescribeActionParams) gpp.ActionPreview {
	return gpp.ActionPreview{Kind: "JSON", Language: "json", Text: string(x.Call.Arguments), Target: x.Connection.Name, Summary: x.Call.Tool + " on " + x.Connection.Name}
}
func human(span time.Duration) string {
	switch {
	case span < time.Hour:
		return fmt.Sprintf("%d min", max(1, int(span.Minutes())))
	case span < 48*time.Hour:
		return fmt.Sprintf("%d h", int(span.Hours()))
	default:
		return fmt.Sprintf("%d days", int(span.Hours()/24))
	}
}
func (p plan) preview(tool string) gpp.ActionPreview {
	args := obj{"limit": p.limit}
	if !p.discovery() || p.query != "" {
		args["query"] = p.query
	}
	if p.cursor != "" && !p.discovery() {
		args["cursor"] = p.cursor
	}
	if p.field != "" {
		args["field"] = p.field
	}
	if p.match != "" {
		args["match"] = p.match
	}
	if p.source != "" {
		args["source"] = p.source
	}
	if p.table != "" {
		args["table"] = p.table
	}
	title := map[string]string{"cloudwatch": "AWS CloudWatch", "gcp-logging": "GCP Cloud Logging", "azure-monitor": "Azure Monitor Logs", "loki": "Loki", "elasticsearch": "Elasticsearch", "opensearch": "OpenSearch"}[p.service]
	out := gpp.ActionPreview{Kind: "TEXT", Language: "text", Target: p.cfg.Name + " · " + p.host, Summary: tool + " on " + p.cfg.Name}
	span := p.to.Sub(p.from)
	switch p.op {
	case "logs_context":
		args["timestamp"] = iso(p.from.Add(span / 2))
		args["windowSeconds"] = int(span.Seconds() / 2)
	case "logs_tail":
		args["since"] = iso(p.from)
		args["wait"] = p.wait
	default:
		args["from"] = iso(p.from)
		args["to"] = iso(p.to)
	}
	out.Payload = raw(obj{"tool": p.op, "arguments": args})
	if p.op == "logs_context" || p.op == "logs_patterns" {
		out.Kind = "JSON"
		out.Language = "json"
		out.Text = string(raw(args))
		return out
	}
	lines := []string{fmt.Sprintf("%s · %s (%s · %s · %s)", tool, p.cfg.Name, title, p.host, p.cfg.Env)}
	if p.cloud != nil {
		lines = append(lines, "sources: "+strings.Join(p.selected(), ", "))
		if p.table != "" {
			lines = append(lines, "table: "+p.table)
		}
	}
	what, unit := p.query, "entries"
	if p.discovery() {
		what, unit = "names", "names"
		if p.values() {
			what, unit = "values of "+p.field, "values"
		}
		line := "GET " + p.discoveryPath()
		if p.cloud != nil {
			line = p.cloudAction
		} else if p.service == "loki" {
			if p.query != "" {
				line += " with query " + p.query
			}
		} else if p.values() {
			line = "terms aggregation of " + p.field + " over " + p.target()
			if p.search.scope != "" {
				line += " with scope " + p.search.scope
			}
		}
		lines = append(lines, line)
		if p.match != "" {
			lines = append(lines, "names containing: "+p.match)
		}
	} else {
		if p.cloudAction != "" {
			lines = append(lines, p.cloudAction)
		}
		lines = append(lines, "query: "+p.query)
		if what == "" {
			what = "every entry"
		}
	}
	out.Summary = cut(out.Summary+": "+what, 120)
	out.Fields = []gpp.ActionField{{Label: "Backend", Value: title}, {Label: "Where", Value: p.host}}
	from := iso(p.from)
	period := from + " → " + iso(p.to)
	key := "range"
	if p.cursor != "" && !p.discovery() {
		period = "from the previous cursor; verified and checked against current limits before execution"
		from = period
		key = "range and position"
	}
	if p.op == "logs_tail" {
		lines = append(lines, fmt.Sprintf("since: %s · waits up to %d s · limit %d", from, p.wait, p.limit))
		if p.cursor != "" {
			out.Fields = append(out.Fields, gpp.ActionField{Label: "Since", Value: from})
		}
	} else {
		out.Fields = append(out.Fields, gpp.ActionField{Label: "Range", Value: period})
		if p.cursor == "" || p.discovery() {
			period += " (" + human(span) + ")"
		}
		lines = append(lines, fmt.Sprintf("%s: %s · limit %d", key, period, p.limit))
	}
	out.Fields = append(out.Fields, gpp.ActionField{Label: "Limit", Value: fmt.Sprintf("%d %s", p.limit, unit)})
	out.Text = strings.Join(lines, "\n")
	return out
}
