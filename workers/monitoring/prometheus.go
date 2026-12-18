package monitoring

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func prometheus() worker.Driver {
	return worker.Driver{
		Tools: []string{"prometheus_query", "prometheus_query_range", "prometheus_series", "prometheus_labels", "prometheus_label_values", "prometheus_metadata", "prometheus_targets", "prometheus_rules", "prometheus_alerts", "prometheus_status", "prometheus_tsdb_status", "prometheus_exemplars"},
		Classify: func(x gpp.ClassifyParams) gpp.Classification {
			_, failure := planProm(x.Connection, x.Call, x.Policy, time.Now())
			if failure.Kind != "" {
				return failure
			}
			return gpp.Classification{Kind: gpp.ClassificationRead}
		}, Preview: previewProm, Execute: executeProm, Test: testProm, Suggest: suggestProm, Describe: describeProm, Health: healthProm}
}

var relative = regexp.MustCompile(`^(?:now)?-([0-9]{1,6})([smhdw])$`)
var units = regexp.MustCompile(`^(?:([0-9]{1,6})y)?(?:([0-9]{1,6})w)?(?:([0-9]{1,6})d)?(?:([0-9]{1,6})h)?(?:([0-9]{1,6})m)?(?:([0-9]{1,6})s)?(?:([0-9]{1,6})ms)?$`)
var seconds = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,3})?$`)
var classicLabel = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

func millis(s string) int64 {
	if seconds.MatchString(s) {
		whole, f, _ := strings.Cut(s, ".")
		v, _ := strconv.ParseInt(whole+(f + "000")[:3], 10, 64)
		return v
	}
	m := units.FindStringSubmatch(s)
	if m == nil {
		return 0
	}
	var total int64
	for i, k := range []int64{31536000000, 604800000, 86400000, 3600000, 60000, 1000, 1} {
		n, _ := strconv.ParseInt(m[i+1], 10, 64)
		total += n * k
	}
	return total
}
func human(ms int64) string {
	if ms == 0 {
		return "0s"
	}
	var b strings.Builder
	for i, k := range []int64{86400000, 3600000, 60000, 1000, 1} {
		if ms >= k {
			fmt.Fprintf(&b, "%d%s", ms/k, []string{"d", "h", "m", "s", "ms"}[i])
			ms %= k
		}
	}
	return b.String()
}
func stepSize(span int64, points int) int64 {
	n := int64(min(120, points-1))
	raw := (span + n*1000 - 1) / (n * 1000)
	for _, sec := range []int64{1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800} {
		if sec >= raw {
			return sec * 1000
		}
	}
	return raw * 1000
}
func iso(t time.Time) string {
	t = t.UTC()
	layout := "2006-01-02T15:04:05"
	switch ns := t.Nanosecond(); {
	case ns == 0:
	case ns%1e6 == 0:
		layout += ".000"
	case ns%1e3 == 0:
		layout += ".000000"
	default:
		layout += ".000000000"
	}
	return t.Format(layout + "Z")
}
func instant(s string, now, dflt time.Time) (time.Time, bool) {
	if s == "" {
		return dflt, true
	}
	if s == "now" {
		return now, true
	}
	if m := relative.FindStringSubmatch(s); m != nil {
		return time.UnixMilli(now.UnixMilli() - millis(m[1]+m[2])), true
	}
	t, e := time.Parse(time.RFC3339Nano, s)
	return t.Truncate(time.Millisecond), e == nil
}
func labelSegment(name string) string {
	if classicLabel.MatchString(name) && !strings.HasPrefix(name, "U__") {
		return name
	}
	var b strings.Builder
	b.WriteString("U__")
	for i, c := range name {
		switch {
		case c == '_':
			b.WriteString("__")
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == ':' || i > 0 && c >= '0' && c <= '9':
			b.WriteRune(c)
		default:
			fmt.Fprintf(&b, "_%x_", c)
		}
	}
	return formEncode(b.String())
}

type promPlan struct {
	settings
	args                          obj
	op, path, state, query, label string
	at, start, end                time.Time
	step                          int64
	rows                          int
	evaluates                     bool
}

func rowLimit(a obj, dflt, cap int) (int, bool) {
	if a["limit"] == nil {
		return min(dflt, cap), true
	}
	v, ok := a["limit"].(json.Number)
	n, e := v.Int64()
	return min(int(n), cap), ok && e == nil && n >= 1
}
func validName(v any, n int, lines bool) bool {
	s, ok := v.(string)
	return ok && strings.TrimSpace(s) != "" && length(s) <= n && !controls(s, lines)
}
func planProm(cfg gpp.ConnectionConfig, call gpp.ToolCall, policy gpp.PolicyView, now time.Time) (promPlan, gpp.Classification) {
	s, err := readSettings(cfg, false)
	a := decode(call.Arguments)
	p := promPlan{settings: s, args: a, op: strings.TrimPrefix(call.Tool, "prometheus_")}
	if err != nil {
		return p, denied(policy, "bad-config", err.Error(), "Fix the connection settings.")
	}
	bad := func(msg string) (promPlan, gpp.Classification) { return p, denied(policy, "bad-argument", msg, "") }
	if a == nil {
		return bad("Expected an arguments object.")
	}
	if !strings.HasPrefix(call.Tool, "prometheus_") {
		return p, denied(policy, "unknown-tool", "Unknown Prometheus tool.", "")
	}
	now = now.Truncate(time.Second)
	dflt, cap := 1000, 10000
	path := p.op
	q := params{}
	window, serverLimit := false, false
	switch p.op {
	case "query", "query_range", "exemplars":
		if !validName(a["query"], 8192, true) {
			return bad("Give a PromQL expression in query, at most 8192 characters, without control characters.")
		}
		p.query = str(a["query"])
		q.add("query", p.query)
		p.evaluates = p.op != "exemplars"
		serverLimit = p.evaluates
		dflt, cap = s.maxRows, s.maxRows
		if p.op == "query" {
			at, ok := instant(text(a, "time"), now, now)
			if !ok {
				return p, denied(policy, "time", "Invalid time.", "Use ISO-8601 with an offset, -1h or now.")
			}
			p.at = at
			q.add("time", iso(at))
			a["time"] = iso(at)
		} else {
			window = true
			if !p.evaluates {
				path = "query_exemplars"
				dflt, cap = 100, min(1000, s.maxRows)
			}
		}
	case "series", "labels", "label_values":
		window, serverLimit = true, true
		if p.op == "series" {
			dflt, cap = s.maxRows, s.maxRows
		}
		if p.op == "label_values" {
			if !validName(a["label"], 256, false) {
				return bad("Give a label name of 1 to 256 characters.")
			}
			p.label = str(a["label"])
			path = "label/" + labelSegment(p.label) + "/values"
		}
		m := array(a["match"])
		if (a["match"] != nil && m == nil) || (p.op == "series" && len(m) == 0) || len(m) > 20 {
			return bad("Give 1 to 20 selectors in match.")
		}
		for _, v := range m {
			if !validName(v, 2048, true) {
				return bad("Invalid series selector.")
			}
			q.add("match[]", str(v))
		}
	case "metadata":
		if a["metric"] != nil {
			if !validName(a["metric"], 256, false) {
				return bad("Invalid metric name.")
			}
			q.add("metric", str(a["metric"]))
		}
		serverLimit = true
	case "targets", "alerts":
		states := []string{"active", "dropped", "any"}
		if p.op == "alerts" {
			states = []string{"any", "pending", "firing"}
		}
		p.state = text(a, "state")
		if p.state == "" {
			p.state = states[0]
		}
		if !slices.Contains(states, p.state) {
			return bad("Invalid state.")
		}
		if p.op == "targets" {
			q.add("state", p.state)
			if a["scrapePool"] != nil {
				if !validName(a["scrapePool"], 256, false) {
					return bad("Invalid scrape pool.")
				}
				q.add("scrapePool", str(a["scrapePool"]))
			}
		}
	case "rules":
		if t := text(a, "type"); t != "" {
			if t != "alert" && t != "record" {
				return bad("type is alert or record.")
			}
			q.add("type", t)
		}
		for _, k := range []string{"names", "groups"} {
			list := array(a[k])
			if a[k] != nil && (list == nil || len(list) > 50) {
				return bad("Give at most 50 rule names or groups.")
			}
			for _, v := range list {
				if !validName(v, 256, false) {
					return bad("Invalid rule name or group.")
				}
				q.add("rule_"+strings.TrimSuffix(k, "s")+"[]", str(v))
			}
		}
		q.add("exclude_alerts", "true")
	case "status":
		p.state = text(a, "section")
		if p.state == "" {
			p.state = "build"
		}
		if p.state != "build" && p.state != "runtime" {
			return bad("section is build or runtime.")
		}
		path = "status/" + p.state + "info"
		p.rows = 100
	case "tsdb_status":
		if s.tenant != "" {
			return p, denied(policy, "tenant-scope", "TSDB status describes the whole server and cannot be isolated to a tenant.", "")
		}
		path = "status/tsdb"
		dflt, cap = 10, 100
		serverLimit = true
	default:
		return p, denied(policy, "unknown-tool", "Unknown Prometheus tool.", "")
	}
	if window {
		end, ok := instant(text(a, "end"), now, now)
		start, ok2 := instant(text(a, "start"), now, end.Add(-time.Hour))
		if !ok || !ok2 {
			return p, denied(policy, "time", "Invalid start or end.", "Use ISO-8601 with an offset, -1h or now.")
		}
		span := end.UnixMilli() - start.UnixMilli()
		if span <= 0 {
			return p, denied(policy, "range", "start must be before end.", "")
		}
		if p.op == "exemplars" && policy.Limits != nil && policy.Limits.MaxRangeMs > 0 && span > policy.Limits.MaxRangeMs {
			return p, denied(policy, "range", "The exemplar window exceeds the current policy's range.", "Shorten start and end.")
		}
		p.start, p.end = start, end
		a["start"], a["end"] = iso(start), iso(end)
		q.add("start", iso(start))
		q.add("end", iso(end))
		if p.op == "query_range" {
			p.step = stepSize(span, s.maxPoints)
			if step := text(a, "step"); step != "" {
				p.step = millis(step)
			}
			if p.step == 0 {
				return bad("Give a positive step such as 30s, 5m, 1h or a number of seconds.")
			}
			if span/p.step+1 > int64(s.maxPoints) {
				return p, denied(policy, "too-many-points", fmt.Sprintf("The query exceeds the limit of %d points per series.", s.maxPoints), "Increase step or shorten the range.")
			}
			v := strings.TrimRight(strings.TrimRight(fmt.Sprintf("%d.%03d", p.step/1000, p.step%1000), "0"), ".")
			a["step"] = v
			q.add("step", v)
		}
	}
	if p.rows == 0 {
		n, ok := rowLimit(a, dflt, cap)
		if !ok {
			return bad("limit is a whole number of at least 1.")
		}
		p.rows = n
	}
	if serverLimit {
		q.add("limit", strconv.Itoa(p.rows+1))
	}
	if p.op == "metadata" {
		q.add("limit_per_metric", "5")
	}
	p.path = "/api/v1/" + path + q.query()
	return p, gpp.Classification{}
}

func previewProm(x gpp.DescribeActionParams) gpp.ActionPreview {
	p, d := planProm(x.Connection, x.Call, gpp.PolicyView{}, time.Now())
	if d.Kind != "" {
		return invalidPreview(x)
	}
	summary := x.Call.Tool + " on " + x.Connection.Name
	var fields []gpp.ActionField
	add := func(k, v string) { fields = append(fields, gpp.ActionField{Label: k, Value: v}) }
	if p.query != "" {
		add("Query", shorten(p.query, 4000))
		summary += ": " + p.query
	}
	if !p.at.IsZero() {
		add("Time", iso(p.at))
	}
	if !p.start.IsZero() {
		add("Range", iso(p.start)+" → "+iso(p.end))
	}
	if p.step != 0 {
		add("Step", human(p.step))
	}
	if p.label != "" {
		add("Label", p.label)
	}
	if p.evaluates {
		add("Server timeout", "What is left of the call when it runs, sent as timeout")
	}
	return gpp.ActionPreview{Kind: "HTTP", Language: "http", Text: "GET " + p.base + p.path + p.headers(), Target: x.Connection.Name + " · " + p.target, Summary: shorten(strings.ReplaceAll(summary, "\n", " "), 120), Fields: fields, Impact: []gpp.ActionField{{Label: "Reads", Value: "Metrics and their metadata, no change"}}, AuditFacets: map[string]string{"tool": x.Call.Tool}, Payload: encode(obj{"arguments": p.args})}
}

func executeProm(ctx context.Context, s worker.Session, x gpp.ExecuteParams) (gpp.ToolResult, error) {
	p, d := planProm(x.Connection, gpp.ToolCall{Tool: x.Tool, Arguments: argsFor(x)}, gpp.PolicyView{Limits: &x.Limits}, time.Now())
	if d.Kind != "" {
		return gpp.ToolResult{}, worker.PublicError(strings.TrimSpace(d.Reason + " " + d.Hint))
	}
	a, err := (client{p.settings, s}).fetch(ctx, "GET", p.path, nil, p.evaluates)
	if err != nil {
		return gpp.ToolResult{}, worker.PublicError(err.Error())
	}
	if !a.ok() {
		return gpp.ToolResult{}, worker.PublicError(a.failure().Error())
	}
	shape := limits(x.Limits, p.rows, p.maxBytes)
	tree, err := readJSON(a, shape.rows, p.evaluates)
	if err != nil {
		return gpp.ToolResult{}, worker.PublicError(err.Error())
	}
	m := object(tree.root)
	if str(m["status"]) == "error" {
		return gpp.ToolResult{}, worker.PublicError("The server refused this request. " + cell(m["error"], 400))
	}
	data, ok := m["data"]
	if !ok || str(m["status"]) != "success" {
		return gpp.ToolResult{}, worker.PublicError("The server did not return Prometheus JSON. Check the server URL.")
	}
	shape.cut = tree.cut || p.evaluates && tree.dropped
	shape.warnings = messages(m["warnings"])
	if p.evaluates {
		return queryResult(p, shape, object(data), messages(m["infos"]))
	}
	return listProm(p, shape, data, tree.dropped)
}
