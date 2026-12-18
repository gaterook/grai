package monitoring

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

const (
	amAlerts      = "alertmanager_alerts"
	amGroups      = "alertmanager_alert_groups"
	amSilences    = "alertmanager_silences"
	amStatus      = "alertmanager_status"
	amCreate      = "alertmanager_create_silence"
	amExpire      = "alertmanager_expire_silence"
	alertPath     = "/api/v2/alerts"
	silencePath   = "/api/v2/silence/"
	silencesPath  = "/api/v2/silences"
	statusPath    = "/api/v2/status"
	receiversPath = "/api/v2/receivers"
)

func alertmanager() worker.Driver {
	return worker.Driver{
		Tools: []string{amAlerts, amGroups, amSilences, amStatus, amCreate, amExpire},
		Classify: func(x gpp.ClassifyParams) gpp.Classification {
			_, c := planAM(x.Connection, x.Call, &x.Policy, time.Now())
			return c
		}, Preview: previewAM, Prepare: prepareAM, Execute: executeAM, Health: healthAM, Test: testAM, Suggest: suggestAM, Describe: describeAM,
	}
}

var uuid = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
var filterPattern = regexp.MustCompile(`^([a-zA-Z_][a-zA-Z0-9_]*)(=~|!~|!=|=)"((?:[^"\\]|\\.)*)"$`)

type matcher struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Regex bool   `json:"isRegex"`
	Equal bool   `json:"isEqual"`
}

func (m matcher) String() string {
	op := "="
	if m.Regex {
		op = "=~"
	}
	if !m.Equal {
		if m.Regex {
			op = "!~"
		} else {
			op = "!="
		}
	}
	return m.Name + op + strconv.Quote(m.Value)
}
func matcherText(ms []matcher) string {
	names := make([]string, len(ms))
	for i, m := range ms {
		names[i] = m.String()
	}
	return strings.Join(names, ", ")
}

func safeText(v any, n int, lines bool) bool {
	t, ok := v.(string)
	return ok && length(t) <= n && !controls(t, lines) && clean(t) == t
}
func only(a obj, allowed ...string) bool {
	for k := range a {
		if !slices.Contains(allowed, k) {
			return false
		}
	}
	return true
}

// Bound the expression after counted repetitions expand, before compiling it.
func regexCost(r *syntax.Regexp) int {
	n := 0
	for _, sub := range r.Sub {
		n += regexCost(sub)
		if n > 10000 {
			return 10001
		}
	}
	switch r.Op {
	case syntax.OpLiteral:
		return len(r.Rune)
	case syntax.OpRepeat:
		if r.Max < 0 {
			return min(n, 10001)*max(1, r.Min) + 1
		}
		return min(n, 10001)*r.Max + r.Max - r.Min
	case syntax.OpAlternate:
		return n + len(r.Sub) - 1
	case syntax.OpConcat:
		return n
	case syntax.OpCapture:
		return n + 2
	default:
		return n + 1
	}
}
func anchored(s string) *regexp.Regexp {
	exp := "^(?:" + s + ")$"
	parsed, e := syntax.Parse(exp, syntax.Perl)
	if e != nil || regexCost(parsed) > 10000 {
		return nil
	}
	re, _ := regexp.Compile(exp)
	return re
}
func parseFilter(v any) (matcher, bool) {
	if !safeText(v, 2308, false) {
		return matcher{}, false
	}
	m := filterPattern.FindStringSubmatch(str(v))
	if m == nil || len(m[1]) > 256 || length(m[3]) > 2048 {
		return matcher{}, false
	}
	value := strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(m[3])
	x := matcher{m[1], value, strings.HasSuffix(m[2], "~"), !strings.HasPrefix(m[2], "!")}
	return x, !x.Regex || anchored(value) != nil
}

type amPlan struct {
	settings
	tool, path, id, state string
	args                  obj
	rows                  int
	matchers              []matcher
	start, end            time.Time
	body                  obj
}

func planAM(cfg gpp.ConnectionConfig, call gpp.ToolCall, policy *gpp.PolicyView, at time.Time) (amPlan, gpp.Classification) {
	s, e := readSettings(cfg, true)
	a := decode(call.Arguments)
	p := amPlan{settings: s, tool: call.Tool, args: a}
	var view gpp.PolicyView
	if policy != nil {
		view = *policy
	}
	bad := func(msg string) (amPlan, gpp.Classification) { return p, denied(view, "bad-argument", msg, "") }
	if e != nil {
		return p, denied(view, "bad-config", e.Error(), "Fix the connection settings.")
	}
	if a == nil {
		return bad("Expected an arguments object.")
	}
	if a["note"] != nil && !safeText(a["note"], 500, true) {
		return bad("note is at most 500 characters without control or invisible characters.")
	}
	var q params
	switch call.Tool {
	case amAlerts, amGroups:
		flags := []string{"active", "silenced", "inhibited"}
		p.path = alertPath + "/groups"
		if call.Tool == amAlerts {
			p.path = alertPath
			flags = append(flags, "unprocessed")
		}
		if !only(a, append(flags, "connection", "filter", "receiver", "limit")...) {
			return bad("Unexpected argument for alert listing.")
		}
		for _, k := range flags {
			if a[k] == nil {
				continue
			}
			b, ok := a[k].(bool)
			if !ok {
				return bad(k + " is true or false.")
			}
			q.add(k, strconv.FormatBool(b))
		}
	case amSilences, amExpire:
		if call.Tool == amExpire {
			if !only(a, "connection", "id", "note") {
				return bad("Only id and note are accepted for expiring a silence.")
			}
		} else if !only(a, "connection", "id", "filter", "state", "limit") {
			return bad("Unexpected argument for silence listing.")
		}
		p.path = silencesPath
		if call.Tool == amExpire || a["id"] != nil {
			p.id = strings.ToLower(str(a["id"]))
			if !uuid.MatchString(p.id) || a["filter"] != nil {
				return bad("Provide a silence UUID without filter.")
			}
			p.path = silencePath + p.id
			if call.Tool == amExpire {
				return p, gpp.Classification{Kind: gpp.ClassificationMutation, Reason: "Expires silence " + p.id, Facts: encode(obj{"alertmanager.action": "silence.expire", "alertmanager.silence": p.id})}
			}
		}
		if a["state"] != nil {
			p.state = str(a["state"])
			if !slices.Contains([]string{"active", "pending", "expired"}, p.state) {
				return bad("state is active, pending or expired.")
			}
		}
	case amStatus:
		if !only(a, "connection") {
			return bad("Status takes no arguments.")
		}
		p.path = statusPath
	case amCreate:
		p.path = silencesPath
		classification := p.parseCreate(cfg, policy, at)
		return p, classification
	default:
		return p, denied(view, "unknown-tool", "Unknown Alertmanager tool.", "")
	}
	if v := a["filter"]; v != nil {
		list := array(v)
		if list == nil || len(list) > 20 {
			return bad("filter is a list of up to 20 matchers.")
		}
		for _, x := range list {
			if _, ok := parseFilter(x); !ok {
				return bad("Expected a label matcher with a quoted value and valid RE2 syntax.")
			}
			q.add("filter", str(x))
		}
	}
	if r := a["receiver"]; r != nil {
		if !safeText(r, 256, false) || r == "" || anchored(str(r)) == nil {
			return bad("receiver must be a valid regular expression of up to 256 characters.")
		}
		q.add("receiver", str(r))
	}
	n, ok := rowLimit(a, 1000, s.maxRows)
	if !ok {
		return bad("limit is a positive integer.")
	}
	p.rows = n
	p.path += q.query()
	return p, gpp.Classification{Kind: gpp.ClassificationRead}
}

// Reject negative-only silences and positive matchers that would also
// suppress alerts with an absent label or an unrelated value.
func (p *amPlan) parseCreate(cfg gpp.ConnectionConfig, policy *gpp.PolicyView, at time.Time) gpp.Classification {
	var view gpp.PolicyView
	if policy != nil {
		view = *policy
	}
	deny := func(code, msg string) gpp.Classification { return denied(view, code, msg, "") }
	bad := func(msg string) gpp.Classification { return deny("bad-argument", msg) }
	broad := func() gpp.Classification {
		return deny("silence-matches-everything", "Use a positive matcher that selects specific label values.")
	}
	a := p.args
	if !only(a, "connection", "matchers", "startsAt", "endsAt", "duration", "comment", "note") {
		return bad("Unexpected argument for creating a silence.")
	}
	ms := array(a["matchers"])
	if len(ms) < 1 || len(ms) > 20 {
		return bad("Give 1 to 20 matchers.")
	}
	positive := false
	for _, raw := range ms {
		m := object(raw)
		if !only(m, "name", "value", "isRegex", "isEqual") || !safeText(m["name"], 256, false) || !classicLabel.MatchString(str(m["name"])) || !safeText(m["value"], 1024, false) {
			return bad("Each matcher needs a valid label name and a value.")
		}
		for _, k := range []string{"isRegex", "isEqual"} {
			if _, ok := m[k].(bool); !ok && m[k] != nil {
				return bad(k + " must be boolean.")
			}
		}
		x := matcher{str(m["name"]), str(m["value"]), m["isRegex"] == true, m["isEqual"] != false}
		if x.Regex {
			re := anchored(x.Value)
			if re == nil {
				return bad("Invalid or overly complex matcher regular expression.")
			}
			if x.Equal {
				for _, sample := range []string{"", "qzjx", "Q9zX", "kv_8T", "x.y/z:w", "two words", "ÆØÅéü", "日本語", "8675309", "!#%&*", "{}[]()", "a-long-value-that-no-alert-carries-0123456789-abcdefghijklmnopqrstuvwxyz"} {
					if re.MatchString(sample) {
						return broad()
					}
				}
			}
		} else if x.Equal && x.Value == "" {
			return broad()
		}
		positive = positive || x.Equal
		p.matchers = append(p.matchers, x)
	}
	if !positive {
		return broad()
	}
	for _, k := range []string{"startsAt", "endsAt", "duration"} {
		if a[k] != nil && !validName(a[k], 64, false) {
			return bad(k + " must be text of at most 64 characters.")
		}
	}
	invalidTime := func() gpp.Classification {
		return deny("time", "Give an ISO-8601 window or a duration with units, at least one minute.")
	}
	if (a["duration"] != nil) == (a["endsAt"] != nil) {
		return invalidTime()
	}
	parse := func(k string) (time.Time, error) {
		v := text(a, k)
		if v == "" || v == "now" {
			return at, nil
		}
		t, e := time.Parse(time.RFC3339Nano, v)
		return t.Truncate(time.Millisecond), e
	}
	var err error
	p.start, err = parse("startsAt")
	if err != nil {
		return invalidTime()
	}
	if a["duration"] != nil {
		d := text(a, "duration")
		ms := millis(d)
		if ms == 0 || seconds.MatchString(d) {
			return invalidTime()
		}
		if ms > 604800000 {
			return deny("silence-too-long", "A silence lasts at most seven days.")
		}
		p.end = p.start.Add(time.Duration(ms) * time.Millisecond)
	} else {
		p.end, err = parse("endsAt")
		if err != nil {
			return invalidTime()
		}
	}
	if !safeText(a["comment"], 1000, true) || text(a, "comment") == "" {
		return bad("Give a comment explaining the silence, up to 1000 characters.")
	}
	span := p.end.Sub(p.start)
	if !p.end.After(at) || span < time.Minute || p.start.After(at.Add(7*24*time.Hour)) {
		return invalidTime()
	}
	if span > 7*24*time.Hour {
		return deny("silence-too-long", "A silence lasts at most seven days.")
	}
	// Only Classify has a policy view. Prepare and Execute revalidate the
	// hard limits and bind an exact approved body to the original window.
	if policy != nil {
		rules := decode(policy.Section)
		hours := integer(rules, "maxSilenceHours", 24, 1, 168)
		if span > time.Duration(hours)*time.Hour {
			return deny("silence-too-long", fmt.Sprintf("The policy allows at most %d h.", hours))
		}
		required := array(rules["requiredMatchers"])
		if rules["requiredMatchers"] != nil && required == nil {
			return deny("bad-policy", "Invalid requiredMatchers policy.")
		}
		for _, v := range required {
			r, ok := parseFilter(v)
			if !ok {
				return deny("bad-policy", "Invalid required matcher in policy.")
			}
			if !slices.Contains(p.matchers, r) {
				return deny("silence-required-matchers", "Every silence must include "+r.String()+".")
			}
		}
	}
	name := cfg.Name
	if strings.TrimSpace(name) == "" {
		name = cfg.ID
	}
	p.body = obj{"matchers": p.matchers, "startsAt": iso(p.start), "endsAt": iso(p.end), "createdBy": "GateRook (" + cell(name, 100) + ")", "comment": str(a["comment"])}
	desc := matcherText(p.matchers)
	return gpp.Classification{Kind: gpp.ClassificationMutation, Reason: "Silences alerts matching " + shorten(desc, 300) + " for " + human(span.Milliseconds()), Facts: encode(obj{"alertmanager.action": "silence.create", "alertmanager.matchers": shorten(desc, 500), "alertmanager.minutes": int64(span / time.Minute)})}
}

func previewAM(x gpp.DescribeActionParams) gpp.ActionPreview {
	p, c := planAM(x.Connection, x.Call, nil, time.Now())
	delete(p.args, "note")
	out := invalidPreview(x)
	out.Text = string(encode(p.args))
	out.Payload = encode(obj{"tool": x.Call.Tool, "arguments": p.args})
	if c.Kind == gpp.ClassificationRead {
		out.Kind = "HTTP"
		out.Language = "http"
		out.Target = x.Connection.Name + " · " + p.target
		out.Text = "GET " + p.base + p.path + p.headers()
		if p.tool == amStatus {
			out.Text += "\n\nGET " + p.base + receiversPath
		}
		out.Impact = []gpp.ActionField{{Label: "Reads", Value: "Alerts, silences or status, no change"}}
	}
	return out
}

func (p amPlan) payload() json.RawMessage {
	method := "DELETE"
	if p.tool == amCreate {
		method = "POST"
	}
	m := obj{"tool": p.tool, "method": method, "url": p.base + p.path}
	if p.body != nil {
		m["body"] = p.body
	}
	return encode(m)
}
func executeAM(ctx context.Context, s worker.Session, x gpp.ExecuteParams) (gpp.ToolResult, error) {
	at := time.Now()
	change := x.Tool == amCreate || x.Tool == amExpire
	state := decode(x.PreparedState)
	if change && !x.Approved {
		return gpp.ToolResult{}, worker.PublicError("A person must approve the exact request before changing silences.")
	}
	if x.Tool == amCreate {
		var e error
		at, e = time.Parse(time.RFC3339Nano, str(state["at"]))
		if e != nil {
			return gpp.ToolResult{}, worker.PublicError("Missing silence preparation time. Request a new approval.")
		}
	}
	p, c := planAM(x.Connection, gpp.ToolCall{Tool: x.Tool, Arguments: x.Arguments}, nil, at)
	if c.Kind == gpp.ClassificationDeny {
		return gpp.ToolResult{}, worker.PublicError(c.Reason)
	}
	if change || x.Approved && len(x.ApprovedPayload) > 0 {
		payload := p.payload()
		if !change {
			payload = encode(obj{"tool": p.tool, "arguments": p.args})
		}
		if !reflect.DeepEqual(decode(payload), decode(x.ApprovedPayload)) {
			return gpp.ToolResult{}, worker.PublicError("The request differs from the approval. Nothing was executed.")
		}
	}
	cl := client{p.settings, s}
	if change {
		return changeSilence(ctx, cl, p, state, x)
	}
	return readAM(ctx, cl, p, limits(x.Limits, p.rows, p.maxBytes))
}
