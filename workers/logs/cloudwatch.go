package logs

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/awsauth"
)

const logPolicy = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["logs:DescribeLogGroups","logs:FilterLogEvents","logs:StartQuery","logs:GetQueryResults","logs:StopQuery","logs:GetLogGroupFields"],"Resource":"*"},{"Effect":"Deny","Action":["logs:Unmask"],"Resource":"*"}]}`

var logGroup = regexp.MustCompile(`^(?:[.\-_/#A-Za-z0-9]{1,512}|arn:aws[a-z-]*:logs:[a-z0-9-]+:\d{12}:log-group:[.\-_/#A-Za-z0-9]+(:\*)?)$`)
var quotaCharacter = regexp.MustCompile(`[^a-z0-9:._/-]`)
var cwCommand = regexp.MustCompile(`(?i)(^|[|(\[])[\s\pZ]*(source|lookup)($|[^\w@.$])`)
var cwUnmask = regexp.MustCompile(`(?i)(^|[^\w@.$])unmask($|[^\w@.$])`)
var cwComment = regexp.MustCompile(`#[^\r\n]*`)
var projection = regexp.MustCompile(`(?i)(^|\|)\s*(fields|display|stats)\b`)
var ordered = regexp.MustCompile(`(?i)(^|\|)\s*(sort|stats)\b`)
var cwStats = regexp.MustCompile(`(?i)(^|\|)\s*stats\b`)

type cloudWatch struct {
	spec         awsauth.Spec
	keys         aws.Credentials
	insights     bool
	label, quota string
}

func watchSettings(cfg gpp.ConnectionConfig) (config, error) {
	s, e := cloudSettings("cloudwatch", cfg)
	if e != nil {
		return s, e
	}
	m := s.settings
	s.sources = texts(m["logGroups"])
	if len(s.sources) < 1 || len(s.sources) > 50 {
		return s, worker.PublicError("Choose 1 to 50 log groups.")
	}
	for _, g := range s.sources {
		if !logGroup.MatchString(g) {
			return s, worker.PublicError("Invalid CloudWatch group name or ARN.")
		}
	}
	s.host = field(m, "region")
	api := getOr(m, "searchApi", "insights")
	if api != "filter" && api != "insights" {
		return s, worker.PublicError("Choose Insights or filter mode.")
	}
	v, e := awsauth.Parse(raw(m["credentials"]), "/credentials", s.host)
	if e != nil {
		return s, e
	}
	account := "key-" + v.AccessKeyID
	if v.Source == "profile" {
		account = "profile-" + v.Profile
	}
	for _, g := range append([]string{v.RoleARN}, s.sources...) {
		if parts := strings.Split(g, ":"); len(parts) > 4 && parts[0] == "arn" {
			account = parts[4]
			break
		}
	}
	quota := quotaCharacter.ReplaceAllString(strings.ToLower("aws:"+account+":"+s.host+":"), "-")
	s.noSearchCursor = api == "insights"
	s.cloud = &cloudWatch{spec: v, insights: s.noSearchCursor, label: cfg.Name, quota: quota}
	return s, nil
}

func invisible(c rune) bool {
	return unicode.IsOneOf([]*unicode.RangeTable{unicode.C, unicode.Mn, unicode.Me}, c) || !unicode.IsGraphic(c) || c == 0x115f || c == 0x1160 || c == 0x3164 || c == 0xffa0
}
func visible(q string) string {
	return strings.Map(func(c rune) rune {
		if c != '\n' && c != '\r' && c != '\t' && invisible(c) {
			return -1
		}
		return c
	}, q)
}
func outsideCW(q string) string {
	for _, text := range []string{q, visible(q), strings.Map(func(c rune) rune {
		if invisible(c) {
			return ' '
		}
		return c
	}, q)} {
		if cwUnmask.MatchString(text) {
			return "cw_unmask"
		}
		for _, v := range []string{text, cwComment.ReplaceAllString(text, " ")} {
			if m := cwCommand.FindStringSubmatch(v); m != nil {
				if strings.EqualFold(m[2], "source") {
					return "cw_source_command"
				}
				return "cw_lookup"
			}
		}
	}
	return ""
}
func insightsQuery(q string) string {
	q = strings.TrimSpace(q)
	const fields = "fields @timestamp, @message, @logStream, @log"
	if q == "" {
		return fields + " | sort @timestamp desc"
	}
	if !projection.MatchString(q) {
		q = fields + " | " + q
	}
	if !ordered.MatchString(q) {
		q += " | sort @timestamp desc"
	}
	return q
}
func countQuery(name string, n int) (string, string) {
	col := "events"
	if strings.EqualFold(name, col) {
		col = "event_count"
	}
	f := "\x60" + name + "\x60"
	return fmt.Sprintf("filter ispresent(%s)\n| stats count(*) as %s by %s\n| sort %s desc\n| limit %d", f, col, f, col, n), col
}
func (c *cloudWatch) validate(p *plan) (string, string) {
	switch {
	case p.discovery():
		p.cloudAction = "List the configured log groups"
		if p.source != "" {
			p.cloudAction = "GetLogGroupFields for the latest 15 minutes"
		}
		if p.values() {
			q, _ := countQuery(p.field, 1)
			if length(p.field) > 512 || strings.ContainsRune(p.field, 96) || strings.IndexFunc(p.field, invisible) >= 0 || outsideCW(q) != "" {
				return "discovery_name", "Invalid Logs Insights field name."
			}
			p.cloudAction = "Logs Insights values of " + p.field + " (AWS bills scanned data)"
			if !c.insights {
				p.cloudAction = "Field counts are not supported in filter mode."
			}
		}
	case c.insights && p.op == "logs_patterns":
		if strings.TrimSpace(p.query) != "" {
			return "query", "Leave the query empty for Insights patterns."
		}
	case c.insights && p.op == "logs_search":
		if rule := outsideCW(p.query); rule != "" {
			return rule, "SOURCE, lookup and unmask are outside the configured read scope."
		}
		effective := insightsQuery(p.query)
		if length(effective) > 10000 {
			return "query_too_long", "The effective Logs Insights query exceeds 10000 characters."
		}
		p.cloudAction = "Logs Insights (AWS bills scanned data): " + effective
	default:
		if length(p.query) > 1024 {
			return "query_too_long", "Filter patterns are limited to 1024 characters."
		}
		p.cloudAction = "FilterLogEvents on " + p.selected()[0]
	}
	return "", ""
}
func (c *cloudWatch) credentials(ctx context.Context, s worker.Session) error {
	if c.keys.HasKeys() {
		return nil
	}
	k, e := c.spec.Resolve(ctx, s, c.label, logPolicy)
	if e == nil {
		c.keys = k
	}
	return e
}
func (c *cloudWatch) allowed(ctx context.Context, s worker.Session, api string, rate int) bool {
	if s.Acquire == nil {
		return false
	}
	ok, e := s.Acquire(ctx, c.quota+strings.ToLower(api), rate)
	return e == nil && ok
}

const cwQuota = worker.PublicError("CloudWatch request quota exhausted. Try again in a few seconds.")

func (c *cloudWatch) call(ctx context.Context, s worker.Session, op string, body obj) (obj, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if e := c.credentials(ctx, s); e != nil {
		return nil, e
	}
	data := raw(body)
	req, e := http.NewRequestWithContext(ctx, "POST", "https://"+c.spec.Endpoint("logs")+"/", bytes.NewReader(data))
	if e != nil {
		return nil, worker.PublicError("Invalid CloudWatch region.")
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "Logs_20140328."+op)
	if e := c.spec.SignWith(ctx, s, c.keys, req, data, "logs"); e != nil {
		return nil, e
	}
	return cloudResponse(s, req)
}
func groupName(g string) string {
	if _, name, ok := strings.Cut(g, ":log-group:"); ok {
		return strings.TrimSuffix(name, ":*")
	}
	return g
}
func groupParam(g string) obj {
	if strings.HasPrefix(g, "arn:") {
		return obj{"logGroupIdentifier": strings.TrimSuffix(g, ":*")}
	}
	return obj{"logGroupName": g}
}
func groupParams(groups []string) obj {
	ids := make([]string, len(groups))
	key := "logGroupNames"
	for i, g := range groups {
		if strings.HasPrefix(g, "arn:") {
			key = "logGroupIdentifiers"
		}
		ids[i] = strings.TrimSuffix(g, ":*")
	}
	return obj{key: ids}
}

func ceilMillis(ns int64) int64 {
	t := time.Unix(0, ns)
	ms := t.UnixMilli()
	if t.Nanosecond()%1000000 != 0 {
		ms++
	}
	return ms
}
func (c *cloudWatch) fetch(ctx context.Context, p plan, s worker.Session, l gpp.Limits, w pageWindow, stats obj) (batch, error) {
	if c.insights && p.op == "logs_search" {
		return c.search(ctx, p, s, l, w, stats)
	}
	var out batch
	group := p.selected()[0]
	next := w.continuation
	for page := 0; page < 3; page++ {
		if !c.allowed(ctx, s, "FilterLogEvents", 120) {
			if page == 0 {
				return out, cwQuota
			}
			out.partial = "partial"
			break
		}
		body := groupParam(group)
		body["startTime"], body["endTime"] = ceilMillis(w.from), time.Unix(0, w.to).UnixMilli()
		body["limit"], body["startFromHead"], body["unmask"] = max(1, w.want-len(out.entries)), w.forward, false
		if strings.TrimSpace(p.query) != "" {
			body["filterPattern"] = p.query
		}
		if next != "" {
			body["nextToken"] = next
		}
		r, e := c.call(ctx, s, "FilterLogEvents", body)
		if e != nil {
			return out, e
		}
		stats["requests"] = stats["requests"].(int) + 1
		for _, v := range array(r["events"]) {
			x := object(v)
			ns := time.UnixMilli(int64(intArg(x["timestamp"], 0))).UnixNano()
			if ns < w.from || ns > w.to {
				continue
			}
			stream, msg := str(x["logStreamName"]), str(x["message"])
			labels := obj{"log": group}
			if stream != "" {
				labels["logStream"] = stream
			}
			id := getOr(x, "eventId", hashID(strconv.FormatInt(ns, 10), stream, msg))
			out.entries = append(out.entries, makeEntry(ns, id, msg, watchSeverity(msg), labels, nil, max(256, l.MaxCellChars)))
			if len(out.entries) >= w.want {
				break
			}
		}
		token := field(r, "nextToken")
		if token == next {
			token = ""
		}
		next = token
		if next == "" || len(out.entries) >= w.want {
			break
		}
		if d, ok := ctx.Deadline(); ok && time.Until(d) < time.Second {
			out.partial = "timeout"
			break
		}
	}
	sortEntries(out.entries, w.forward)
	out.continuation = next
	out.more = next != "" || len(out.entries) >= w.want
	return out, nil
}
func watchSeverity(msg string) string {
	if strings.HasPrefix(strings.TrimSpace(msg), "{") && len(msg) < 65536 {
		m := object(decode([]byte(msg)))
		for _, k := range []string{"level", "severity", "log.level", "levelname", "lvl"} {
			if v := str(m[k]); v != "" {
				return level(v)
			}
		}
	}
	return severity("", msg)
}
func (c *cloudWatch) start(ctx context.Context, s worker.Session, groups []string, q string, w pageWindow) (string, error) {
	if !c.allowed(ctx, s, "StartQuery", 300) {
		return "", cwQuota
	}
	body := groupParams(groups)
	end := time.Unix(0, w.to)
	body["startTime"], body["endTime"] = time.Unix(0, w.from).Unix(), end.Unix()
	if end.Nanosecond() != 0 {
		body["endTime"] = end.Unix() + 1
	}
	body["queryLanguage"], body["queryString"], body["limit"] = "CWLI", q, min(10000, w.want)
	result, e := c.call(ctx, s, "StartQuery", body)
	if e != nil {
		return "", e
	}
	if id := field(result, "queryId"); id != "" {
		return id, nil
	}
	return "", worker.PublicError("CloudWatch did not return a query identifier.")
}
func (c *cloudWatch) stop(ctx context.Context, s worker.Session, id string) {
	stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	_, _ = c.call(stop, s, "StopQuery", obj{"queryId": id})
}
func (c *cloudWatch) run(ctx context.Context, s worker.Session, groups []string, q string, w pageWindow, stats obj) ([]any, string, error) {
	id, e := c.start(ctx, s, groups, q, w)
	if e != nil {
		return nil, "", e
	}
	requests := 1
	running := true
	defer func() {
		if running {
			c.stop(ctx, s, id)
			requests++
		}
		stats["requests"] = requests
	}()
	var r obj
	for delay := 250 * time.Millisecond; ; delay = min(time.Second, delay*2) {
		if d, ok := ctx.Deadline(); ok && time.Until(d) < delay+300*time.Millisecond {
			break
		}
		select {
		case <-ctx.Done():
			return nil, "", worker.PublicError("CloudWatch query cancelled.")
		case <-time.After(delay):
		}
		if !c.allowed(ctx, s, "GetQueryResults", 300) {
			break
		}
		r, e = c.call(ctx, s, "GetQueryResults", obj{"queryId": id})
		requests++
		if e != nil {
			return nil, "", e
		}
		switch r["status"] {
		case "Running", "Scheduled":
			continue
		case "Complete":
			running = false
		case "Failed", "Timeout", "Cancelled":
			running = false
			return nil, "", worker.PublicError("Logs Insights could not finish this query.")
		default:
			return nil, "", worker.PublicError("Unexpected Logs Insights status.")
		}
		break
	}
	info := object(r["statistics"])
	for _, k := range []string{"bytesScanned", "recordsScanned"} {
		if v, e := strconv.ParseFloat(str(info[k]), 64); e == nil && v >= 0 {
			stats[k] = int64(math.Round(v))
		}
	}
	partial := ""
	if running {
		partial = "partial"
	}
	return array(r["results"]), partial, nil
}
func cwTime(v string) int64 {
	if ms, e := strconv.ParseInt(v, 10, 64); e == nil {
		return time.UnixMilli(ms).UnixNano()
	}
	for _, layout := range []string{"2006-01-02 15:04:05", time.RFC3339Nano} {
		if t, e := time.Parse(layout, v); e == nil {
			return t.UnixNano()
		}
	}
	return 0
}
func cwRow(row any) obj {
	m := obj{}
	for _, v := range array(row) {
		x := object(v)
		if k := str(x["field"]); k != "" && x["value"] != nil {
			m[k] = str(x["value"])
		}
	}
	return m
}
func (c *cloudWatch) search(ctx context.Context, p plan, s worker.Session, l gpp.Limits, w pageWindow, stats obj) (batch, error) {
	q := insightsQuery(p.query)
	rows, partial, e := c.run(ctx, s, p.selected(), q, w, stats)
	if e != nil {
		return batch{}, e
	}
	entries := make([]obj, 0, len(rows))
	cols := []string{}
	aggregated := cwStats.MatchString(q)
	for _, row := range rows {
		x := cwRow(row)
		entries = append(entries, x)
		if x["@timestamp"] == nil {
			aggregated = true
		}
		for _, v := range array(row) {
			k := str(object(v)["field"])
			if k != "" && k != "@ptr" && !slices.Contains(cols, k) {
				cols = append(cols, k)
			}
		}
	}
	out := batch{partial: partial}
	if aggregated {
		data := [][]any{}
		for _, x := range entries {
			row := make([]any, len(cols))
			for i, k := range cols {
				row[i] = x[k]
			}
			data = append(data, row)
		}
		out.aggregate = obj{"columns": cols, "rows": data}
		if len(raw(out.aggregate)) > budget(l) {
			return batch{}, worker.PublicError("The aggregate exceeds the response limit. Narrow the query.")
		}
		return out, nil
	}
	for _, x := range entries {
		ns := cwTime(str(x["@timestamp"]))
		if ns < w.from || ns > w.to {
			continue
		}
		msg := str(x["@message"])
		labels := obj{}
		var labelNames []string
		for _, name := range []string{"logStream", "log"} {
			if v := x["@"+name]; v != nil {
				labels[name] = v
				labelNames = append(labelNames, name+"="+str(v))
			}
		}
		id := getOr(x, "@ptr", hashID(strconv.FormatInt(ns, 10), "{"+strings.Join(labelNames, ", ")+"}", msg))
		for _, k := range []string{"@timestamp", "@message", "@logStream", "@log", "@ptr"} {
			delete(x, k)
		}
		out.entries = append(out.entries, makeEntry(ns, id, msg, watchSeverity(msg), labels, x, max(256, l.MaxCellChars)))
	}
	out.more = len(rows) >= w.want
	sortEntries(out.entries, false)
	return out, nil
}
