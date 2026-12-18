package logs

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/awsauth"
)

func watchDriver() worker.Driver {
	d := cloud("cloudwatch", watchSettings)
	d.Test = testWatch
	d.Suggest = suggestWatch
	d.Describe = describeWatch
	d.Health = func(ctx context.Context, s worker.Session, x gpp.TestParams) gpp.HealthResult {
		start := time.Now()
		cfg, e := watchSettings(x.Connection)
		if e == nil {
			_, e = cfg.cloud.(*cloudWatch).call(ctx, s, "DescribeLogGroups", obj{"logGroupNamePrefix": groupName(cfg.sources[0]), "limit": 1})
		}
		return health(start, e)
	}
	return d
}

func (c *cloudWatch) patterns(ctx context.Context, p plan, s worker.Session, l gpp.Limits) (gpp.ToolResult, error) {
	if !c.insights {
		return p.sample(ctx, s, l)
	}
	w := pageWindow{from: p.from.UnixNano(), to: p.to.UnixNano(), want: min(100, p.limit, l.MaxRows) + 1}
	q := fmt.Sprintf("filter toMillis(@timestamp) >= %d and toMillis(@timestamp) <= %d | pattern @message", ceilMillis(w.from), p.to.UnixMilli())
	rows, partial, e := c.run(ctx, s, p.selected(), q, w, obj{})
	if e != nil {
		return gpp.ToolResult{}, e
	}
	var list []pattern
	for _, row := range rows {
		m := cwRow(row)
		n, e := strconv.ParseInt(str(m["@sampleCount"]), 10, 64)
		if e != nil || n < 0 || m["@pattern"] == nil {
			return gpp.ToolResult{}, worker.PublicError("Invalid template or count in Logs Insights results.")
		}
		list = append(list, pattern{str(m["@pattern"]), n})
	}
	return p.patternResult(l, list, "insights-pattern", 0, partial), nil
}
func (c *cloudWatch) discover(ctx context.Context, p plan, s worker.Session, l gpp.Limits) (gpp.ToolResult, error) {
	items := []obj{}
	requests := 0
	switch {
	case p.values():
		if !c.insights {
			return p.unsupported("values need a Logs Insights query, and this connection searches with filter patterns (its search API setting), which may be because Insights isn't allowed or wanted. Ask the person to switch the connection to Logs Insights, or read the field in search results."), nil
		}
		w := pageWindow{from: p.from.UnixNano(), to: p.to.UnixNano(), want: p.limit + 1}
		q, col := countQuery(p.field, w.want)
		p.extraStats = obj{}
		rows, partial, e := c.run(ctx, s, p.selected(), q, w, p.extraStats)
		if e != nil {
			return gpp.ToolResult{}, e
		}
		requests = p.extraStats["requests"].(int)
		p.partial = partial
		for _, row := range rows {
			var value, events any
			for _, v := range array(row) {
				m := object(v)
				switch m["field"] {
				case nil, "@ptr":
				case col:
					events = m["value"]
				default:
					value = str(m["value"])
				}
			}
			if value != nil && events != nil {
				item := obj{"value": value}
				if n, e := strconv.ParseInt(strings.TrimSpace(str(events)), 10, 64); e == nil {
					item["count"] = n
				}
				items = append(items, item)
			}
		}
		scanned := "."
		if n, ok := p.extraStats["bytesScanned"].(int64); ok {
			scanned = fmt.Sprintf(": %d bytes scanned.", n)
		}
		p.notes = append(p.notes, "A Logs Insights query, which AWS bills by the data it scans"+scanned)
	case p.source == "":
		for _, g := range p.sources {
			items = append(items, obj{"name": g, "kind": "logGroup"})
		}
		p.notes = append(p.notes, "Pass a log group as source for its fields.")
	default:
		if !c.allowed(ctx, s, "GetLogGroupFields", 60) {
			return gpp.ToolResult{}, cwQuota
		}
		r, e := c.call(ctx, s, "GetLogGroupFields", groupParam(p.source))
		if e != nil {
			return gpp.ToolResult{}, e
		}
		requests = 1
		for _, v := range array(r["logGroupFields"]) {
			x := object(v)
			if x["name"] == nil {
				continue
			}
			item := obj{"name": str(x["name"]), "kind": "field"}
			if x["percent"] != nil {
				item["percent"] = x["percent"]
			}
			items = append(items, item)
		}
		slices.SortFunc(items, func(a, b obj) int {
			return cmp.Or(cmp.Compare(intArg(b["percent"], 0), intArg(a["percent"], 0)), cmp.Compare(str(a["name"]), str(b["name"])))
		})
		p.notes = append(p.notes, "CloudWatch Logs reports the fields of the log group's last 15 minutes of events; percent is the share of those events that have the field. In Logs Insights, quote a field with characters other than letters, digits, @, . and _ in backticks.")
	}
	return p.discoveryResult(ctx, client{p.config, s}, l, items, p.values(), false, requests)
}

func (c *cloudWatch) group(ctx context.Context, s worker.Session, g string) (obj, error) {
	name := groupName(g)
	r, e := c.call(ctx, s, "DescribeLogGroups", obj{"logGroupNamePrefix": name, "limit": 50})
	if e != nil {
		return nil, e
	}
	for _, v := range array(r["logGroups"]) {
		if x := object(v); x["logGroupName"] == name {
			out := obj{"name": name}
			for k, key := range map[string]string{"retentionInDays": "retentionInDays", "storedBytes": "storedBytes", "logGroupClass": "class"} {
				if x[k] != nil {
					out[key] = x[k]
				}
			}
			return out, nil
		}
	}
	return nil, nil
}
func describeWatch(ctx context.Context, s worker.Session, x gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
	cfg, e := watchSettings(x.Connection)
	if e != nil {
		return gpp.DescribeConnectionResult{}, e
	}
	c := cfg.cloud.(*cloudWatch)
	out := obj{"backend": "cloudwatch", "title": "AWS CloudWatch", "region": cfg.host, "logGroups": cfg.sources, "searchApi": "filter", "language": "filter patterns", "example": "ERROR", "examples": []string{"ERROR", `{ $.level = "error" }`}, "discovery": "cloudwatch_logs_fields lists groups and their fields. cloudwatch_logs_field_values counts values using Insights.", "tailWaitsUpToSeconds": min(8, max(0, x.Limits.ToolTimeoutMs/1000-2))}
	if c.insights {
		out["searchApi"] = "insights"
		out["language"] = "Logs Insights query language"
		out["example"] = "filter @message like /ERROR/ | fields @timestamp, @message"
		out["examples"] = []string{"filter @message like /ERROR/", "stats count(*) by bin(5m)"}
	}
	if x.Object != "" {
		if !slices.Contains(cfg.sources, x.Object) {
			return gpp.DescribeConnectionResult{}, worker.PublicError("Choose one configured log group.")
		}
		details, e := c.group(ctx, s, x.Object)
		if e != nil {
			return gpp.DescribeConnectionResult{}, e
		}
		if details != nil {
			out["logGroup"] = details
		}
	}
	return gpp.DescribeConnectionResult{Value: raw(out)}, nil
}
func (c *cloudWatch) identity(ctx context.Context, s worker.Session) (string, error) {
	if e := c.credentials(ctx, s); e != nil {
		return "", e
	}
	arn, _, e := c.spec.CallerIdentity(ctx, s, c.keys)
	return arn, e
}
func testWatch(ctx context.Context, s worker.Session, x gpp.TestParams) gpp.TestResult {
	var out gpp.TestResult
	cfg, e := watchSettings(x.Connection)
	if e != nil {
		return testFailure(out, "config", e)
	}
	c := cfg.cloud.(*cloudWatch)
	start := time.Now()
	arn, e := c.identity(ctx, s)
	addCheck(&out, start, "identity", arn, e)
	if e != nil {
		return testFailure(out, "logs.authentication", e)
	}
	for _, group := range cfg.sources {
		start = time.Now()
		details, e := c.group(ctx, s, group)
		if e == nil && details == nil {
			e = worker.PublicError("Configured log group not found in this region.")
		}
		addCheck(&out, start, "log group "+groupName(group), string(raw(details)), e)
		if e != nil {
			return testFailure(out, "logs.resource", e)
		}
	}
	start = time.Now()
	p := plan{config: cfg, source: cfg.sources[0]}
	w := pageWindow{from: start.Add(-time.Hour).UnixNano(), to: start.UnixNano(), want: 1}
	page, e := c.fetch(ctx, p, s, gpp.Limits{}, w, obj{"requests": 0})
	detail := "no events in the last hour"
	if len(page.entries) > 0 {
		detail = "newest event " + stamp(page.entries[0].ns)
	}
	addCheck(&out, start, "read", detail, e)
	if e != nil {
		return testFailure(out, "logs.refused", e)
	}
	out.LatencyMs = time.Since(start).Milliseconds()
	if c.insights {
		start = time.Now()
		w.from = start.Add(-5 * time.Minute).UnixNano()
		id, e := c.start(ctx, s, p.selected(), "fields @timestamp | limit 1", w)
		if e == nil {
			c.stop(ctx, s, id)
		}
		addCheck(&out, start, "insights", "allowed", e)
		if e != nil {
			return testFailure(out, "logs.refused", e)
		}
	}
	if c.spec.RoleARN == "" && c.spec.Source == "accessKey" && cfg.cfg.Env == gpp.EnvProd {
		out.Hints = append(out.Hints, gpp.TestHint{Severity: "WARNING", Code: "logs.long-lived-key", Field: "/credentials/roleArn", Text: "Use AssumeRole for short-lived production credentials."})
	}
	out.OK = true
	out.Identity = arn
	out.ServerVersion = "CloudWatch Logs"
	write := "Unknown"
	if c.spec.RoleARN != "" {
		write = "None in this session (read-only session policy)"
	}
	out.Permissions = &gpp.TestPermissions{Level: "UNKNOWN", Read: "Reads " + strings.Join(cfg.sources, ", "), Write: write}
	out.MetadataUpdate = raw(obj{"serverVersion": out.ServerVersion})
	return out
}
func suggestWatch(ctx context.Context, s worker.Session, x gpp.SuggestParams) gpp.Suggestions {
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	cfg := x.Connection
	m := object(decode(cfg.Config))
	profile := field(object(m["credentials"]), "profile")
	if x.Scope != gpp.SuggestScopeService {
		region := suggestProfiles(ctx, s, &out, "/credentials/profile", profile)
		if region != "" {
			out.Fields["/region"] = offer(region, "~/.aws/config")
		}
		return out
	}
	if m == nil {
		return out
	}
	m["logGroups"] = []string{"setup"}
	cfg.Config = raw(m)
	conf, e := watchSettings(cfg)
	if e != nil {
		out.Notes = []string{e.Error()}
		return out
	}
	c := conf.cloud.(*cloudWatch)
	if c.spec.Source == "profile" {
		if _, _, external := awsauth.Profiles(ctx, s.UserHome, profile); external {
			out.Notes = []string{"The selected profile uses credential_process. Run Test connection to verify it."}
			return out
		}
	}
	arn, e := c.identity(ctx, s)
	if e != nil {
		out.Notes = []string{e.Error()}
		return out
	}
	f := gpp.SuggestedField{Source: "CloudWatch Logs"}
	next := ""
	for page := 0; page < 4; page++ {
		body := obj{"limit": 50}
		if next != "" {
			body["nextToken"] = next
		}
		r, e := c.call(ctx, s, "DescribeLogGroups", body)
		if e != nil {
			out.Notes = append(out.Notes, e.Error())
			break
		}
		for _, v := range array(r["logGroups"]) {
			x := object(v)
			g := field(x, "logGroupName")
			if !logGroup.MatchString(g) || len(f.Options) >= 200 {
				continue
			}
			detail := ""
			if x["retentionInDays"] != nil {
				detail = fmt.Sprintf("kept %d days", intArg(x["retentionInDays"], 0))
			}
			if x["storedBytes"] != nil {
				detail = strings.TrimSpace(detail + fmt.Sprintf(" %d MB", intArg(x["storedBytes"], 0)>>20))
			}
			f.Options = append(f.Options, gpp.SuggestedOption{Value: g, Detail: detail})
		}
		token := field(r, "nextToken")
		if token == "" || token == next {
			f.Complete = true
			break
		}
		next = token
	}
	out.Fields["/logGroups"] = f
	out.Notes = append(out.Notes, fmt.Sprintf("Signed in as %s. Found %d log groups in %s.", arn, len(f.Options), conf.host))
	return out
}
