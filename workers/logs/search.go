package logs

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

var indexExpression = regexp.MustCompile(`^[a-zA-Z0-9.*_,:-]+$`)
var searchField = regexp.MustCompile(`^[@A-Za-z0-9_][@A-Za-z0-9_.:/-]{0,511}$`)

func (s config) title() string {
	if s.service == "elasticsearch" {
		return "Elasticsearch"
	}
	return "OpenSearch"
}
func (p plan) target() string {
	if p.source != "" {
		return p.source
	}
	if len(p.search.indices) > 0 {
		return strings.Join(p.search.indices, ",")
	}
	return "*"
}
func (p plan) timestampField() string {
	if p.search.timestamp != "" {
		return p.search.timestamp
	}
	return "@timestamp"
}
func searchConfig(service string, cfg gpp.ConnectionConfig) (config, error) {
	if cfg.Type == "logs" && service == "opensearch" {
		return legacySearch(cfg)
	}
	s, e := settings(service, cfg)
	if e != nil {
		return s, e
	}
	if api, ok := s.settings["apiAccess"]; ok && api != "full" {
		return s, worker.PublicError("This connector requires full REST API access.")
	}
	return s, nil
}
func search(service string) worker.Driver {
	tools := []string{service + "_indices", service + "_query", service + "_request", service + "_fields", service + "_field_values"}
	return worker.Driver{
		Tools: tools, Supports: supports(service, tools), Masked: true,
		DiscoverProjects: noProjects,
		Classify: func(x gpp.ClassifyParams) gpp.Classification {
			s, e := searchConfig(service, x.Connection)
			if e != nil {
				return deny(x.Policy, "config_invalid", e.Error())
			}
			if !slices.Contains(tools, x.Call.Tool) {
				return deny(x.Policy, "unsupported_tool", "Unknown REST tool.")
			}
			if isDiscovery(s, x.Call.Tool) {
				_, c := fieldPlan(s, x.Call, x.Policy)
				return c
			}
			r, e := restPlan(s, x.Call, x.Policy.Limits)
			if e != nil {
				return deny(x.Policy, service+"_api", e.Error())
			}
			if x.Call.Tool == service+"_request" {
				return gpp.Classification{Kind: gpp.ClassificationMutation, Reason: s.title() + " REST request: " + r.method + " " + r.path}
			}
			return gpp.Classification{Kind: gpp.ClassificationRead}
		},
		Preview: func(x gpp.DescribeActionParams) gpp.ActionPreview {
			s, e := searchConfig(service, x.Connection)
			if e != nil {
				return invalidPreview(x)
			}
			if isDiscovery(s, x.Call.Tool) {
				p, c := fieldPlan(s, x.Call, gpp.PolicyView{})
				if c.Kind != gpp.ClassificationRead {
					return invalidPreview(x)
				}
				return p.preview(x.Call.Tool)
			}
			r, e := restPlan(s, x.Call, nil)
			if e != nil {
				return invalidPreview(x)
			}
			return r.preview()
		},
		Execute: func(ctx context.Context, session worker.Session, x gpp.ExecuteParams) (gpp.ToolResult, error) {
			s, e := searchConfig(service, x.Connection)
			if e != nil {
				return gpp.ToolResult{}, e
			}
			call := gpp.ToolCall{Tool: x.Tool, Arguments: x.Arguments}
			if isDiscovery(s, x.Tool) {
				if x.Approved {
					payload := object(decode(x.ApprovedPayload))
					if payload["tool"] != "logs"+strings.TrimPrefix(x.Tool, service) {
						return gpp.ToolResult{}, worker.PublicError("The approved field request belongs to another tool.")
					}
					call.Arguments = raw(payload["arguments"])
				}
				p, c := fieldPlan(s, call, gpp.PolicyView{Limits: &x.Limits})
				if c.Kind != gpp.ClassificationRead {
					return gpp.ToolResult{}, worker.PublicError(c.Reason)
				}
				return p.discoverSearch(ctx, client{s, session}, x.Limits)
			}
			if x.Tool == service+"_request" && !x.Approved {
				return gpp.ToolResult{}, worker.PublicError("Administrative requests require core authorization of the exact request.")
			}
			if x.Approved && x.Tool != service+"_indices" {
				// Re-plan the exact approved method, escaped path and body. The
				// mutable argument object cannot introduce additional targets.
				call.Arguments = x.ApprovedPayload
			}
			r, e := restPlan(s, call, &x.Limits)
			if e != nil {
				return gpp.ToolResult{}, e
			}
			if x.Approved && !same(x.ApprovedPayload, raw(r.payload())) {
				return gpp.ToolResult{}, worker.PublicError("The approved request does not match this connection and operation.")
			}
			return r.execute(ctx, session, x.Limits)
		},
		Test: func(ctx context.Context, s worker.Session, x gpp.TestParams) gpp.TestResult {
			return testSearch(ctx, s, x, service)
		},
		Health: func(ctx context.Context, s worker.Session, x gpp.TestParams) gpp.HealthResult {
			start := time.Now()
			cfg, e := searchConfig(service, x.Connection)
			if e == nil {
				r, err := (client{cfg, s}).request(ctx, "GET", "/", "", nil)
				e = err
				if e == nil && !r.ok() {
					e = worker.PublicError(fmt.Sprintf("Server answered HTTP %d.", r.status))
				}
			}
			return health(start, e)
		},
		Describe: func(_ context.Context, _ worker.Session, x gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
			cfg, e := searchConfig(service, x.Connection)
			if e != nil {
				return gpp.DescribeConnectionResult{}, e
			}
			return describeSearch(cfg), nil
		},
		Suggest: func(ctx context.Context, s worker.Session, x gpp.SuggestParams) gpp.Suggestions {
			return suggestSearch(ctx, s, x, service)
		},
	}
}
func isDiscovery(s config, tool string) bool {
	return tool == s.service+"_fields" || tool == s.service+"_field_values"
}
func fieldPlan(s config, call gpp.ToolCall, policy gpp.PolicyView) (plan, gpp.Classification) {
	a := object(decode(call.Arguments))
	p := plan{config: s, op: "logs" + strings.TrimPrefix(call.Tool, s.service), source: field(a, "source")}
	if p.source != "" && s.restricted() && !slices.Contains(s.search.indices, p.source) {
		return p, deny(policy, "source_not_allowed", "Choose a configured index pattern.")
	}
	if p.source != "" && (len(p.source) > 4096 || !indexExpression.MatchString(p.source) || strings.HasPrefix(p.source, "-") || p.source == "." || p.source == "..") {
		return p, deny(policy, "source_not_allowed", "Use an index, alias, stream or pattern without a URL or path.")
	}
	if a == nil || field(a, "table") != "" || field(a, "query") != "" {
		return p, deny(policy, "discovery_argument", "Search field discovery takes source and field or match.")
	}
	if p.values() {
		p.field = field(a, "field")
		if !searchField.MatchString(p.field) {
			return p, deny(policy, "discovery_name", "Give a valid mapped field name.")
		}
	} else {
		p.match = field(a, "match")
		if length(p.match) > 256 {
			return p, deny(policy, "discovery_argument", "match is at most 256 characters.")
		}
	}
	now := time.Now().UTC()
	var start, end bool
	p.from, start = timestamp(field(a, "from"), now, now.Add(-time.Hour))
	p.to, end = timestamp(field(a, "to"), now, now)
	if !start || !end || !p.from.Before(p.to) || !p.applyLimits(a, 200, policy.Limits) {
		return p, deny(policy, "range", "Invalid field discovery range.")
	}
	return p, gpp.Classification{Kind: gpp.ClassificationRead}
}

func (r rest) execute(ctx context.Context, s worker.Session, l gpp.Limits) (gpp.ToolResult, error) {
	ct := ""
	if r.body != nil {
		ct = r.contentType
	}
	if l.MaxResponseBytes < 1 {
		return gpp.ToolResult{}, worker.PublicError("Invalid response size limit.")
	}
	a, e := (client{r.config, s}).bounded(ctx, r.method, r.path, ct, r.body, l.MaxResponseBytes)
	if e != nil {
		if r.tool == r.service+"_request" {
			return gpp.ToolResult{}, worker.PublicError("Outcome unknown. Verify server state before retrying.")
		}
		return gpp.ToolResult{}, e
	}
	out := obj{"status": a.status, "contentType": a.headers.Get("Content-Type"), "truncated": a.cut, "body": string(a.body)}
	if !a.cut && json.Valid(a.body) {
		// A body the JSON budget refuses stays text.
		if v, e := parse(a.body); e == nil {
			out["body"] = v
		}
	}
	cap := l.MaxResponseBytes / 2
	if int64(len(raw(out))) > cap {
		out["truncated"] = true
		prefix := func(n int) string {
			for n > 0 && n < len(a.body) && !utf8.RuneStart(a.body[n]) {
				n--
			}
			return string(a.body[:n])
		}
		lo, hi := 0, len(a.body)
		for lo < hi {
			mid := (lo + hi + 1) / 2
			out["body"] = prefix(mid)
			if int64(len(raw(out))) <= cap {
				lo = mid
			} else {
				hi = mid - 1
			}
		}
		out["body"] = prefix(lo)
	}
	b := raw(out)
	got := gpp.ToolResult{StructuredContent: b, Content: []gpp.Content{gpp.TextContent(string(b))}}
	if out["truncated"] == true {
		got.Truncated = true
		got.TruncatedReason = "size_limit"
	}
	return got, nil
}

func aggregatable(v any) bool {
	for _, t := range object(v) {
		if object(t)["aggregatable"] == true {
			return true
		}
	}
	return false
}
func (p plan) discoverSearch(ctx context.Context, c client, l gpp.Limits) (gpp.ToolResult, error) {
	ts := p.timestampField()
	fields := "*"
	if p.values() {
		fields = escape(p.field) + "," + escape(p.field+".keyword") + "," + escape(ts)
	}
	caps, e := c.get(ctx, p.discoveryPath()+"?fields="+fields+"&ignore_unavailable=true&allow_no_indices=true&filter_path=fields.*.*.type,fields.*.*.aggregatable")
	if e != nil {
		return gpp.ToolResult{}, e
	}
	names := object(caps["fields"])
	var items []obj
	if !p.values() {
		for _, name := range slices.Sorted(maps.Keys(names)) {
			if strings.HasPrefix(name, "_") {
				continue
			}
			types := object(names[name])
			delete(types, "object")
			if len(types) == 0 {
				continue
			}
			items = append(items, obj{"name": name, "type": cut(clean(strings.Join(slices.Sorted(maps.Keys(types)), "|")), 128), "kind": "field", "aggregatable": aggregatable(types)})
		}
		p.notes = append(p.notes, "Fields from the mappings of "+p.target()+"; "+p.toolPrefix()+"_field_values counts the values of an aggregatable one.")
		return p.discoveryResult(ctx, c, l, items, false, false, 1)
	}
	name := p.field
	if _, exists := names[name]; !exists {
		p.notes = append(p.notes, "No index of "+p.target()+" maps "+name+": "+p.toolPrefix()+"_fields lists the fields.")
		return p.discoveryResult(ctx, c, l, nil, false, false, 1)
	}
	if !aggregatable(names[name]) {
		keyword := name + ".keyword"
		if !aggregatable(names[keyword]) {
			p.notes = append(p.notes, name+" is "+strings.Join(slices.Sorted(maps.Keys(object(names[name]))), "|")+", which "+p.title()+" can't count values of: pick an aggregatable field (a keyword, number, date or boolean) from "+p.toolPrefix()+"_fields.")
			return p.discoveryResult(ctx, c, l, nil, false, false, 1)
		}
		p.notes = append(p.notes, name+" is text: its values are counted from "+keyword+".")
		name = keyword
	}
	dates := object(names[ts])
	timed := dates["date"] != nil || dates["date_nanos"] != nil
	filters := []obj{}
	if timed {
		filters = append(filters, obj{"range": obj{ts: obj{"gte": iso(p.from), "lte": iso(p.to), "format": "strict_date_optional_time_nanos"}}})
	} else {
		p.notes = append(p.notes, p.target()+" has no date field "+ts+": the values are of all its documents, not of the range.")
	}
	if p.search.scope != "" {
		filters = append(filters, p.defaultQuery(p.search.scope))
	}
	timeout := 10
	if d, ok := ctx.Deadline(); ok {
		timeout = max(1, min(10, int(time.Until(d).Seconds())-1))
	}
	body := obj{"size": 0, "track_total_hits": false, "timeout": fmt.Sprintf("%ds", timeout), "query": obj{"bool": obj{"filter": filters}}, "aggs": obj{"values": obj{"terms": obj{"field": name, "size": p.limit}}}}
	r, e := c.request(ctx, "POST", "/"+p.target()+"/_search?ignore_unavailable=true&allow_no_indices=true&filter_path=aggregations.values.buckets,aggregations.values.sum_other_doc_count,timed_out,_shards.failed", "application/json", raw(body))
	if e != nil {
		return gpp.ToolResult{}, e
	}
	v, e := parse(r.body)
	if r.ok() && e != nil {
		return gpp.ToolResult{}, e
	}
	m := object(v)
	if !r.ok() || m == nil {
		return gpp.ToolResult{}, worker.PublicError("Unable to count field values. Check permissions and field type.")
	}
	agg := object(object(m["aggregations"])["values"])
	for _, v := range array(agg["buckets"]) {
		b := object(v)
		if b == nil {
			continue
		}
		// The request asked for p.limit buckets, and one more lets
		// discoveryResult report the cut. An admitted answer can hold millions.
		if len(items) > p.limit {
			break
		}
		key := b["key"]
		if b["key_as_string"] != nil {
			key = b["key_as_string"]
		}
		items = append(items, obj{"value": str(key), "count": intArg(b["doc_count"], 0)})
	}
	if m["timed_out"] == true || intArg(object(m["_shards"])["failed"], 0) > 0 {
		p.partial = "partial"
	}
	return p.discoveryResult(ctx, c, l, items, timed, intArg(agg["sum_other_doc_count"], 0) > 0, 2)
}
