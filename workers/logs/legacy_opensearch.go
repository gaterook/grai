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
)

type scopedIndex struct{}

func (s config) restricted() bool {
	return s.cfg.Type == "logs" && s.service == "opensearch" && field(s.settings, "apiAccess") == "logs"
}
func (s config) toolPrefix() string {
	if s.cfg.Type == "logs" {
		return "logs"
	}
	return logPrefix(s.service)
}

func legacySearch(cfg gpp.ConnectionConfig) (config, error) {
	if cfg.Type != "logs" || field(object(decode(cfg.Config)), "backend") != "opensearch" {
		return config{}, worker.PublicError("Choose the OpenSearch backend.")
	}
	normalized := cfg
	normalized.Type = "opensearch"
	s, e := settings("opensearch", normalized)
	if e != nil {
		return s, e
	}
	s.cfg = cfg
	if access := getOr(s.settings, "apiAccess", "full"); access != "full" && access != "logs" {
		return s, worker.PublicError("Choose logs or full API access.")
	}
	s.cloud = scopedIndex{}
	s.sources = s.search.indices
	if len(s.sources) == 0 {
		return s, worker.PublicError("Choose at least one index pattern.")
	}
	return s, nil
}
func (scopedIndex) validate(p *plan) (string, string) {
	if strings.HasPrefix(strings.TrimSpace(p.query), "{") {
		return "os_dsl", "Use Lucene syntax. JSON Query DSL may access other indices."
	}
	p.cloudAction = "OpenSearch query_string on " + strings.Join(p.selected(), ", ")
	if p.search.scope != "" {
		p.cloudAction += "\nscope: " + p.search.scope
	}
	return "", ""
}
func (scopedIndex) discover(ctx context.Context, p plan, s worker.Session, l gpp.Limits) (gpp.ToolResult, error) {
	return p.discoverSearch(ctx, client{p.config, s}, l)
}

func lookup(m obj, name string) any {
	for {
		if v, ok := m[name]; ok {
			return v
		}
		key, rest, ok := strings.Cut(name, ".")
		if !ok {
			return nil
		}
		m, name = object(m[key]), rest
	}
}
func asText(v any) string {
	if a := array(v); a != nil {
		if len(a) == 0 {
			return ""
		}
		return asText(a[0])
	}
	if object(v) != nil {
		return string(raw(v))
	}
	return str(v)
}
func (scopedIndex) fetch(ctx context.Context, p plan, s worker.Session, l gpp.Limits, w pageWindow, stats obj) (batch, error) {
	order := "desc"
	if w.forward {
		order = "asc"
	}
	timeout := 10
	if d, ok := ctx.Deadline(); ok {
		timeout = min(10, max(1, int(time.Until(d).Seconds())-1))
	}
	size := min(w.want, 10000)
	filters := []obj{{"range": obj{p.search.timestamp: obj{"gte": stamp(w.from), "lte": stamp(w.to), "format": "strict_date_optional_time_nanos"}}}}
	if p.search.scope != "" {
		filters = append(filters, p.defaultQuery(p.search.scope))
	}
	q := obj{"filter": filters}
	if strings.TrimSpace(p.query) != "" {
		q["must"] = []obj{p.defaultQuery(p.query)}
	}
	body := obj{"size": size, "track_total_hits": false, "timeout": fmt.Sprintf("%ds", timeout), "sort": []obj{{p.search.timestamp: obj{"order": order, "numeric_type": "date_nanos"}}}, "query": obj{"bool": q}}
	path := "/" + strings.Join(p.selected(), ",") + "/_search?ignore_unavailable=true&allow_no_indices=true&filter_path=hits.hits._index,hits.hits._id,hits.hits._source,hits.hits.sort,timed_out,_shards.failed,took"
	r, e := (client{p.config, s}).request(ctx, "POST", path, "application/json", raw(body))
	if e != nil {
		return batch{}, e
	}
	v, e := parse(r.body)
	if r.ok() && e != nil {
		return batch{}, e
	}
	m := object(v)
	if !r.ok() || m == nil {
		return batch{}, worker.PublicError("OpenSearch could not read the log indices. Check permissions and field mappings.")
	}
	stats["requests"] = stats["requests"].(int) + 1
	hits := array(object(m["hits"])["hits"])
	out := batch{more: len(hits) >= size}
	if m["timed_out"] == true || intArg(object(m["_shards"])["failed"], 0) > 0 {
		out.partial = "partial"
	}
	for _, v := range hits {
		hit := object(v)
		src := object(hit["_source"])
		var ns int64
		var valid bool
		if sort := array(hit["sort"]); len(sort) > 0 {
			n, e := strconv.ParseInt(str(sort[0]), 10, 64)
			if e == nil {
				ns, valid = n, true
			}
		}
		if !valid {
			t, e := time.Parse(time.RFC3339Nano, asText(lookup(src, p.search.timestamp)))
			if e != nil || !time.Unix(0, t.UnixNano()).Equal(t) {
				return batch{}, worker.PublicError("Check the timestamp field of the selected index.")
			}
			ns = t.UnixNano()
		}
		if ns < w.from || ns > w.to {
			continue
		}
		index := str(hit["_index"])
		labels := obj{"index": index}
		for _, k := range p.search.labels {
			if value := lookup(src, k); value != nil {
				labels[k] = asText(value)
			}
		}
		msg := asText(lookup(src, p.search.message))
		if lookup(src, p.search.message) == nil {
			msg = string(raw(src))
		}
		sev := severity(asText(lookup(src, p.search.severity)), msg)
		out.entries = append(out.entries, makeEntry(ns, index+"/"+str(hit["_id"]), msg, sev, labels, src, max(256, l.MaxCellChars)))
	}
	sortEntries(out.entries, w.forward)
	return out, nil
}
func testScoped(ctx context.Context, s worker.Session, x gpp.TestParams) gpp.TestResult {
	var out gpp.TestResult
	cfg, e := legacySearch(x.Connection)
	if e != nil {
		return testFailure(out, "config", e)
	}
	c := client{cfg, s}
	start := time.Now()
	root, e := c.get(ctx, "/")
	ver := object(root["version"])
	version := "OpenSearch " + getOr(ver, "number", "unknown")
	addCheck(&out, start, "version", version, e)
	if e != nil {
		return testFailure(out, "logs.refused", e)
	}
	if ver["distribution"] != "opensearch" {
		out.Hints = append(out.Hints, gpp.TestHint{Severity: "WARNING", Code: "logs.not-opensearch", Field: "/url", Text: "Check whether this server uses Elasticsearch."})
	}
	start = time.Now()
	indices, e := c.get(ctx, "/_resolve/index/"+strings.Join(cfg.sources, ",")+"?expand_wildcards=open")
	count := len(array(indices["indices"])) + len(array(indices["aliases"])) + len(array(indices["data_streams"]))
	if e == nil && count == 0 {
		e = worker.PublicError("No matching log indices.")
	}
	addCheck(&out, start, "indices", fmt.Sprintf("%d matches", count), e)
	if e != nil {
		return testFailure(out, "logs.resource", e)
	}
	start = time.Now()
	page, e := cfg.cloud.fetch(ctx, plan{config: cfg}, s, gpp.Limits{}, pageWindow{to: start.UnixNano(), want: 1}, obj{"requests": 0})
	detail := "no documents"
	if len(page.entries) > 0 {
		detail = "newest document " + stamp(page.entries[0].ns)
	}
	addCheck(&out, start, "read", detail, e)
	if e != nil {
		return testFailure(out, "logs.refused", e)
	}
	out.LatencyMs = time.Since(start).Milliseconds()
	out.OK = true
	out.ServerVersion = version
	out.MetadataUpdate = raw(obj{"serverVersion": version})
	out.Identity = cmp.Or(cfg.username, cfg.auth)
	if cfg.auth == "awsSigV4" {
		out.Identity = "aws_sigv4"
	}
	start = time.Now()
	account, e := c.get(ctx, "/_plugins/_security/api/account")
	addCheck(&out, start, "permissions", "Security plugin", e)
	out.Permissions = &gpp.TestPermissions{Level: "UNKNOWN", Read: "Reads " + strings.Join(cfg.sources, ", "), Write: "Unknown"}
	if e == nil {
		out.Identity = getOr(account, "user_name", out.Identity)
		out.Permissions.Level = "READ"
		out.Permissions.Write = "None"
		roles := string(raw(account["roles"])) + string(raw(account["backend_roles"]))
		if strings.Contains(roles, "all_access") || strings.Contains(roles, "admin") || strings.Contains(roles, "write") {
			out.Permissions.Level = "WRITE"
			out.Permissions.Write = "Can write"
			out.Hints = append(out.Hints, gpp.TestHint{Severity: "WARNING", Code: "logs.can-write", Field: "/auth/username", Text: "Use a read-only role in production."})
		}
	}
	transportHints(&out, cfg)
	return out
}
func describeScoped(ctx context.Context, s worker.Session, x gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
	cfg, e := legacySearch(x.Connection)
	if e != nil {
		return gpp.DescribeConnectionResult{}, e
	}
	o := cfg.search
	out := obj{"backend": "opensearch", "title": "OpenSearch", "language": "Lucene query string", "example": o.severity + ":error", "sources": cfg.sources, "indices": o.indices, "timestampField": o.timestamp, "messageField": o.message, "severityField": o.severity, "labelFields": o.labels, "examples": []string{o.severity + ":error AND " + o.message + ":timeout", o.message + `:"connection refused"`}, "tailWaitsUpToSeconds": min(8, max(0, x.Limits.ToolTimeoutMs/1000-2))}
	if x.Object != "" {
		if !slices.Contains(o.indices, x.Object) {
			return gpp.DescribeConnectionResult{}, worker.PublicError("Choose a configured index pattern.")
		}
		m, e := (client{cfg, s}).get(ctx, "/_resolve/index/"+x.Object+"?expand_wildcards=open")
		if e != nil {
			return gpp.DescribeConnectionResult{}, e
		}
		names := []string{}
		for _, kind := range []string{"indices", "data_streams"} {
			for _, v := range array(m[kind]) {
				if len(names) < 100 {
					names = append(names, field(object(v), "name"))
				}
			}
		}
		out["matching"] = names
	}
	return gpp.DescribeConnectionResult{Value: raw(out)}, nil
}
