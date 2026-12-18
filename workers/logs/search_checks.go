package logs

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

const resolveAll = "/_resolve/index/*?expand_wildcards=open"

func testSearch(ctx context.Context, session worker.Session, x gpp.TestParams, service string) gpp.TestResult {
	var out gpp.TestResult
	cfg, e := searchConfig(service, x.Connection)
	if e != nil {
		return testFailure(out, "config", e)
	}
	start := time.Now()
	c := client{cfg, session}
	m, e := c.get(ctx, "/")
	version := field(object(m["version"]), "number")
	if version == "" {
		version = "unknown"
	}
	server := cfg.title() + " " + cut(clean(version), 128)
	addCheck(&out, start, "version", server, e)
	if e != nil {
		return testFailure(out, "logs.refused", e)
	}
	next := time.Now()
	indices, e := c.get(ctx, resolveAll)
	addCheck(&out, next, "indices", fmt.Sprintf("%d indices", len(array(indices["indices"]))), e)
	out.OK = true
	out.LatencyMs = time.Since(start).Milliseconds()
	out.ServerVersion = server
	out.Identity = cfg.username
	if out.Identity == "" {
		out.Identity = cfg.auth
		if cfg.auth == "awsSigV4" {
			out.Identity = "aws_sigv4"
		}
	}
	out.Permissions = &gpp.TestPermissions{Level: "UNKNOWN", Read: "Server permissions apply to each API request", Write: "Unknown; writes are not tested"}
	out.MetadataUpdate = raw(obj{"serverVersion": server, "apiAccess": "full"})
	out.Hints = []gpp.TestHint{{Severity: "INFO", Code: service + ".full-api", Field: "/apiAccess", Text: "REST access uses the server user's permissions. Administrative requests default to Approval. An explicit endpoint Bypass allows them to run without asking."}}
	transportHints(&out, cfg)
	return out
}
func describeSearch(c config) gpp.DescribeConnectionResult {
	tool := c.service
	example := func(op, method, path string, body obj) obj {
		return obj{"tool": tool + "_" + op, "method": method, "path": path, "body": body}
	}
	sql := "/_sql"
	if c.service == "opensearch" {
		sql = "/_plugins/_sql"
	}
	return gpp.DescribeConnectionResult{Value: raw(obj{
		"backend": tool, "title": c.title(), "apiAccess": "full", "language": c.title() + " REST / JSON Query DSL",
		"example":        `POST /products/_search with body {"query":{"match_all":{}}}`,
		"scope":          "Server credentials and permissions control all REST targets, including body-level indices.",
		"discovery":      "Use " + tool + "_indices to resolve names, aliases and streams. " + tool + "_fields lists the names a query can use and " + tool + "_field_values counts their values.",
		"query":          tool + "_query accepts known REST reads, JSON Query DSL, aggregations, mget and NDJSON msearch. Responses retain the original structure inside body.",
		"administration": "Use " + tool + "_request for administrative operations, SQL, plugins, writes and unverified APIs. Requests require authorization by Approval or explicit Bypass.",
		"pagination":     "Use search_after, PIT, scroll, SQL cursor, composite after_key or task ID. Create and close server contexts through " + tool + "_request. Narrow responses with size, _source and filter_path.",
		"settings":       "PUT /<index>/_settings changes dynamic index settings. PUT /_cluster/settings changes persistent and transient cluster settings.",
		"apiExamples": []obj{
			example("query", "POST", "/products/_search", obj{"size": 10, "query": obj{"match_all": obj{}}, "aggs": obj{"categories": obj{"terms": obj{"field": "category.keyword"}}}}),
			example("request", "PUT", "/products/_settings", obj{"index": obj{"number_of_replicas": 1}}),
			example("request", "PUT", "/_cluster/settings", obj{"persistent": obj{"indices.recovery.max_bytes_per_sec": "40mb"}}),
			example("request", "POST", sql, obj{"query": "SELECT * FROM products LIMIT 10"}),
		},
	})}
}
func suggestSearch(ctx context.Context, session worker.Session, x gpp.SuggestParams, service string) gpp.Suggestions {
	out := localOffer(ctx, x, 9200)
	cfg := x.Connection
	m := object(decode(cfg.Config))
	u, e := url.Parse(field(m, "url"))
	if service == "opensearch" && x.Scope != gpp.SuggestScopeService {
		host := ""
		if u != nil {
			host = u.Hostname()
		}
		suggestDomain(ctx, session, &out, object(m["auth"]), host)
	}
	if e != nil || u.Host == "" {
		return out
	}
	local := x.Scope != gpp.SuggestScopeService
	if local {
		if field(object(m["sshTunnel"]), "host") != "" || u.Hostname() != "localhost" && !net.ParseIP(u.Hostname()).IsLoopback() {
			return out
		}
		m["auth"] = obj{"mode": "none"}
		cfg.Config = raw(m)
	}
	named := texts(m["indices"])
	if cfg.Type == "logs" && len(named) == 0 {
		delete(m, "indices")
		m["apiAccess"] = "full"
		cfg.Config = raw(m)
	}
	s, e := searchConfig(service, cfg)
	if e != nil {
		out.Notes = []string{e.Error()}
		return out
	}
	c := client{s, session}
	if c.usesProfileCommand(ctx) {
		out.Notes = append(out.Notes, "Run Test connection to authorize the selected AWS credential process.")
		return out
	}
	r, e := c.request(ctx, "GET", "/", "", nil)
	if e != nil {
		out.Notes = []string{e.Error()}
		return out
	}
	if !r.ok() {
		if local && r.status == 401 {
			username := "admin"
			if service == "elasticsearch" || strings.Contains(string(r.body), "security_exception") {
				username = "elastic"
			}
			out.Fields["/auth/username"] = gpp.SuggestedField{Options: []gpp.SuggestedOption{{Value: username}}, Source: "this computer", Complete: true}
		}
		out.Notes = []string{fmt.Sprintf("The server answered HTTP %d. Check the URL and credentials.", r.status)}
		return out
	}
	root := object(decode(r.body))
	version := object(root["version"])
	product := "Elasticsearch"
	if version["distribution"] == "opensearch" {
		product = "OpenSearch"
	} else if version["number"] == nil {
		out.Notes = []string{"Check the port. The server did not identify a search engine."}
		return out
	}
	note := product + " " + cut(clean(str(version["number"])), 128) + " at " + s.host
	if local {
		out.Fields["/auth/mode"] = offer("none", product+" on "+s.host)
		note += " answers without credentials."
	} else {
		indices, e := c.get(ctx, resolveAll)
		if e != nil {
			note += " answered, but listing indices failed."
		} else {
			if cfg.Type == "logs" {
				c.suggestMappings(ctx, &out, indices, named)
			}
			var names []string
			for _, index := range array(indices["indices"]) {
				if len(names) == 4 {
					break
				}
				names = append(names, cut(clean(str(object(index)["name"])), 128))
			}
			note += fmt.Sprintf(" reports %d indices", len(array(indices["indices"])))
			if len(names) > 0 {
				note += " (" + strings.Join(names, ", ") + ")"
			}
		}
	}
	out.Notes = append(out.Notes, note)
	if product != s.title() {
		out.Notes = append(out.Notes, "This server uses "+product+". Select its connector.")
	}
	return out
}
