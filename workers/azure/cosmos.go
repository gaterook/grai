package azure

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

const (
	cDBs        = "cosmosdb_list_databases"
	cContainers = "cosmosdb_list_containers"
	cDescribe   = "cosmosdb_describe_container"
	cQuery      = "cosmosdb_query"
	cItem       = "cosmosdb_read_item"
	cChange     = "cosmosdb_execute"
	cBatch      = "cosmosdb_batch"
	cCreate     = "cosmosdb_create_container"
	cDelete     = "cosmosdb_delete_container"
	cFeed       = "cosmosdb_change_feed"
)

var (
	cosmosTools     = []string{cDBs, cContainers, cDescribe, cQuery, cItem, cChange, cBatch, cCreate, cDelete, cFeed}
	cosmosRange     = regexp.MustCompile("^[0-9]{1,12}$")
	cosmosKeyPath   = regexp.MustCompile("^(/[A-Za-z_][A-Za-z0-9_-]{0,127})+$")
	cosmosParameter = regexp.MustCompile("^@[A-Za-z_][A-Za-z0-9_]{0,127}$")
	cosmosBadSQL    = regexp.MustCompile("[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f]")
)

func cosmosDriver() worker.Driver {
	return worker.Driver{Tools: cosmosTools, Supports: cosmosSupports, Classify: cosmosClassify, Preview: cosmosPreview, Prepare: cosmosPrepare, Execute: cosmosExecute, Test: cosmosTest, Health: cosmosHealth, Suggest: cosmosSuggest, Describe: cosmosDescribe}
}
func cosmosWrite(tool string) bool { return oneOf(tool, cChange, cBatch, cCreate, cDelete) }
func cosmosSupports(p gpp.SupportsToolParams) gpp.SupportsToolResult {
	c := cosmosSettings(p.Connection)
	out := gpp.SupportsToolResult{}
	for _, t := range p.Tools {
		if slices.Contains(cosmosTools, t) && !(c != nil && c.readOnly && cosmosWrite(t)) {
			out.Supported = append(out.Supported, t)
		}
	}
	return out
}
func cosmosReason(rule string) worker.PublicError {
	switch rule {
	case "bad-config":
		return cosmosConfigError
	case "too-large":
		return worker.PublicError("The Cosmos DB item or batch exceeds the allowed request size.")
	case "cross-partition":
		return worker.PublicError("This connection requires a partition key and disallows cross-partition reads.")
	case "database-not-allowed", "container-not-allowed":
		return worker.PublicError("The database or container is outside the Cosmos DB connection.")
	case "read-only-key":
		return worker.PublicError("The Cosmos DB connection uses a read-only key.")
	case "unknown-tool":
		return worker.PublicError("Unknown Cosmos DB tool.")
	}
	return worker.PublicError("Check the Cosmos DB arguments, partition key, query and operation.")
}

type cosmosCall struct {
	*cosmos
	args                           obj
	tool, db, coll, path, link     string
	pk                             []any
	limits                         gpp.Limits
	req                            cosmosRequest
	changes                        []cosmosChange
	singlePage, aggregate, inexact bool
}

func cosmosParse(cfg gpp.ConnectionConfig, tool string, input json.RawMessage, l gpp.Limits) (*cosmosCall, string) {
	c := cosmosSettings(cfg)
	if c == nil {
		return nil, "bad-config"
	}
	if !slices.Contains(cosmosTools, tool) {
		return nil, "unknown-tool"
	}
	m := object(decode(input))
	if m == nil {
		return nil, "bad-argument"
	}
	a := &cosmosCall{cosmos: c, args: m, tool: tool, limits: l}
	if tool == cDBs {
		a.req = cosmosGet("/dbs", "dbs", "")
		return a, ""
	}
	a.db = str(m["database"])
	if !cosmosName(a.db, false) {
		return nil, "bad-argument"
	}
	if !c.allowedDB(a.db) {
		return nil, "database-not-allowed"
	}
	dbPath, dbLink := "/dbs/"+encode(a.db), "dbs/"+a.db
	if tool == cContainers {
		a.req = cosmosGet(dbPath+"/colls", "colls", dbLink)
		return a, ""
	}
	a.coll = str(m["container"])
	if !cosmosName(a.coll, false) {
		return nil, "bad-argument"
	}
	if !c.allowed(a.db, a.coll) {
		return nil, "container-not-allowed"
	}
	if cosmosWrite(tool) && c.readOnly {
		return nil, "read-only-key"
	}
	a.path = dbPath + "/colls/" + encode(a.coll)
	a.link = dbLink + "/colls/" + a.coll
	a.req = cosmosGet(a.path, "colls", a.link)
	switch tool {
	case cDescribe:
		return a, ""
	case cFeed:
		if !c.cross {
			return nil, "cross-partition"
		}
		a.req = cosmosGet(a.path+"/pkranges", "pkranges", a.link)
		if v, ok := m["range"]; ok {
			if !cosmosRange.MatchString(str(v)) {
				return nil, "bad-argument"
			}
			a.req = cosmosGet(a.path+"/docs", "docs", a.link)
			a.req.headers["A-IM"] = "Incremental feed"
			a.req.headers["x-ms-documentdb-partitionkeyrangeid"] = str(v)
		}
		return a, ""
	case cCreate:
		if path := str(m["partitionKeyPath"]); strings.Count(path, "/") > 8 || !cosmosKeyPath.MatchString(path) {
			return nil, "bad-argument"
		}
		a.req = cosmosGet(dbPath+"/colls", "colls", dbLink)
		a.req.body = raw(obj{"id": a.coll, "partitionKey": obj{"kind": "Hash", "version": 2, "paths": []any{m["partitionKeyPath"]}}})
		a.req.verb, a.req.write = "POST", true
		return a, ""
	case cDelete:
		a.req.verb, a.req.write = "DELETE", true
		return a, ""
	}
	a.req = cosmosGet(a.path+"/docs", "docs", a.link)
	if v, ok := m["partitionKey"]; ok {
		a.pk = list(v)
		if a.pk == nil {
			a.pk = []any{v}
		}
		if !cosmosPK(a.pk) {
			return nil, "bad-argument"
		}
		a.req.headers["x-ms-documentdb-partitionkey"] = cosmosASCII(a.pk)
	} else if tool != cQuery {
		return nil, "bad-argument"
	} else if !c.cross {
		return nil, "cross-partition"
	}
	if tool == cChange || tool == cBatch {
		return a, a.parseWrites()
	}
	if c.consistency != "" {
		a.req.headers["x-ms-consistency-level"] = c.consistency
	}
	if tool == cItem {
		id := str(m["id"])
		if !cosmosName(id, true) {
			return nil, "bad-argument"
		}
		a.req.path += "/" + encode(id)
		a.req.link += "/docs/" + id
		return a, ""
	}
	query := str(m["query"])
	if !a.sql(query) {
		return nil, "bad-argument"
	}
	params := object(m["parameters"])
	if m["parameters"] != nil && params == nil || len(params) > 100 {
		return nil, "bad-argument"
	}
	values := []obj{}
	for _, k := range slices.Sorted(maps.Keys(params)) {
		if !cosmosParameter.MatchString(k) || !a.value(params[k], 0) {
			return nil, "bad-argument"
		}
		values = append(values, obj{"name": k, "value": params[k]})
	}
	a.req.verb = "POST"
	a.req.headers["Content-Type"] = "application/query+json"
	a.req.headers["x-ms-documentdb-isquery"] = "True"
	if a.pk == nil {
		a.req.headers["x-ms-documentdb-query-enablecrosspartition"] = "True"
	}
	a.req.body = raw(obj{"query": query, "parameters": values})
	return a, ""
}

// The gateway cannot combine aggregates or sort across pages. Only consider
// keywords outside literals, property references and parameter names.
func (a *cosmosCall) sql(q string) bool {
	if len(utf16.Encode([]rune(q))) > 32768 || cosmosBadSQL.MatchString(q) {
		return false
	}
	word := func(ch byte) bool {
		return ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '_'
	}
	first := true
	for i := 0; i < len(q); {
		ch := q[i]
		switch {
		case strings.HasPrefix(q[i:], "--"):
			a.singlePage, a.aggregate = true, true
			j := strings.IndexByte(q[i:], '\n')
			if j < 0 {
				return !first
			}
			i += j + 1
		case strings.HasPrefix(q[i:], "/*"):
			a.singlePage, a.aggregate = true, true
			j := strings.Index(q[i+2:], "*/")
			if j < 0 {
				return !first
			}
			i += j + 4
		case word(ch):
			start := i
			for i < len(q) && word(q[i]) {
				i++
			}
			s := strings.ToUpper(q[start:i])
			if first {
				if s != "SELECT" {
					return false
				}
				first = false
				continue
			}
			if start > 0 && (q[start-1] == '.' || q[start-1] == '@') {
				continue
			}
			switch s {
			case "TOP", "OFFSET", "ORDER", "LIMIT", "DISTINCT":
				a.singlePage = true
			case "GROUP":
				a.singlePage, a.aggregate = true, true
			case "COUNT", "SUM", "MIN", "MAX", "AVG", "COUNTIF", "MAKELIST", "MAKESET", "DCOUNT":
				if strings.HasPrefix(strings.TrimLeft(q[i:], " \r\t\n"), "(") {
					a.singlePage, a.aggregate = true, true
				}
			}
		case first:
			if !strings.ContainsRune(" (\n\t\r", rune(ch)) {
				return false
			}
			i++
		case ch == '\'' || ch == '"':
			i++
			closed := false
			for i < len(q) {
				v := q[i]
				i++
				if v == '\\' {
					i++
					continue
				}
				if v == ch {
					if i < len(q) && q[i] == ch {
						i++
						continue
					}
					closed = true
					break
				}
			}
			if !closed {
				a.singlePage, a.aggregate = true, true
			}
		default:
			i++
		}
	}
	return !first
}

func (a *cosmosCall) facts() obj {
	m := obj{"database": a.db, "container": a.coll}
	switch a.tool {
	case cChange:
		m["operation"] = a.changes[0].op
	case cBatch:
		m["operation"] = "batch"
		m["operations"] = len(a.changes)
	default:
		m["operation"] = strings.TrimPrefix(a.tool, "cosmosdb_")
	}
	return m
}
func cosmosClassify(p gpp.ClassifyParams) gpp.Classification {
	var l gpp.Limits
	if p.Policy.Limits != nil {
		l = *p.Policy.Limits
	}
	a, rule := cosmosParse(p.Connection, p.Call.Tool, p.Call.Arguments, l)
	if rule != "" {
		return gpp.Classification{Kind: gpp.ClassificationDeny, RuleID: p.Policy.Rule(rule), Reason: cosmosReason(rule).Error()}
	}
	if !cosmosWrite(a.tool) {
		return gpp.Classification{Kind: gpp.ClassificationRead}
	}
	return gpp.Classification{Kind: gpp.ClassificationMutation, Reason: fmt.Sprintf("%s on %s/%s", a.tool, a.db, a.coll), Facts: raw(a.facts())}
}
func cosmosExecute(ctx context.Context, w worker.Session, p gpp.ExecuteParams) (gpp.ToolResult, error) {
	input := p.Arguments
	var payload obj
	if cosmosWrite(p.Tool) || p.Approved && len(p.ApprovedPayload) > 0 {
		payload = object(decode(p.ApprovedPayload))
		if !p.Approved || p.ApprovalID == "" && oneOf(p.Tool, cCreate, cDelete) || payload["tool"] != p.Tool || str(payload["connection"]) != p.Connection.ID || fmt.Sprint(payload["version"]) != fmt.Sprint(p.Connection.Version) {
			return gpp.ToolResult{}, errApproval
		}
		input = raw(payload["arguments"])
	}
	a, rule := cosmosParse(p.Connection, p.Tool, input, p.Limits)
	if rule != "" {
		return gpp.ToolResult{}, cosmosReason(rule)
	}
	a.ctx, a.w = ctx, w
	if payload != nil {
		if p.Tool == cDelete {
			etag := str(payload["etag"])
			if !cosmosETag.MatchString(etag) {
				return gpp.ToolResult{}, errApproval
			}
			a.req.headers["If-Match"] = etag
		}
		if string(a.preview().Payload) != string(raw(payload)) {
			return gpp.ToolResult{}, errApproval
		}
	}
	if cosmosWrite(p.Tool) {
		return a.write()
	}
	return a.read()
}
func cosmosResult(v obj, summary, cut string) (gpp.ToolResult, error) {
	return gpp.ToolResult{Content: []gpp.Content{gpp.TextContent(summary)}, StructuredContent: raw(v), Truncated: cut != "", TruncatedReason: cut}, nil
}
