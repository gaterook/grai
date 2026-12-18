package neo4j

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	bolt "github.com/neo4j/neo4j-go-driver/v6/neo4j"
)

const (
	schema   = "neo4j_schema"
	query    = "neo4j_query"
	explain  = "neo4j_explain"
	routines = "neo4j_list_routines"
	execute  = "neo4j_execute"
)

func Drivers() map[string]worker.Driver {
	return map[string]worker.Driver{"neo4j": {Tools: []string{schema, query, explain, routines, execute}, Classify: classify, Preview: preview, Prepare: prepare, Execute: perform, Suggest: suggest, Describe: describe, Test: testConnection, Health: health}}
}

type action struct {
	settings
	args, params object
	tool, cypher string
	profile      bool
	statement
}

func decode(data json.RawMessage) object {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var result object
	if d.Decode(&result) != nil || d.Decode(&struct{}{}) != io.EOF {
		return nil
	}
	return result
}

var paramName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,63}$`)

func param(v any, depth int, n *int) (any, bool) {
	*n++
	if depth > 8 || *n > 10000 {
		return nil, false
	}
	switch x := v.(type) {
	case json.Number:
		if strings.ContainsAny(x.String(), ".eE") {
			f, err := x.Float64()
			return f, err == nil
		}
		i, err := x.Int64()
		return i, err == nil
	case []any:
		list := make([]any, len(x))
		for i, item := range x {
			entry, ok := param(item, depth+1, n)
			if !ok {
				return nil, false
			}
			list[i] = entry
		}
		return list, true
	case object:
		out := object{}
		for k, item := range x {
			entry, ok := param(item, depth+1, n)
			if !ok || utf8.RuneCountInString(k) > 256 {
				return nil, false
			}
			out[k] = entry
		}
		return out, true
	}
	return v, true
}
func parse(cfg gpp.ConnectionConfig, tool string, data json.RawMessage) (action, string) {
	s, err := parseSettings(cfg)
	a := action{settings: s, tool: tool, args: decode(data), params: object{}}
	if err != nil {
		return a, "bad-config"
	}
	if a.args == nil {
		return a, "bad-argument"
	}
	switch tool {
	case schema:
		return a, ""
	case routines:
		kind, field := "PROCEDURES", "mode"
		if a.args["kind"] == "function" {
			kind = "FUNCTIONS"
			field = "category"
		} else if a.args["kind"] != "procedure" {
			return a, "bad-argument"
		}
		if v, ok := a.args["prefix"]; ok {
			if s, ok := v.(string); !ok || utf8.RuneCountInString(s) > 128 {
				return a, "bad-argument"
			}
		}
		a.cypher = "SHOW " + kind + " EXECUTABLE BY CURRENT USER YIELD name, " + field + " WHERE name STARTS WITH $prefix RETURN name, " + field + " ORDER BY name LIMIT $limit"
		return a, ""
	case query, execute, explain:
	default:
		return a, "unknown-tool"
	}
	a.cypher = str(a.args["cypher"])
	a.statement = analyze(a.cypher)
	if a.rule != "" {
		return a, a.rule
	}
	if tool == explain {
		if v, ok := a.args["profile"]; ok {
			flag, valid := v.(bool)
			if !valid {
				return a, "bad-argument"
			}
			a.profile = flag
		}
		if a.profile && a.changes != "" {
			return a, "profile-writes"
		}
	}
	if tool == query && a.changes != "" {
		return a, "query-writes"
	}
	if tool == execute && a.changes == "" {
		return a, "execute-read"
	}
	p := obj(a.args["parameters"])
	if a.args["parameters"] != nil && p == nil || len(p) > 100 {
		return a, "bad-argument"
	}
	n := 0
	for name, v := range p {
		value, ok := param(v, 0, &n)
		if !ok || !paramName.MatchString(name) {
			return a, "bad-argument"
		}
		a.params[name] = value
	}
	return a, ""
}
func reason(rule string) string {
	return map[string]string{"bad-config": "Complete the connection settings.", "bad-argument": "Check the arguments, parameter names, types and sizes.", "unknown-tool": "Unknown Neo4j tool.", "query-writes": "A change requires approval through neo4j_execute.", "profile-writes": "PROFILE only runs reads.", "execute-read": "Use neo4j_query for reads.", "unparsed": "Provide one plain Cypher statement with parameters.", "query-options": "Leave out EXPLAIN, PROFILE and CYPHER options.", "multiple-statements": "Provide one statement without a semicolon.", "admin": "Server administration is unavailable.", "procedure": "Only read-only schema procedures are allowed.", "function": "This function is unavailable.", "load-csv": "LOAD CSV is not allowed.", "use": "Use the connection's database.", "in-transactions": "The statement must run within one transaction."}[rule]
}
func classify(p gpp.ClassifyParams) gpp.Classification {
	a, rule := parse(p.Connection, p.Call.Tool, p.Call.Arguments)
	if rule != "" {
		return gpp.Classification{Kind: gpp.ClassificationDeny, RuleID: p.Policy.Rule(rule), Reason: reason(rule)}
	}
	if a.tool != execute {
		return gpp.Classification{Kind: gpp.ClassificationRead}
	}
	facts := object{"changes": a.changes}
	if a.schema {
		facts["schema"] = true
	}
	return gpp.Classification{Kind: gpp.ClassificationMutation, Reason: "Cypher " + a.changes + " changes the graph", Facts: raw(facts)}
}
func preview(p gpp.DescribeActionParams) gpp.ActionPreview {
	a, rule := parse(p.Connection, p.Call.Tool, p.Call.Arguments)
	if rule != "" {
		return gpp.ActionPreview{Kind: "TEXT", Summary: "Action unavailable", Text: reason(rule)}
	}
	out := gpp.ActionPreview{Kind: "COMMAND", Language: "cypher", Text: a.cypher, Summary: a.tool + " on " + p.Connection.Name, Target: p.Connection.Name + " · " + a.address + " · " + a.Database, Payload: raw(object{"arguments": a.args}), AuditFacets: map[string]string{"tool": a.tool, "database": a.Database}}
	if len(a.params) > 0 {
		out.Fields = []gpp.ActionField{{Label: "Parameters", Value: short(string(raw(a.args["parameters"])), 2000)}}
	}
	out.Impact = []gpp.ActionField{{Label: "Reads", Value: "A READ transaction, no change"}}
	switch a.tool {
	case schema:
		out.Kind = "JSON"
		out.Language = "json"
		out.Text = string(raw(a.args))
	case routines:
		out.Fields = []gpp.ActionField{{Label: "Name prefix", Value: str(a.args["prefix"])}}
	case explain:
		prefix := "EXPLAIN "
		if a.profile {
			prefix = "PROFILE "
		}
		out.Text = prefix + a.cypher
		out.AuditFacets["profile"] = fmt.Sprint(a.profile)
	case execute:
		payload := object{"cypher": a.cypher}
		if a.args["parameters"] != nil {
			payload["parameters"] = a.args["parameters"]
		}
		out.Payload = raw(payload)
		out.Summary += ": " + a.changes
		out.AuditFacets["changes"] = a.changes
		out.Impact = []gpp.ActionField{{Label: "Changes", Value: a.changes}, {Label: "Database", Value: a.Database}, {Label: "Transaction", Value: "One explicit WRITE transaction, committed once"}, {Label: "Retried", Value: "No"}}
	}
	return out
}
func prepare(ctx context.Context, w worker.Session, p gpp.PrepareParams) (gpp.PreparedAction, error) {
	reject := func(message string) (gpp.PreparedAction, error) {
		return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: message}, nil
	}
	a, rule := parse(p.Connection, p.Call.Tool, p.Call.Arguments)
	if rule != "" {
		return reject(reason(rule))
	}
	view := preview(gpp.DescribeActionParams{Call: p.Call, Connection: p.Connection})
	if a.tool == query || a.tool == execute || a.profile {
		c, err := open(ctx, w, a.settings, p.Limits, "")
		if err != nil {
			return reject(err.Error())
		}
		defer c.close()
		_, summary, err := c.lookup(a.Database, "plan", "EXPLAIN "+a.cypher, a.params, 0)
		if err != nil {
			return reject(err.Error())
		}
		kind := summary.QueryType().String()
		if kind == "" || (kind == "r") == (a.tool == execute) {
			return reject("Neo4j's plan does not match the requested operation.")
		}
		impact := []gpp.ActionField{{Label: "Query type", Value: typeName(kind) + " (" + kind + ")"}}
		plan := planResult(summary, false, a.Database, p.Limits)
		if len(arr(plan["operators"])) > 0 {
			impact = append(impact, gpp.ActionField{Label: "Plan", Value: short(operatorTree(plan), 2000)})
		}
		if v := obj(plan["totals"])["estimatedRows"]; v != nil {
			impact = append(impact, gpp.ActionField{Label: "Estimated rows", Value: fmt.Sprint(v)})
		}
		view.Impact = append(impact, view.Impact...)
		view.Warnings = warnings(summary)
	}
	return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &view}, nil
}
func perform(ctx context.Context, w worker.Session, p gpp.ExecuteParams) (gpp.ToolResult, error) {
	args := p.Arguments
	if p.Tool == execute {
		if !p.Approved || len(p.ApprovedPayload) == 0 {
			return gpp.ToolResult{}, worker.PublicError("A person must approve this write.")
		}
		args = p.ApprovedPayload
	} else if p.Approved && len(p.ApprovedPayload) > 0 {
		args = raw(decode(p.ApprovedPayload)["arguments"])
	}
	a, rule := parse(p.Connection, p.Tool, args)
	if rule != "" {
		return gpp.ToolResult{}, worker.PublicError(reason(rule))
	}
	c, err := open(ctx, w, a.settings, p.Limits, p.CallID)
	if err != nil {
		return gpp.ToolResult{}, err
	}
	defer c.close()
	if a.tool == schema {
		return c.schemaResult(a)
	}
	limitValue, _ := a.args["limit"].(json.Number)
	limit := integer(limitValue, 100, 1, 10000)
	write := a.tool == execute
	if write {
		limit = 10000
	}
	limit = min(limit, max(1, p.Limits.MaxRows), integer(a.Advanced.MaxRows, 10000, 1, 10000))
	if a.tool == routines {
		a.params = object{"prefix": str(a.args["prefix"]), "limit": int64(limit + 1)}
	}
	if a.routing && write {
		if err := c.checkWriter(); err != nil {
			return gpp.ToolResult{}, err
		}
	}
	var out gpp.ToolResult
	err = c.transaction(a.Database, a.tool, write, limit+1, func(tx bolt.ExplicitTransaction) error {
		if a.tool == query || a.tool == explain {
			_, summary, err := c.run(tx, "EXPLAIN "+a.cypher, a.params, 0)
			if err != nil {
				return err
			}
			if (a.tool == query || a.profile) && summary.QueryType() != bolt.QueryTypeReadOnly {
				return errRead
			}
			if a.tool == explain {
				if a.profile {
					_, summary, err = c.run(tx, "PROFILE "+a.cypher, a.params, 0)
					if err != nil {
						return err
					}
					if summary.QueryType() != bolt.QueryTypeReadOnly {
						return errRead
					}
				}
				plan := planResult(summary, a.profile, a.Database, p.Limits)
				out = jsonResult(plan, operatorTree(plan))
				if plan["truncated"] == true {
					out.Truncated = true
					out.TruncatedReason = "size_limit"
				}
				return nil
			}
		}
		var err error
		out, err = c.rows(tx, a, limit)
		return err
	})
	if err != nil {
		var public worker.PublicError
		if !errors.As(err, &public) {
			return gpp.ToolResult{}, errQuery
		}
		return gpp.ToolResult{}, public
	}
	return out, nil
}
func jsonResult(value object, message string) gpp.ToolResult {
	return gpp.ToolResult{StructuredContent: raw(value), Content: []gpp.Content{gpp.TextContent(message)}}
}
