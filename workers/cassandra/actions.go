package cassandra

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

const (
	list     = "cassandra_list_keyspaces"
	describe = "cassandra_describe_table"
	query    = "cassandra_query"
	cluster  = "cassandra_cluster"
	execute  = "cassandra_execute"
)

func Drivers() map[string]worker.Driver {
	return map[string]worker.Driver{"cassandra": {Tools: []string{list, describe, query, cluster, execute}, Classify: classify, Preview: preview, Prepare: prepare, Execute: perform, Describe: describeConnection, Test: testConnection, Suggest: suggest, Health: health}}
}

const identifier = "[A-Za-z_][A-Za-z0-9_]*"

var traceSafe = regexp.MustCompile(`(?i)^\s*SELECT\s+(\*|` + identifier + `(\s*,\s*` + identifier + `)*)\s+FROM\s+` + identifier + `(\.` + identifier + `)?(\s+LIMIT\s+[1-9][0-9]{0,5})?\s*;?\s*$`)

type action struct {
	statement
	settings
	tool, ks, table, text string
	trace                 bool
	args                  object
}

func (a action) qualified() string { return quote(a.ks) + "." + quote(a.table) }
func (a action) payload(cfg gpp.ConnectionConfig) object {
	out := object{"arguments": a.args}
	if a.tool == execute {
		out = object{"statement": a.text, "keyspace": nil}
		if a.Keyspace != "" {
			out["keyspace"] = a.Keyspace
		}
		if a.args["values"] != nil {
			out["values"] = a.args["values"]
		}
	} else if a.trace {
		out["tool"] = query
		out["connectionId"] = cfg.ID
		out["connectionVersion"] = cfg.Version
	}
	return out
}
func parse(cfg gpp.ConnectionConfig, tool string, data json.RawMessage, env gpp.Env) (action, string) {
	s, err := parseSettings(cfg, false)
	args := decode(data)
	a := action{settings: s, tool: tool, args: args, text: str(args["statement"])}
	if err != nil {
		return a, "bad-config"
	}
	if args == nil {
		return a, "bad-argument"
	}
	switch tool {
	case list:
		if ks, ok := args["keyspace"]; ok {
			a.ks = str(ks)
			if !keyspace.MatchString(a.ks) {
				return a, "bad-argument"
			}
			return a, s.scope(name{ks: a.ks}, false)
		}
		return a, ""
	case cluster, describe:
		value, has := args["table"]
		if !has && tool == cluster {
			return a, ""
		}
		tokens, _ := lex(str(value))
		a.target = tokens.name(0)
		if a.target.table == "" || a.target.end != len(tokens) {
			return a, "bad-argument"
		}
	case query, execute:
		values := args["values"]
		if values != nil && arr(values) == nil && obj(values) == nil || len(arr(values))+len(obj(values)) > 100 {
			return a, "bad-argument"
		}
		if tool == query {
			if _, has := args["traceId"]; has {
				return a, "bad-argument"
			}
			if flag, has := args["trace"]; has {
				var valid bool
				a.trace, valid = flag.(bool)
				if !valid || a.trace && (!traceSafe.MatchString(a.text) || len(arr(values))+len(obj(values)) > 0) {
					return a, "bad-argument"
				}
			}
		}
		var rule string
		a.statement, rule = analyze(a.text)
		if rule != "" {
			return a, rule
		}
		if tool == query && a.verb != "SELECT" {
			return a, "query-writes"
		}
		if tool == execute && a.verb == "SELECT" {
			return a, "execute-read"
		}
		if a.filtering && (!s.Advanced.AllowFiltering || env != "" && env != gpp.EnvDev) {
			return a, "allow-filtering"
		}
	default:
		return a, "unknown-tool"
	}
	a.ks = a.target.ks
	if a.ks == "" {
		a.ks = s.Keyspace
	}
	a.table = a.target.table
	if rule := s.scope(a.target, tool == execute); rule != "" {
		return a, rule
	}
	if a.base.table != "" {
		if rule := s.scope(a.base, true); rule != "" {
			return a, rule
		}
	}
	for _, ks := range a.functions {
		if rule := s.scope(name{ks: ks}, false); rule != "" {
			return a, rule
		}
	}
	return a, ""
}
func reason(rule string) string {
	return map[string]string{
		"bad-config": "Complete the Cassandra settings.", "bad-argument": "Check names, values and trace parameters. A trace permits only a plain SELECT without predicates or values.",
		"unparsed": "Provide one plain CQL statement.", "batch": "CQL batches are not permitted.", "access-control": "Access control is reserved for administrators.", "keyspace-change": "Keyspace changes are unavailable.", "server-code": "Server-side code is unavailable.", "use-keyspace": "Use a qualified keyspace.table name instead of USE.", "not-supported": "Unsupported CQL statement.", "query-writes": "Use cassandra_execute for changes.", "execute-read": "Use cassandra_query for reads.", "allow-filtering": "ALLOW FILTERING requires explicit permission on a development connection.", "auth-tables": "Role and password tables are unavailable.", "system-keyspace": "Changing system keyspaces is unavailable.", "keyspace-not-allowed": "The connection does not include this keyspace.", "no-keyspace": "Specify a keyspace.table name.", "unknown-tool": "Unknown Cassandra tool.",
	}[rule]
}
func classify(p gpp.ClassifyParams) gpp.Classification {
	a, rule := parse(p.Connection, p.Call.Tool, p.Call.Arguments, p.Policy.Env)
	if rule != "" {
		return gpp.Classification{Kind: gpp.ClassificationDeny, RuleID: p.Policy.Rule(rule), Reason: reason(rule)}
	}
	if a.trace {
		return gpp.Classification{Kind: gpp.ClassificationMutation, Reason: "Record this SELECT in Cassandra's trace tables", Facts: raw(object{"requiresHumanApproval": true})}
	}
	if a.tool != execute {
		return gpp.Classification{Kind: gpp.ClassificationRead}
	}
	facts := object{"statement": a.verb, "target": a.qualified()}
	if a.conditional {
		facts["conditional"] = true
	}
	return gpp.Classification{Kind: gpp.ClassificationMutation, Reason: a.verb + " on " + a.qualified(), Facts: raw(facts)}
}
func preview(p gpp.DescribeActionParams) gpp.ActionPreview {
	a, rule := parse(p.Connection, p.Call.Tool, p.Call.Arguments, p.Connection.Env)
	if rule != "" {
		return gpp.ActionPreview{Kind: "TEXT", Text: reason(rule), Summary: "Action unavailable"}
	}
	out := gpp.ActionPreview{Kind: "JSON", Language: "json", Text: string(raw(a.args)), Target: p.Connection.Name + " · " + a.LocalDataCenter, Summary: a.tool + " on " + p.Connection.Name, Payload: raw(a.payload(p.Connection)), AuditFacets: map[string]string{"tool": a.tool}}
	if a.tool == execute || a.tool == query {
		out.Kind = "SQL"
		out.Language = "sql"
		out.Text = a.text
	}
	if v := a.args["values"]; v != nil {
		out.Fields = append(out.Fields, gpp.ActionField{Label: "Values", Value: short(string(raw(v)), 2000)})
	}
	if a.trace {
		out.Fields = append(out.Fields, gpp.ActionField{Label: "Trace", Value: "Cassandra records this plain SELECT without bound values."})
	}
	if a.tool == execute {
		out.Target += " · " + a.qualified()
		out.Summary += " " + a.verb + " " + a.qualified()
		out.AuditFacets = map[string]string{"statement": a.verb, "target": a.qualified()}
		consistency := "LOCAL_QUORUM"
		if a.conditional {
			consistency += ", serial LOCAL_SERIAL"
			out.Impact = append(out.Impact, gpp.ActionField{Label: "Condition", Value: "Applied only when the IF condition holds."})
		}
		if a.target.ks == "" {
			out.Fields = append(out.Fields, gpp.ActionField{Label: "Keyspace", Value: a.Keyspace})
		}
		out.Fields = append(out.Fields, gpp.ActionField{Label: "Consistency", Value: consistency})
		out.Impact = append(out.Impact, gpp.ActionField{Label: "Target", Value: a.qualified()}, gpp.ActionField{Label: "Retried", Value: "No"})
		if a.ddl {
			out.Impact = append(out.Impact, gpp.ActionField{Label: "Schema", Value: "All nodes apply the change. Agreement is checked for up to five seconds."})
		}
		if a.verb == "TRUNCATE" || strings.HasPrefix(a.verb, "DROP ") {
			out.Warnings = append(out.Warnings, "This can permanently remove data.")
		}
		if a.timestamp {
			out.Warnings = append(out.Warnings, "The explicit timestamp affects conflict resolution.")
		}
		if len(raw(a.args["values"])) > 2000 {
			out.Warnings = append(out.Warnings, "Only the first 2,000 characters of bound values are displayed.")
		}
	}
	return out
}
func prepare(ctx context.Context, w worker.Session, p gpp.PrepareParams) (gpp.PreparedAction, error) {
	reject := func(message string) (gpp.PreparedAction, error) {
		return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: message}, nil
	}
	a, rule := parse(p.Connection, p.Call.Tool, p.Call.Arguments, p.Connection.Env)
	if rule != "" {
		return reject(reason(rule))
	}
	view := preview(gpp.DescribeActionParams{Connection: p.Connection, Call: p.Call})
	if a.tool == execute && a.dml {
		c, err := open(ctx, w, p.Connection, a.settings, p.Limits, false)
		if err != nil {
			return reject(err.Error())
		}
		defer c.session.Close()
		if _, err := c.send(a, nil, 1, true); err != nil {
			return reject(err.Error())
		}
		view.Impact = append([]gpp.ActionField{{Label: "Checked", Value: "Cassandra prepared the statement and the values fit its columns."}}, view.Impact...)
	}
	return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &view}, nil
}
func perform(ctx context.Context, w worker.Session, p gpp.ExecuteParams) (gpp.ToolResult, error) {
	denied := worker.PublicError("A person must approve this exact action.")
	data := p.Arguments
	payload := decode(p.ApprovedPayload)
	if p.Tool == execute {
		if !p.Approved || payload == nil {
			return gpp.ToolResult{}, denied
		}
		data = p.ApprovedPayload
	} else if p.Approved && payload != nil {
		data = raw(payload["arguments"])
	}
	a, rule := parse(p.Connection, p.Tool, data, p.Connection.Env)
	if rule != "" {
		return gpp.ToolResult{}, worker.PublicError(reason(rule))
	}
	if a.trace && (!p.Approved || strings.TrimSpace(p.ApprovalID) == "" || !bytes.Equal(raw(a.payload(p.Connection)), raw(payload))) {
		return gpp.ToolResult{}, denied
	}
	if a.tool == execute && (a.target.ks == "" || a.base.table != "" && a.base.ks == "") && str(payload["keyspace"]) != a.Keyspace {
		return gpp.ToolResult{}, denied
	}
	c, err := open(ctx, w, p.Connection, a.settings, p.Limits, false)
	if err != nil {
		return gpp.ToolResult{}, err
	}
	defer c.session.Close()
	return c.run(a)
}
