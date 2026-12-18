package clickhouse

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
)

const (
	query      = "clickhouse_query"
	listDB     = "clickhouse_list_databases"
	listTables = "clickhouse_list_tables"
	describe   = "clickhouse_describe_table"
	explain    = "clickhouse_explain"
	running    = "clickhouse_running_queries"
	execute    = "clickhouse_execute"
	cancel     = "clickhouse_cancel_query"
)

var tools = []string{query, listDB, listTables, describe, explain, running, execute, cancel}
var hostName = regexp.MustCompile(`^[a-zA-Z0-9.-]{1,253}$`)
var dbName = regexp.MustCompile("^[^\\x00-\\x1f`]{1,128}$")
var handle = regexp.MustCompile(`^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)

type config struct {
	Host, User, Database string
	Port                 int
	Databases            []string
	Options              struct {
		TLS                          bool
		MaxExecutionSeconds, MaxRows int
	}
}
type statement struct {
	config
	tool, sql, summary, base string
	limit                    int
	args                     obj
	params                   map[string]string
}

func settings(conn gpp.ConnectionConfig) (config, error) {
	c := config{Port: 8443, User: "default", Database: "default"}
	c.Options.TLS = true
	c.Options.MaxExecutionSeconds = 30
	c.Options.MaxRows = 1000
	if json.Unmarshal(conn.Config, &c) != nil || c.Port <= 0 || c.Port > 65535 || len(c.Databases) > 100 || c.Databases != nil && len(c.Databases) == 0 {
		return c, bad
	}
	c.Host = strings.TrimSpace(c.Host)
	if !hostName.MatchString(c.Host) && !(strings.HasPrefix(c.Host, "[") && strings.HasSuffix(c.Host, "]") && net.ParseIP(strings.Trim(c.Host, "[]")) != nil) {
		return c, bad
	}
	if c.User == "" {
		c.User = "default"
	}
	if c.Database == "" {
		c.Database = "default"
	}
	if len(c.Databases) > 0 {
		c.Database = c.Databases[0]
	}
	if !dbName.MatchString(c.Database) || !dbName.MatchString(c.User) {
		return c, bad
	}
	for _, db := range c.Databases {
		if !dbName.MatchString(db) {
			return c, bad
		}
	}
	c.Options.MaxExecutionSeconds = max(1, min(300, c.Options.MaxExecutionSeconds))
	c.Options.MaxRows = max(1, min(10000, c.Options.MaxRows))
	return c, nil
}
func build(conn gpp.ConnectionConfig, tool string, args json.RawMessage, rows int) (statement, error) {
	c, err := settings(conn)
	s := statement{config: c, tool: tool, params: map[string]string{}}
	if err != nil || decode(args, &s.args) != nil || s.args == nil {
		return s, bad
	}
	scheme := "https"
	if !s.Options.TLS {
		scheme = "http"
	}
	s.base = scheme + "://" + s.Host + ":" + strconv.Itoa(s.Port) + "/"
	db := strings.TrimSpace(text(s.args["database"]))
	if db == "" {
		if len(s.Databases) > 1 && tool != listDB && tool != running && tool != cancel {
			return s, bad
		}
	} else {
		if !dbName.MatchString(db) || len(s.Databases) > 0 && !slices.Contains(s.Databases, db) {
			return s, bad
		}
		s.Database = db
	}
	if rows <= 0 {
		rows = s.Options.MaxRows
	}
	limit := min(rows, s.Options.MaxRows)
	s.limit = 100
	if l, ok := s.args["limit"]; ok {
		n, err := strconv.Atoi(fmt.Sprint(l))
		if err != nil {
			return s, bad
		}
		s.limit = max(1, min(1000, n))
	}
	s.limit = min(s.limit, limit)
	switch tool {
	case query, explain:
		s.sql, err = checked(text(s.args["sql"]), tool == explain, s.Databases)
		if err != nil {
			return s, err
		}
		s.summary = "Query on " + s.Database
		if tool == explain {
			kind := strings.ToUpper(text(s.args["kind"]))
			if kind == "" {
				kind = "PLAN"
			}
			if !slices.Contains([]string{"PLAN", "PIPELINE", "SYNTAX", "ESTIMATE"}, kind) {
				return s, bad
			}
			s.sql = "EXPLAIN " + kind + " " + s.sql
			s.summary = "Explain (" + kind + ")"
			s.limit = min(1000, limit)
		}
	case listDB:
		s.sql = "SELECT d.name AS name, any(d.engine) AS engine, countIf(t.name != '') AS tables FROM system.databases AS d LEFT JOIN system.tables AS t ON t.database = d.name"
		if len(s.Databases) > 0 {
			var parts []string
			for i, db := range s.Databases {
				k := "db" + strconv.Itoa(i)
				s.params[k] = db
				parts = append(parts, "{"+k+":String}")
			}
			s.sql += " WHERE d.name IN (" + strings.Join(parts, ", ") + ")"
		}
		s.sql += " GROUP BY d.name ORDER BY d.name"
		s.limit = min(limit, 1000)
		s.summary = "List databases"
	case listTables:
		s.params["db"] = s.Database
		s.sql = "SELECT name, engine, total_rows, total_bytes, comment FROM system.tables WHERE database = {db:String}"
		if like := text(s.args["like"]); like != "" {
			s.params["like"] = like
			s.sql += " AND name LIKE {like:String}"
		}
		s.limit = min(500, s.limit)
		s.sql += " ORDER BY total_bytes DESC NULLS LAST, name LIMIT " + strconv.Itoa(s.limit+1)
		s.summary = "Tables of " + s.Database
	case describe:
		table := text(s.args["table"])
		if strings.TrimSpace(table) == "" {
			return s, bad
		}
		s.params["db"] = s.Database
		s.params["tbl"] = table
		s.sql = "SELECT name, type, default_kind, default_expression, comment, is_in_sorting_key, is_in_primary_key FROM system.columns WHERE database = {db:String} AND table = {tbl:String} ORDER BY position"
		s.limit = 2000
		s.summary = "Describe " + s.Database + "." + table
	case running:
		if s.args["limit"] == nil {
			s.limit = 50
		}
		s.limit = min(s.limit, 200)
		s.summary = "List this client's active queries"
	case execute:
		s.sql, err = change(s.args, s.Database)
		s.summary = "Change rows in " + s.Database
		s.limit = 1
	case cancel:
		if !handle.MatchString(text(s.args["handle"])) {
			return s, bad
		}
		s.summary = "Cancel active query " + text(s.args["handle"])
		s.sql = s.summary
		s.limit = 1
	default:
		return s, bad
	}
	return s, err
}
func classify(p gpp.ClassifyParams) gpp.Classification {
	s, err := build(p.Connection, p.Call.Tool, p.Call.Arguments, 0)
	if err != nil || p.Call.Template != nil {
		rule := "clickhouse.database"
		if err == unsafeSQL {
			rule = "clickhouse.read-only"
		}
		if err == nil {
			err = bad
		}
		return gpp.Classification{Kind: gpp.ClassificationDeny, RuleID: p.Policy.Rule(rule), Reason: err.Error()}
	}
	if s.tool == execute || s.tool == cancel {
		return gpp.Classification{Kind: gpp.ClassificationMutation, Reason: s.summary + "."}
	}
	return gpp.Classification{Kind: gpp.ClassificationRead}
}
func (s statement) payload(c gpp.ConnectionConfig) obj {
	return obj{"tool": s.tool, "connection": c.ID, "version": json.Number(strconv.FormatInt(c.Version, 10)), "arguments": s.args}
}
func preview(p gpp.DescribeActionParams) gpp.ActionPreview {
	s, err := build(p.Connection, p.Call.Tool, p.Call.Arguments, 0)
	a := gpp.ActionPreview{Kind: "TEXT", Language: "text", Target: p.Connection.Name, Text: p.Call.Tool + " " + string(p.Call.Arguments), Summary: p.Call.Tool + " on " + p.Connection.Name}
	if err != nil {
		return a
	}
	a.Target += " · " + s.Host + ":" + strconv.Itoa(s.Port) + "/" + s.Database
	a.Summary = s.summary
	if s.tool == running {
		return a
	}
	a.Text = s.sql
	if s.tool != cancel {
		a.Kind = "SQL"
		a.Language = "sql"
	}
	if s.tool == execute || s.tool == cancel {
		a.Payload = raw(s.payload(p.Connection))
		if s.tool == execute {
			a.Fields = []gpp.ActionField{{Label: "Values", Value: string(raw(s.args))}}
		}
	} else {
		if len(s.params) > 0 {
			a.Text += "\n-- parameters: " + string(raw(s.params))
		}
		a.Text += fmt.Sprintf("\n-- readonly=1, max_execution_time=%d, max_result_rows=%d", s.Options.MaxExecutionSeconds, s.limit+1)
	}
	return a
}
