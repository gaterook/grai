package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
)

var (
	errConfig    = errors.New("Invalid SQL connection settings or database selection.")
	errStatement = errors.New("The SQL statement is not permitted for this tool.")
	errObject    = errors.New("Choose an accessible object in the selected database.")
)

type options struct {
	SSHTunnel  tunnelOptions
	Connection struct {
		File, Host, Database, SSLMode, CACertificate string
		Port                                         int
		Databases                                    []string
	}
	Credentials struct{ User string }
	Advanced    struct {
		StatementTimeoutMs, ConnectTimeoutMs, PoolSize int
		BusyTimeoutMs                                  *int
		ForeignKeys                                    *bool
		DefaultSchema, DiscoveryDatabase               string
		SchemaAllowlist, AllowedFunctions              []string
		AllowPublicKeyRetrieval                        bool
	}
}

type arguments struct {
	Connection, Database, SQL, Pattern, Schema, Table string
	IndexHealth, Analyze, Rehearse                    bool
	Object, Kind, QueryHandle, Note                   string
	Kinds                                             []string
	Limit                                             *int
}

type query struct {
	kind, tool, database, schema, table, pattern string
	cfg                                          options
	limit                                        int
	statement                                    string
	values                                       []any
	columns                                      []string
	args                                         arguments
	policy                                       policy
	statements                                   []statement
	mutation, human                              bool
	origin                                       []gpp.Column
	owner                                        owner
	serverInfo                                   struct{ BuiltinFunctions []string }
}

func newQuery(c gpp.ConnectionConfig, database string) (query, error) {
	q := query{kind: c.Type}
	if len(c.Metadata) > 0 {
		_ = json.Unmarshal(c.Metadata, &q.serverInfo)
	}
	dec := json.NewDecoder(bytes.NewReader(c.Config))
	dec.DisallowUnknownFields()
	if dec.Decode(&q.cfg) != nil {
		return q, errConfig
	}
	target := q.cfg.Connection
	adv := q.cfg.Advanced
	if adv.StatementTimeoutMs < 0 || adv.ConnectTimeoutMs < 0 || adv.StatementTimeoutMs > 600000 || adv.ConnectTimeoutMs > 600000 {
		return q, errConfig
	}
	switch c.Type {
	case "sqlite":
		if target.File == "" || database != "" || target.Host != "" || target.Database != "" || target.Databases != nil || adv.DefaultSchema != "" {
			return q, errConfig
		}
		q.schema = "main"
	case "postgres", "mysql":
		if target.Host == "" || target.File != "" || target.Port < 0 || target.Port > 65535 {
			return q, errConfig
		}
		q.database = target.Database
		if target.Databases != nil {
			if len(target.Databases) == 0 || len(target.Databases) > 1 && database == "" {
				return q, errConfig
			}
			q.database = target.Databases[0]
			if database != "" && slices.Contains(target.Databases, database) {
				q.database = database
			}
		}
		if q.database == "" || len(q.database) > 128 || strings.IndexByte(q.database, 0) >= 0 || database != "" && database != q.database {
			return q, errConfig
		}
		if c.Type == "postgres" {
			q.schema = adv.DefaultSchema
			if q.schema == "" {
				q.schema = "public"
			}
		} else {
			q.schema = q.database
		}
		if q.schema == "" || len(q.schema) > 128 || strings.IndexByte(q.schema, 0) >= 0 || reservedSchema(q.schema) {
			return q, errConfig
		}
		switch target.SSLMode {
		case "", "auto", "verify-full", "verify-ca", "require", "disable":
		default:
			return q, errConfig
		}
	default:
		return q, errConfig
	}
	return q, nil
}

// The pilot deliberately fails closed for non-empty table allowlists and
// additional denied functions until all policy semantics are implemented.
func plan(c gpp.ConnectionConfig, tool string, raw, section json.RawMessage) (query, error) {
	var a arguments
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if !json.Valid(raw) || !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) || dec.Decode(&a) != nil || a.Connection != "" && a.Connection != c.Name {
		return query{}, errStatement
	}
	q, err := newQuery(c, a.Database)
	if err != nil {
		return q, err
	}
	if c.Type == "sqlite" || c.Type == "postgres" {
		return q.preparePlan(tool, a, section)
	}
	if len(section) > 0 {
		var policy struct{ Allowlist, DeniedFunctions []string }
		if json.Unmarshal(section, &policy) != nil || len(policy.Allowlist) > 0 || len(policy.DeniedFunctions) > 0 {
			return q, errConfig
		}
	}
	q.tool = tool
	q.limit = 500
	switch tool {
	case "sql_list_schemas":
		if a.Schema != "" && a.Schema != q.schema || len(a.Pattern) > 128 || a.SQL != "" || a.Table != "" {
			return q, errObject
		}
		q.pattern = a.Pattern
	case "sql_describe_table":
		if a.SQL != "" || a.Pattern != "" || a.Schema != "" || a.Limit != nil || !q.selectTable(a.Table) {
			return q, errObject
		}
	case "sql_query":
		q.limit = 50
		if a.Table != "" || a.Pattern != "" || a.Schema != "" || !q.parseSelect(a.SQL) {
			return q, errStatement
		}
	default:
		return q, errStatement
	}
	if a.Limit != nil {
		if *a.Limit <= 0 || *a.Limit > 1000 {
			return q, errStatement
		}
		q.limit = *a.Limit
	}
	return q, nil
}

func reservedSchema(name string) bool {
	s := strings.ToLower(name)
	return strings.HasPrefix(s, "pg_") || s == "information_schema" || s == "mysql" || s == "performance_schema" || s == "sys"
}

func (q *query) selectTable(name string) bool {
	schema, table, ok := strings.Cut(name, ".")
	if !ok {
		table = name
		schema = q.schema
	}
	if !identifier.MatchString(table) || schema != q.schema {
		return false
	}
	lower := strings.ToLower(table)
	if strings.HasPrefix(lower, "sqlite_") || strings.HasPrefix(lower, "pragma_") {
		return false
	}
	q.table = table
	return true
}

const (
	ident   = `[A-Za-z_][A-Za-z0-9_]{0,62}`
	literal = `(?:-?[0-9]{1,18}|'(?:[^'\\\x00]|'')*')`
)

var (
	identifier = regexp.MustCompile("^" + ident + "$")
	// The recognizer is intentionally a small grammar. Never forward input SQL
	// to a driver: rebuild from quoted identifiers and bound literal values.
	scalar    = regexp.MustCompile(`(?i)^select\s+(` + literal + `)(?:\s+as\s+(` + ident + `))?$`)
	selection = regexp.MustCompile(`(?i)^select\s+(\*|count\(\*\)|` + ident + `(?:\s*,\s*` + ident + `)*)\s+from\s+((?:` + ident + `\.)?` + ident + `)(?:\s+where\s+(` + ident + `)\s*(=|!=|<>|<=|>=|<|>)\s*(` + literal + `))?(?:\s+order\s+by\s+(` + ident + `)(?:\s+(asc|desc))?)?(?:\s+limit\s+([0-9]{1,6}))?$`)
)

func (q query) quote(s string) string {
	delim := "\""
	if q.kind == "mysql" {
		delim = "\x60"
	}
	return delim + strings.ReplaceAll(s, delim, delim+delim) + delim
}

func (q query) bind(i int) string {
	if q.kind == "postgres" {
		return fmt.Sprintf("$%d", i)
	}
	return "?"
}

func (q *query) literal(s string) string {
	var val any
	if s[0] == '\'' {
		val = strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	} else {
		val, _ = strconv.ParseInt(s, 10, 64)
	}
	q.values = append(q.values, val)
	p := q.bind(len(q.values))
	if q.kind == "postgres" {
		if s[0] == '\'' {
			return p + "::text"
		}
		return p + "::bigint"
	}
	return p
}

func (q *query) parseSelect(input string) bool {
	if len(input) > 100000 {
		return false
	}
	s := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(input), ";"))
	if m := scalar.FindStringSubmatch(s); m != nil {
		lbl := m[2]
		if lbl == "" {
			lbl = "value"
		}
		q.statement = "SELECT " + q.literal(m[1]) + " AS " + q.quote(lbl)
		return true
	}
	m := selection.FindStringSubmatch(s)
	if m == nil || !q.selectTable(m[2]) {
		return false
	}
	projection := strings.ToLower(m[1])
	if projection != "*" && projection != "count(*)" {
		cols := strings.Split(m[1], ",")
		if len(cols) > 128 {
			return false
		}
		for i, col := range cols {
			name := strings.TrimSpace(col)
			q.columns = append(q.columns, name)
			cols[i] = q.quote(name)
		}
		projection = strings.Join(cols, ",")
	}
	q.statement = "SELECT " + projection + " FROM " + q.quote(q.schema) + "." + q.quote(q.table)
	if m[3] != "" {
		q.columns = append(q.columns, m[3])
		q.statement += " WHERE " + q.quote(m[3]) + " " + m[4] + " " + q.literal(m[5])
	}
	if m[6] != "" {
		q.columns = append(q.columns, m[6])
		q.statement += " ORDER BY " + q.quote(m[6])
		if strings.EqualFold(m[7], "desc") {
			q.statement += " DESC"
		}
	}
	if m[8] != "" {
		n, _ := strconv.Atoi(m[8])
		q.statement += " LIMIT " + strconv.Itoa(n)
	}
	return true
}
