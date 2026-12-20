package main

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

var errApproval = errors.New("The exact SQL operation requires approval.")
var errPolicy = errors.New("SQL operation is outside the connection policy.")
var errBatch = errors.New("Cannot verify transactional tables and triggers for this batch or rehearsal.")
var errRehearse = errors.New("Only SQLite supports transactional rehearsals.")

// errPartialBatch reports an approved CockroachDB batch that failed once
// CockroachDB, which commits the open transaction before each schema change,
// may have committed some or all of it (see mayHaveCommitted).
var errPartialBatch = errors.New("CockroachDB may have committed some or all of this batch before the call failed, as it commits before each schema change. Check the data before you retry.")

var errScope = errors.New("No matching active SQL read for this client and database.")
var objectKinds = []string{"view", "materialized_view", "function", "procedure", "trigger", "sequence", "type"}

type policy struct {
	Allowlist, DeniedFunctions []string
	DenyDDL                    bool
}

type statement struct {
	verb, text                string
	ddl, returning, functions bool
	bindings                  []any
}

// Only * is a wildcard. Names may contain brackets and punctuation.
func match(pattern, value string) bool {
	if !strings.Contains(pattern, "*") {
		return pattern == value
	}
	i, j, star, mark := 0, 0, -1, 0
	for j < len(value) {
		switch {
		case i < len(pattern) && pattern[i] == '*':
			star = i
			mark = j
			i++
		case i < len(pattern) && pattern[i] == value[j]:
			i++
			j++
		case star >= 0:
			mark++
			j = mark
			i = star + 1
		default:
			return false
		}
	}
	return strings.Trim(pattern[i:], "*") == ""
}

func (q query) allowed(schema, table string) bool {
	if q.kind == "oracle" && schema == "SYS" && table == "DUAL" {
		return true
	}
	if q.kind == "mysql" && schema != q.database && !slices.Contains(q.cfg.Connection.Databases, schema) {
		return false
	}
	if q.kind == "sqlite" {
		schema, table = strings.ToLower(schema), strings.ToLower(table)
	}
	if len(q.cfg.Advanced.SchemaAllowlist) > 0 && !slices.ContainsFunc(q.cfg.Advanced.SchemaAllowlist, func(entry string) bool { return match(entry, schema) && (!reservedSchema(schema) || entry == schema) }) {
		return false
	}
	if len(q.policy.Allowlist) == 0 {
		return true
	}
	for _, entry := range q.policy.Allowlist {
		if q.kind == "sqlite" {
			entry = strings.ToLower(entry)
		}
		s, t, ok := strings.Cut(entry, ".")
		if !ok {
			t = "*"
		}
		s = strings.Trim(s, "\""+string(rune(96)))
		t = strings.Trim(t, "\""+string(rune(96)))
		if !match(s, schema) || reservedSchema(schema) && s != schema {
			continue
		}
		if table == "" {
			return true
		}
		if q.kind == "sqlite" && strings.HasPrefix(table, "sqlite_") && t != table {
			continue
		}
		if match(t, table) {
			return true
		}
	}
	return false
}

var deniedSQLite = strings.Fields("load_extension fts3_tokenizer sqlite_dbpage sqlite_dbdata sqlite_dbptr readfile writefile edit fsdir zipfile zipfile_cds sqlar_compress sqlar_uncompress eval sha3_query shell_*")

func (q query) denied(name string) bool {
	name = strings.ToLower(name)
	denied := deniedSQLite
	if q.kind == "postgres" {
		denied = postgresDenied
	} else if q.kind == "mysql" {
		denied = mysqlDenied
	}
	for _, list := range [][]string{denied, q.policy.DeniedFunctions} {
		for _, p := range list {
			if match(strings.ToLower(p), name) {
				return true
			}
		}
	}
	return false
}

func (q query) preparePlan(tool string, a arguments, section json.RawMessage) (query, error) {
	if len(section) > 0 && json.Unmarshal(section, &q.policy) != nil {
		return q, errConfig
	}
	q.args, q.tool, q.pattern, q.limit = a, tool, a.Pattern, 500
	if a.Limit != nil {
		if *a.Limit < 1 || *a.Limit > 100000 {
			return q, errStatement
		}
		q.limit = *a.Limit
	}
	if a.Rehearse && tool != "sql_execute" || a.Analyze && tool != "sql_explain" {
		return q, errStatement
	}
	switch tool {
	case "sql_activity", "sql_top_queries":
	case "sql_cancel_query":
		if a.QueryHandle == "" {
			return q, errScope
		}
		q.mutation = true
	case "sql_list_schemas", "sql_list_objects":
		if a.Schema != "" {
			q.schema = a.Schema
		}
		for _, k := range a.Kinds {
			if !slices.Contains(objectKinds, k) {
				return q, errObject
			}
		}
	case "sql_describe_table", "sql_describe_object":
		name := a.Table
		if tool == "sql_describe_object" {
			if a.Kind != "" && !slices.Contains(objectKinds, a.Kind) {
				return q, errObject
			}
			name = a.Object
		}
		tokens, err := lexSQLite(name)
		if err != nil || len(tokens) != 1 && len(tokens) != 3 || !tokens[0].ident {
			return q, errObject
		}
		if q.kind == "oracle" {
			for i := range tokens {
				if !tokens[i].quoted {
					tokens[i].text = strings.ToUpper(tokens[i].text)
				}
			}
		}
		if q.kind == "postgres" {
			for i := range tokens {
				if !tokens[i].quoted {
					tokens[i].text = strings.ToLower(tokens[i].text)
				}
			}
		}
		if len(tokens) == 3 {
			if tokens[1].text != "." || !tokens[2].ident {
				return q, errObject
			}
			q.schema = tokens[0].text
		}
		q.table = tokens[len(tokens)-1].text
		if q.table == "" || !q.allowed(q.schema, "") || tool == "sql_describe_table" && !q.allowed(q.schema, q.table) {
			return q, errPolicy
		}
	case "sql_query", "sql_explain", "sql_execute":
		if tool == "sql_query" && a.Limit == nil {
			q.limit = 50
		}
		if (q.kind == "sqlite" || q.kind == "oracle") && a.Analyze {
			return q, errStatement
		}
		if a.Rehearse && q.kind != "sqlite" {
			return q, errRehearse
		}
		q.statement = a.SQL
		err := q.analyzeNative()
		if err != nil {
			return q, err
		}
	default:
		return q, errStatement
	}
	return q, nil
}
