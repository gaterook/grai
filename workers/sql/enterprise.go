//go:build sqlserver || oracle

package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"github.com/antlr4-go/antlr/v4"
	"github.com/gaterook/grai/internal/gpp"
	"strings"
)

type parseErrors struct {
	*antlr.DefaultErrorListener
	failed bool
}

func (e *parseErrors) SyntaxError(antlr.Recognizer, any, int, int, string, antlr.RecognitionException) {
	e.failed = true
}

// tooLarge reports driver errors for oversized messages. The SQL Server and
// Oracle drivers have no message limit of their own: the read budget covers
// them.
func tooLarge(error) bool { return false }

// serverLimit reports a reply refused as outside the protocol's limits.
func serverLimit(error) bool { return false }

// sqliteConnector: these builds have no SQLite driver and no SQLite type.
func sqliteConnector(string) (driver.Connector, error) { return nil, errConfig }

// cantOpen: these builds open no SQLite file.
func cantOpen(error) bool { return false }

func boundedTokens(sql string, tokens *antlr.CommonTokenStream) bool {
	if len(sql) > 150000 || strings.ContainsRune(sql, 0) {
		return false
	}
	tokens.Fill()
	if len(tokens.GetAllTokens()) > 30000 {
		return false
	}
	depth := 0
	for _, t := range tokens.GetAllTokens() {
		switch t.GetText() {
		case "(":
			depth++
		case ")":
			depth--
		}
		if depth < 0 || depth > 100 {
			return false
		}
	}
	return depth == 0
}

func (q *query) recordTable(text string) error {
	tokens, err := lexSQLite(text)
	if err != nil || len(tokens) != 1 && len(tokens) != 3 || !tokens[0].ident {
		return errPolicy
	}
	schema, name := q.schema, tokens[len(tokens)-1].text
	if q.kind == "oracle" && !tokens[len(tokens)-1].quoted {
		name = strings.ToUpper(name)
	}
	if len(tokens) == 3 {
		if tokens[1].text != "." || !tokens[2].ident {
			return errPolicy
		}
		schema = tokens[0].text
		if q.kind == "oracle" && !tokens[0].quoted {
			schema = strings.ToUpper(schema)
		}
	} else if q.kind == "sqlserver" && (len(q.policy.Allowlist) > 0 || len(q.cfg.Advanced.SchemaAllowlist) > 0) {
		return errPolicy
	}
	if strings.HasPrefix(name, "#") || !q.allowed(schema, name) {
		return errPolicy
	}
	q.tables[tableName{schema, name}] = true
	return nil
}

func (q query) enterpriseProbe(ctx context.Context, db *sql.DB, result *gpp.TestResult, whoami, permissions string) error {
	if err := identify(db.QueryRowContext(ctx, whoami), result); err != nil {
		return err
	}
	var value any
	if err := db.QueryRowContext(ctx, permissions).Scan(&value); err != nil {
		return err
	}
	canWrite, ok := asCount(value)
	if !ok {
		return errAnswer
	}
	result.Permissions = &gpp.TestPermissions{Level: "READ_ONLY", Read: "Database catalog available"}
	if canWrite > 0 {
		result.Permissions.Level = "READ_WRITE"
		result.Permissions.Write = "Changes require approval."
	}
	result.MetadataUpdate = encode(object{"serverVersion": result.ServerVersion})
	return nil
}

func (q query) enterpriseCatalog(ctx context.Context, tx *sql.Tx, limits gpp.Limits, list string, tables, entries map[string]string) (gpp.ToolResult, error) {
	switch q.tool {
	case "sql_list_schemas":
		if q.pattern == "" {
			q.pattern = "%"
		}
		return q.remoteList(ctx, tx, list, q.args.Schema, q.pattern)
	case "sql_describe_table":
		return q.remoteTable(ctx, tx, tables)
	default:
		return q.remoteObjects(ctx, tx, limits, entries)
	}
}
