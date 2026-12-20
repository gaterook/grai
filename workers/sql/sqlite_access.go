//go:build !sqlserver && !oracle

package main

import (
	"context"
	"database/sql"
	"github.com/gaterook/grai/internal/gpp"
	"modernc.org/sqlite"
	"strings"
)

// Enforce the effective table and function policy again inside SQLite's
// compiler. This also catches implicit reads, aliases, subqueries and
// statements run by triggers. The worker never enables loadable extensions.
func (q query) authorize(action sqlite.AuthorizerActionCode, first, second, database, source string) sqlite.AuthorizerReturnCode {
	write := q.tool == "sql_execute"
	ddl := write && len(q.statements) == 1 && q.statements[0].ddl && !q.policy.DenyDDL
	switch action {
	case sqlite.AuthSelect, sqlite.AuthRecursive, sqlite.AuthTransaction:
		return sqlite.AuthorizerOK
	case sqlite.AuthFunction:
		if !q.denied(second) {
			return sqlite.AuthorizerOK
		}
	case sqlite.AuthRead, sqlite.AuthInsert, sqlite.AuthDelete, sqlite.AuthUpdate:
		if action != sqlite.AuthRead && !write {
			return sqlite.AuthorizerDeny
		}
		if database != "" && database != "main" {
			return sqlite.AuthorizerDeny
		}
		if ddl && first == "sqlite_master" {
			return sqlite.AuthorizerOK
		}
		if q.allowed("main", first) && !q.denied(first) {
			return sqlite.AuthorizerOK
		}
	case sqlite.AuthCreateIndex, sqlite.AuthDropIndex, sqlite.AuthCreateTrigger, sqlite.AuthDropTrigger, sqlite.AuthAlterTable:
		if ddl && q.allowed("main", second) {
			return sqlite.AuthorizerOK
		}
	case sqlite.AuthCreateTable, sqlite.AuthCreateView, sqlite.AuthDropTable, sqlite.AuthDropView, sqlite.AuthReindex, sqlite.AuthAnalyze:
		if ddl && q.allowed("main", first) {
			return sqlite.AuthorizerOK
		}
	}
	return sqlite.AuthorizerDeny
}

func (q *query) guardSQLite(ctx context.Context, conn *sql.Conn, tx *sql.Tx) error {
	if q.human {
		var mode string
		if err := tx.QueryRowContext(ctx, "PRAGMA main.journal_mode").Scan(&mode); err != nil || strings.EqualFold(mode, "off") {
			return errBatch
		}
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger' UNION ALL SELECT 1 FROM temp.sqlite_schema WHERE type='trigger' UNION ALL SELECT 1 FROM pragma_table_list WHERE type IN ('virtual','shadow'))").Scan(&count); err != nil || count != 0 {
			return errBatch
		}
	}
	return withDriver(conn, func(c any) error {
		authorizer, ok := c.(sqlite.AuthorizerRegisterer)
		if !ok {
			return errPolicy
		}
		if err := authorizer.RegisterAuthorizer(q.authorize); err != nil {
			return err
		}
		if q.tool == "sql_query" {
			info, ok := c.(interface {
				ColumnInfo(string) ([]sqlite.ColumnInfo, error)
			})
			if !ok {
				return errPolicy
			}
			cols, err := info.ColumnInfo(q.statement)
			if err != nil {
				return err
			}
			for _, col := range cols {
				q.origin = append(q.origin, gpp.Column{Name: col.Name, SourceSchema: col.DatabaseName, SourceTable: col.TableName, SourceColumn: col.OriginName, Type: col.DeclType})
			}
		}
		return nil
	})
}
