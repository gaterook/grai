//go:build sqlserver

package main

import (
	"github.com/antlr4-go/antlr/v4"
	"github.com/bytebase/parser/tsql"
	"slices"
	"strings"
)

func (q *query) analyzeNative() error {
	if q.kind != "sqlserver" {
		return errConfig
	}
	input := antlr.NewInputStream(q.statement)
	lexer := tsql.NewTSqlLexer(input)
	bad := &parseErrors{DefaultErrorListener: antlr.NewDefaultErrorListener()}
	lexer.RemoveErrorListeners()
	lexer.AddErrorListener(bad)
	stream := antlr.NewCommonTokenStream(lexer, antlr.TokenDefaultChannel)
	if !boundedTokens(q.statement, stream) || bad.failed {
		return errStatement
	}
	previous := ""
	for _, tok := range stream.GetAllTokens() {
		if tok.GetChannel() != antlr.TokenDefaultChannel {
			continue
		}
		upper := strings.ToUpper(tok.GetText())
		if previous == "NEXT" && upper == "VALUE" {
			return errPolicy
		}
		previous = upper
	}
	parser := tsql.NewTSqlParser(stream)
	parser.RemoveErrorListeners()
	parser.AddErrorListener(bad)
	root := parser.Tsql_file()
	if bad.failed || len(root.AllGo_statement()) > 0 || len(root.AllBatch_without_go()) != 1 {
		return errStatement
	}
	batch := root.Batch_without_go(0)
	if batch.Execute_body_batch() != nil {
		return errStatement
	}
	q.tables = map[tableName]bool{}
	if level := batch.Batch_level_statement(); level != nil {
		if level.Create_view() == nil || q.tool != "sql_execute" || q.policy.DenyDDL {
			return errPolicy
		}
		st := statement{verb: "CREATE", ddl: true, text: q.statement}
		if err := q.inspectSQLServer(level, &st, 0); err != nil {
			return err
		}
		q.statements = append(q.statements, st)
	}
	for _, clause := range batch.AllSql_clauses() {
		if clause.GetText() == ";" {
			continue
		}
		st := statement{text: input.GetText(clause.GetStart().GetStart(), clause.GetStop().GetStop())}
		if d := clause.Dml_clause(); d != nil {
			switch {
			case d.Select_statement_standalone() != nil:
				st.verb = "SELECT"
			case d.Insert_statement() != nil:
				st.verb = "INSERT"
			case d.Update_statement() != nil:
				st.verb = "UPDATE"
			case d.Delete_statement() != nil:
				st.verb = "DELETE"
			case d.Merge_statement() != nil:
				st.verb = "MERGE"
			default:
				return errStatement
			}
		} else if ddl := clause.Ddl_clause(); ddl != nil {
			if q.policy.DenyDDL {
				return errPolicy
			}
			st.ddl = true
			switch {
			case ddl.Create_table() != nil || ddl.Create_index() != nil:
				st.verb = "CREATE"
			case ddl.Drop_table() != nil || ddl.Drop_view() != nil || ddl.Drop_index() != nil:
				st.verb = "DROP"
			case ddl.Alter_table() != nil:
				st.verb = "ALTER"
			case ddl.Truncate_table() != nil:
				st.verb = "TRUNCATE"
			default:
				return errStatement
			}
		} else {
			return errStatement
		}
		if (st.verb == "SELECT") == (q.tool == "sql_execute") {
			return errStatement
		}
		if err := q.inspectSQLServer(clause, &st, 0); err != nil {
			return err
		}
		q.statements = append(q.statements, st)
	}
	if len(q.statements) == 0 || len(q.statements) > 20 || len(q.statements) > 1 && q.tool != "sql_execute" {
		return errStatement
	}
	if len(q.statements) > 1 {
		for _, s := range q.statements {
			if !dml.MatchString(s.verb) || s.functions {
				return errBatch
			}
		}
		q.human = true
	}
	q.mutation = q.tool == "sql_execute"
	return nil
}

func (q *query) inspectSQLServer(node antlr.Tree, st *statement, depth int) error {
	if depth > 256 {
		return errStatement
	}
	switch n := node.(type) {
	case *tsql.Data_typeContext:
		typ, _, _ := strings.Cut(strings.ToLower(n.GetText()), "(")
		if !slices.Contains(strings.Fields("bigint int integer smallint tinyint bit decimal numeric money smallmoney float real date datetime datetime2 datetimeoffset smalldatetime time char varchar text nchar nvarchar ntext binary varbinary image uniqueidentifier xml sql_variant"), typ) {
			return errPolicy
		}
	case *tsql.Full_table_nameContext:
		return q.recordTable(n.GetText())
	case *tsql.Table_nameContext:
		return q.recordTable(n.GetText())
	case *tsql.Execute_statementContext, *tsql.Output_clauseContext:
		return errStatement
	case tsql.IFunction_callContext:
		fn, _, _ := strings.Cut(n.GetText(), "(")
		fn = strings.ToLower(fn)
		if q.denied(fn) || !slices.Contains(sqlserverBuiltins, fn) {
			return errPolicy
		}
		st.functions = true
	case antlr.TerminalNode:
		token := strings.ToUpper(n.GetText())
		if strings.HasPrefix(token, "@") && !strings.HasPrefix(token, "@@") {
			return errPolicy
		}
		switch token {
		case "INTO":
			if st.verb == "SELECT" {
				return errPolicy
			}
		case "OUTPUT", "EXEC", "EXECUTE", "OPENROWSET", "OPENQUERY", "OPENXML", "OPENDATASOURCE", "QUERYTRACEON", "UPDLOCK", "XLOCK", "TABLOCKX", "::", "DBCC", "WAITFOR", "RECEIVE", "BULK", "COMMIT", "ROLLBACK", "NEXT VALUE FOR":
			return errPolicy
		}
	}
	for _, child := range node.GetChildren() {
		if err := q.inspectSQLServer(child, st, depth+1); err != nil {
			return err
		}
	}
	return nil
}
