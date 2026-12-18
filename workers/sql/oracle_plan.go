//go:build oracle

package main

import (
	"github.com/antlr4-go/antlr/v4"
	"github.com/bytebase/parser/plsql"
	"slices"
	"strings"
)

func (q *query) analyzeNative() error {
	if q.kind != "oracle" {
		return errConfig
	}
	input := antlr.NewInputStream(q.statement + "\n;")
	lexer := plsql.NewPlSqlLexer(input)
	bad := &parseErrors{DefaultErrorListener: antlr.NewDefaultErrorListener()}
	lexer.RemoveErrorListeners()
	lexer.AddErrorListener(bad)
	stream := antlr.NewCommonTokenStream(lexer, antlr.TokenDefaultChannel)
	if !boundedTokens(q.statement, stream) || bad.failed {
		return errStatement
	}
	parser := plsql.NewPlSqlParser(stream)
	parser.RemoveErrorListeners()
	parser.AddErrorListener(bad)
	root := parser.Sql_script()
	if bad.failed || len(root.AllSql_plus_command()) > 0 || len(root.AllUnit_statement()) != 1 {
		return errStatement
	}
	stmt := root.Unit_statement(0)
	st := statement{text: input.GetText(stmt.GetStart().GetStart(), stmt.GetStop().GetStop())}
	st.text = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(st.text), ";"))
	if d := stmt.Data_manipulation_language_statements(); d != nil {
		switch {
		case d.Select_statement() != nil:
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
	} else {
		if q.policy.DenyDDL {
			return errPolicy
		}
		st.ddl = true
		switch {
		case stmt.Create_view() != nil || stmt.Create_index() != nil || stmt.Create_table() != nil:
			st.verb = "CREATE"
		case stmt.Drop_view() != nil || stmt.Drop_index() != nil || stmt.Drop_table() != nil:
			st.verb = "DROP"
		case stmt.Alter_table() != nil:
			st.verb = "ALTER"
		case stmt.Truncate_table() != nil:
			st.verb = "TRUNCATE"
		default:
			return errStatement
		}
	}
	if (q.tool == "sql_execute") == (st.verb == "SELECT") {
		return errStatement
	}
	q.tables = map[tableName]bool{}
	if st.ddl && (len(q.policy.Allowlist) > 0 || len(q.cfg.Advanced.SchemaAllowlist) > 0) {
		return errPolicy
	}
	if err := q.inspectOracle(stmt, 0); err != nil {
		return err
	}
	q.statements = []statement{st}
	q.statement = st.text
	q.mutation = q.tool == "sql_execute"
	return nil
}

func (q *query) inspectOracle(node antlr.Tree, depth int) error {
	if depth > 256 {
		return errStatement
	}
	fn := ""
	switch n := node.(type) {
	case *plsql.Tableview_nameContext:
		if n.AT_SIGN() != nil || n.Xmltable() != nil {
			return errPolicy
		}
		return q.recordTable(n.GetText())
	case *plsql.For_update_clauseContext, *plsql.Into_clauseContext:
		return errPolicy
	case *plsql.General_element_partContext:
		if n.AT_SIGN() != nil {
			return errPolicy
		}
		if n.Function_argument() != nil {
			if parent, ok := n.GetParent().(*plsql.General_elementContext); ok && len(parent.GetChildren()) > 1 {
				return errPolicy
			}
			fn = n.Id_expression().GetText()
		}
	case *plsql.Standard_functionContext:
		fn, _, _ = strings.Cut(n.GetText(), "(")
	case antlr.TerminalNode:
		word := strings.ToUpper(n.GetText())
		if strings.HasPrefix(word, "DBMS_") || strings.HasPrefix(word, "UTL_") {
			return errPolicy
		}
		switch word {
		case "@", "NEXTVAL", "CURRVAL", "FUNCTION", "PROCEDURE", "DIRECTORY", "EXTERNAL", "TEMPORARY", "AUTONOMOUS_TRANSACTION", "RETURNING", "EXECUTE", "JAVA", "PRAGMA":
			return errPolicy
		}
	}
	if fn != "" {
		name := strings.ToLower(fn)
		if !slices.Contains(oracleBuiltins, name) || q.denied(name) {
			return errPolicy
		}
	}
	for _, child := range node.GetChildren() {
		if err := q.inspectOracle(child, depth+1); err != nil {
			return err
		}
	}
	return nil
}
