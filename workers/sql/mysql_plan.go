package main

import (
	"github.com/gaterook/grai/internal/gpp"
	"github.com/pingcap/tidb/pkg/parser"
	"github.com/pingcap/tidb/pkg/parser/ast"
	"regexp"
	"strings"
	// Standalone AST literals, without a TiDB execution engine.
	_ "github.com/pingcap/tidb/pkg/parser/test_driver"
)

type tableName struct{ schema, name string }
type mysqlInspector struct {
	q       *query
	st      *statement
	aliases map[string]tableName
	err     error
}

func (v *mysqlInspector) Enter(node ast.Node) (ast.Node, bool) {
	if v.err != nil {
		return node, true
	}
	switch n := node.(type) {
	case *ast.SelectStmt:
		if n.SelectIntoOpt != nil || n.LockInfo != nil && n.LockInfo.LockType != ast.SelectLockNone {
			v.err = errStatement
		}
	case *ast.VariableExpr:
		if n.Value != nil {
			v.err = errStatement
		}
	case *ast.TableSource:
		if table, ok := n.Source.(*ast.TableName); ok {
			ref := v.resolve(table)
			alias := n.AsName.O
			if alias == "" {
				alias = ref.name
			}
			v.aliases[alias] = ref
		}
	case *ast.TableName:
		ref := v.resolve(n)
		if !v.q.allowed(ref.schema, ref.name) {
			v.err = errPolicy
		}
		v.q.tables[ref] = true
	case *ast.FuncCallExpr:
		v.err = v.q.checkFunction(n.Schema.O, n.FnName.O)
		v.st.functions = true
	case *ast.AggregateFuncExpr:
		v.err = v.q.checkFunction("", n.F)
		v.st.functions = true
	case *ast.WindowFuncExpr:
		v.err = v.q.checkFunction("", n.Name)
		v.st.functions = true
	}
	return node, v.err != nil
}

func (v *mysqlInspector) Leave(node ast.Node) (ast.Node, bool) { return node, v.err == nil }
func (v *mysqlInspector) resolve(n *ast.TableName) tableName {
	schema := n.Schema.O
	if schema == "" {
		schema = v.q.database
	}
	return tableName{schema, n.Name.O}
}

func (v *mysqlInspector) origins(stmt *ast.SelectStmt) {
	if stmt.Fields == nil {
		return
	}
	for _, field := range stmt.Fields.Fields {
		if field.WildCard != nil {
			v.q.origin = nil
			return
		}
		col := gpp.Column{}
		if ident, ok := field.Expr.(*ast.ColumnNameExpr); ok {
			ref := v.aliases[ident.Name.Table.O]
			if ref.name == "" && len(v.aliases) == 1 {
				for _, table := range v.aliases {
					ref = table
				}
			}
			col.SourceTable = ref.name
			col.SourceSchema = ref.schema
			col.SourceColumn = ident.Name.Name.O
			col.Name = field.AsName.O
			if col.Name == "" {
				col.Name = col.SourceColumn
			}
		}
		v.q.origin = append(v.q.origin, col)
	}
}

var executableComment = regexp.MustCompile(`(?i)/\*(?:M?!|\+|T!)`)

func (q *query) analyzeMySQL() error {
	if len(q.statement) > 1<<20 || strings.ContainsRune(q.statement, 0) || executableComment.MatchString(q.statement) {
		return errStatement
	}
	p := parser.New()
	nodes, _, err := p.ParseSQL(q.statement)
	if err != nil || len(nodes) == 0 || len(nodes) > 20 || len(nodes) > 1 && q.tool != "sql_execute" {
		return errStatement
	}
	q.tables = map[tableName]bool{}
	q.human = len(nodes) > 1
	for _, node := range nodes {
		st := statement{text: node.Text()}
		switch n := node.(type) {
		case *ast.SelectStmt, *ast.SetOprStmt:
			st.verb = "SELECT"
		case *ast.InsertStmt:
			st.verb = "INSERT"
			st.returning = len(n.Returning) > 0
			if n.IsReplace {
				st.verb = "REPLACE"
			}
		case *ast.UpdateStmt:
			st.verb = "UPDATE"
		case *ast.DeleteStmt:
			st.verb = "DELETE"
			st.returning = len(n.Returning) > 0
		case *ast.CreateTableStmt:
			if n.TemporaryKeyword != ast.TemporaryNone {
				return errStatement
			}
			st.verb = "CREATE"
			st.ddl = true
		case *ast.CreateViewStmt, *ast.CreateIndexStmt:
			st.verb = "CREATE"
			st.ddl = true
		case *ast.DropTableStmt:
			if n.TemporaryKeyword != ast.TemporaryNone {
				return errStatement
			}
			st.verb = "DROP"
			st.ddl = true
		case *ast.DropIndexStmt:
			st.verb = "DROP"
			st.ddl = true
		case *ast.AlterTableStmt:
			st.verb = "ALTER"
			st.ddl = true
		case *ast.TruncateTableStmt:
			st.verb = "TRUNCATE"
			st.ddl = true
		default:
			return errStatement
		}
		if st.ddl && q.policy.DenyDDL {
			return errPolicy
		}
		if (st.verb == "SELECT") == (q.tool == "sql_execute") {
			return errStatement
		}
		visitor := mysqlInspector{q: q, st: &st, aliases: map[string]tableName{}}
		if _, ok := node.Accept(&visitor); !ok || visitor.err != nil {
			return errPolicy
		}
		if selectStmt, ok := node.(*ast.SelectStmt); ok {
			visitor.origins(selectStmt)
		}
		if q.human && (!dml.MatchString(st.verb) || st.functions) {
			return errBatch
		}
		q.statements = append(q.statements, st)
		q.aliases = visitor.aliases
	}
	q.mutation = q.mutation || q.tool == "sql_execute"
	return nil
}
