//go:build !sqlserver && !oracle

package main

import (
	"slices"
	"strings"

	pg "github.com/pganalyze/pg_query_go/v6"
	pgquery "github.com/wasilibs/go-pgquery"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func (q *query) analyzePostgres() error {
	if len(q.statement) > 1<<20 || strings.ContainsRune(q.statement, 0) {
		return errStatement
	}
	tree, err := pgquery.Parse(q.statement)
	if err != nil || len(tree.Stmts) == 0 || len(tree.Stmts) > 20 || len(tree.Stmts) > 1 && q.tool != "sql_execute" {
		return errStatement
	}
	for _, raw := range tree.Stmts {
		start, end := int(raw.StmtLocation), len(q.statement)
		if raw.StmtLen != 0 {
			end = start + int(raw.StmtLen)
		}
		if start < 0 || start >= end || end > len(q.statement) {
			return errStatement
		}
		st := statement{text: q.statement[start:end]}
		node := raw.Stmt
		switch {
		case node.GetSelectStmt() != nil:
			st.verb = "SELECT"
		case node.GetInsertStmt() != nil:
			st.verb = "INSERT"
			st.returning = len(node.GetInsertStmt().ReturningList) > 0
		case node.GetUpdateStmt() != nil:
			st.verb = "UPDATE"
			st.returning = len(node.GetUpdateStmt().ReturningList) > 0
		case node.GetDeleteStmt() != nil:
			st.verb = "DELETE"
			st.returning = len(node.GetDeleteStmt().ReturningList) > 0
		case node.GetMergeStmt() != nil:
			st.verb = "MERGE"
			st.returning = len(node.GetMergeStmt().ReturningList) > 0
		case node.GetCreateStmt() != nil || node.GetIndexStmt() != nil || node.GetViewStmt() != nil || node.GetCreateTableAsStmt() != nil:
			st.verb = "CREATE"
			st.ddl = true
		case node.GetAlterTableStmt() != nil:
			st.verb = "ALTER"
			st.ddl = true
		case node.GetTruncateStmt() != nil:
			st.verb = "TRUNCATE"
			st.ddl = true
		case node.GetDropStmt() != nil:
			st.verb = "DROP"
			st.ddl = true
			switch node.GetDropStmt().RemoveType {
			case pg.ObjectType_OBJECT_TABLE, pg.ObjectType_OBJECT_VIEW, pg.ObjectType_OBJECT_MATVIEW, pg.ObjectType_OBJECT_INDEX:
			default:
				return errStatement
			}
			for _, obj := range node.GetDropStmt().Objects {
				names := obj.GetList().GetItems()
				if len(names) == 0 || len(names) > 2 {
					return errStatement
				}
				schema := q.schema
				if len(names) == 2 {
					schema = names[0].GetString_().GetSval()
				}
				if !q.allowed(schema, names[len(names)-1].GetString_().GetSval()) {
					return errPolicy
				}
			}
		default:
			return errStatement
		}
		if st.ddl && q.policy.DenyDDL {
			return errPolicy
		}
		if (st.verb == "SELECT") == (q.tool == "sql_execute") {
			return errStatement
		}
		if err := q.inspectPG(node.ProtoReflect(), 0, &st); err != nil {
			return err
		}
		q.statements = append(q.statements, st)
	}
	q.mutation = q.mutation || q.tool == "sql_execute"
	return nil
}

// Walk every subtree, including writable CTEs, joined tables, nested
// functions, RETURNING clauses and subqueries. Text matching misses these.
func (q *query) inspectPG(m protoreflect.Message, depth int, st *statement) error {
	if depth > 256 {
		return errStatement
	}
	switch n := m.Interface().(type) {
	case *pg.RangeVar:
		if n.Catalogname != "" || n.Relpersistence == "t" {
			return errPolicy
		}
		schema := n.Schemaname
		if schema == "" {
			schema = q.schema
		}
		if !q.allowed(schema, n.Relname) {
			return errPolicy
		}
	case *pg.SelectStmt:
		if n.IntoClause != nil || len(n.LockingClause) > 0 {
			return errStatement
		}
	case *pg.InsertStmt, *pg.UpdateStmt, *pg.DeleteStmt, *pg.MergeStmt:
		if q.tool != "sql_execute" {
			return errStatement
		}
	case *pg.FuncCall:
		parts := n.Funcname
		if len(parts) == 0 || len(parts) > 2 {
			return errPolicy
		}
		schema := ""
		if len(parts) == 2 {
			schema = parts[0].GetString_().GetSval()
		}
		name := parts[len(parts)-1].GetString_().GetSval()
		if err := q.checkFunction(schema, name); err != nil {
			return err
		}
		st.functions = true
	}
	var err error
	m.Range(func(field protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if field.Kind() != protoreflect.MessageKind {
			return true
		}
		if field.IsList() {
			list := v.List()
			for i := 0; i < list.Len() && err == nil; i++ {
				err = q.inspectPG(list.Get(i).Message(), depth+1, st)
			}
		} else {
			err = q.inspectPG(v.Message(), depth+1, st)
		}
		return err == nil
	})
	return err
}

func (q *query) checkFunction(schema, name string) error {
	full := name
	if schema != "" {
		full = schema + "." + name
	}
	if name == "" || q.denied(name) || q.denied(full) {
		return errPolicy
	}
	if q.kind == "postgres" && (schema == "" || schema == "pg_catalog") && (slices.Contains(postgresBuiltins, name) || slices.Contains(q.serverInfo.BuiltinFunctions, name)) {
		return nil
	}
	if q.kind == "mysql" && schema == "" && slices.Contains(mysqlBuiltins, strings.ToLower(name)) {
		return nil
	}
	for _, trusted := range q.cfg.Advanced.AllowedFunctions {
		if match(trusted, full) {
			return nil
		}
	}
	q.mutation = true
	return nil
}
