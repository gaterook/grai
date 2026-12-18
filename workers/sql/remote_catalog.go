package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/gaterook/grai/internal/gpp"
	"slices"
	"strings"
)

// Catalog queries return bounded JSON objects. The worker supplies all SQL
// and binds catalog names. The same visibility checks apply to both listing
// and describing a table, a view, or the table owning a trigger.
func objects(ctx context.Context, tx *sql.Tx, stmt string, args ...any) ([]object, error) {
	out := []object{}
	bytes := 0
	err := scan(ctx, tx, stmt, func(rs *sql.Rows) error {
		var raw []byte
		if err := rs.Scan(&raw); err != nil {
			return err
		}
		bytes += len(raw)
		if bytes > gpp.MaxFrameBytes || len(out) > 20000 {
			return errObject
		}
		var item object
		if err := json.Unmarshal(raw, &item); err != nil {
			return err
		}
		for _, field := range []string{"nullable", "primary", "unique"} {
			if value, ok := item[field].(float64); ok {
				item[field] = value != 0
			}
		}
		out = append(out, item)
		return nil
	}, args...)
	return out, err
}

func (q query) remoteObjects(ctx context.Context, tx *sql.Tx, limits gpp.Limits, queries map[string]string) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	describe := q.tool == "sql_describe_object"
	kinds := q.args.Kinds
	if len(kinds) == 0 {
		kinds = objectKinds
	}
	if describe && q.args.Kind != "" {
		kinds = []string{q.args.Kind}
	}
	schema, pattern := q.args.Schema, q.pattern
	if describe {
		schema = q.schema
	}
	if pattern == "" {
		pattern = "%"
	}
	out, skipped := []object{}, []object{}
	budget := min(gpp.MaxFrameBytes/4, int(limits.MaxResponseBytes/3))
	cut := false
	for _, kind := range kinds {
		stmt := queries[kind]
		if stmt == "" {
			skipped = append(skipped, object{"kind": kind, "reason": "This server does not support this kind."})
			continue
		}
		var detail any = describe
		if q.kind == "oracle" {
			detail = 0
			if describe {
				detail = 1
			}
		}
		items, err := objects(ctx, tx, stmt, schema, pattern, q.table, detail)
		if err != nil {
			return empty, err
		}
		for _, obj := range items {
			name, _ := obj["name"].(string)
			sch, _ := obj["schema"].(string)
			table, _ := obj["table"].(string)
			if kind == "view" || kind == "materialized_view" {
				table = name
			}
			if !q.allowed(sch, table) {
				continue
			}
			if kind == "trigger" {
				obj["table"] = sch + "." + table
			}
			obj["kind"] = kind
			if describe {
				if q.kind == "mysql" {
					if definition, err := q.mysqlDefinition(ctx, tx, kind, sch, name); err == nil && definition != "" {
						obj["definition"] = definition
					}
				}
				if q.kind == "oracle" {
					var ddl string
					if err := tx.QueryRowContext(ctx, "SELECT DBMS_METADATA.GET_DDL(:1,:2,:3) FROM DUAL", strings.ToUpper(kind), name, sch).Scan(&ddl); err == nil {
						obj["definition"] = ddl
					} else {
						obj["note"] = "The database did not expose this object's definition."
					}
				}
				if def, ok := obj["definition"].(string); ok {
					chars := []rune(def)
					truncated := len(chars) > budget
					obj["definitionTruncated"] = truncated
					if truncated {
						obj["definition"] = string(chars[:budget])
						cut = true
					}
					budget -= min(len(chars), budget)
				} else {
					obj["definitionTruncated"] = false
				}
			} else {
				delete(obj, "definition")
				delete(obj, "language")
				delete(obj, "parameters")
			}
			for _, key := range []string{"table", "timing", "signature", "returns", "language", "parameters"} {
				if obj[key] == nil {
					delete(obj, key)
				}
			}
			out = append(out, obj)
		}
	}
	slices.SortStableFunc(out, func(a, b object) int {
		for _, key := range []string{"schema", "name", "kind"} {
			if c := strings.Compare(a[key].(string), b[key].(string)); c != 0 {
				return c
			}
		}
		return 0
	})
	if len(out) > q.limit {
		cut = true
		out = out[:q.limit]
	}
	result := object{"objects": out, "truncated": cut}
	if !describe {
		result["skipped"] = skipped
	} else if len(out) == 0 {
		return empty, errObject
	}
	return structured(result, cut)
}

func (q query) remoteList(ctx context.Context, tx *sql.Tx, stmt string, args ...any) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	schemas, tables := []object{}, []object{}
	counts := map[string]object{}
	cut := false
	seen := 0
	err := scan(ctx, tx, stmt, func(rs *sql.Rows) error {
		seen++
		if seen > 20000 {
			cut = true
			return nil
		}
		var schema string
		var name, kind, comment *string
		var estimate *int64
		if err := rs.Scan(&schema, &name, &kind, &estimate, &comment); err != nil {
			return err
		}
		if !q.allowed(schema, "") {
			return nil
		}
		if counts[schema] == nil {
			counts[schema] = object{"name": schema, "tables": 0, "views": 0}
			schemas = append(schemas, counts[schema])
		}
		if name == nil || kind == nil || !q.allowed(schema, *name) {
			return nil
		}
		key := "tables"
		if strings.Contains(*kind, "view") {
			key = "views"
		}
		counts[schema][key] = counts[schema][key].(int) + 1
		if len(tables) >= q.limit {
			cut = true
			return nil
		}
		tables = append(tables, object{"schema": schema, "kind": kind, "name": name, "estimatedRows": estimate, "comment": comment})
		return nil
	}, args...)
	if err != nil {
		return empty, err
	}
	return structured(object{"schemas": schemas, "tables": tables, "truncated": cut}, cut)
}

func (q query) remoteTable(ctx context.Context, tx *sql.Tx, queries map[string]string) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	out := object{}
	for _, key := range []string{"table", "columns", "primaryKey", "foreignKeys", "referencedBy", "indexes", "checks"} {
		rows, err := objects(ctx, tx, queries[key], q.schema, q.table)
		if err != nil {
			return empty, err
		}
		switch key {
		case "table":
			if len(rows) != 1 {
				return empty, errObject
			}
			out = rows[0]
		case "primaryKey":
			names := []string{}
			for _, row := range rows {
				names = append(names, row["name"].(string))
			}
			out[key] = names
		case "foreignKeys", "referencedBy":
			out[key] = slices.DeleteFunc(rows, func(r object) bool {
				if key == "foreignKeys" {
					return !q.allowed(r["refSchema"].(string), r["refTable"].(string))
				}
				return !q.allowed(r["schema"].(string), r["table"].(string))
			})
		default:
			out[key] = rows
		}
	}
	if q.kind == "oracle" {
		defaults := map[string]*string{}
		err := scan(ctx, tx, "SELECT COLUMN_NAME, DATA_DEFAULT FROM ALL_TAB_COLUMNS WHERE OWNER=:1 AND TABLE_NAME=:2", func(rs *sql.Rows) error {
			var name string
			var value *string
			if err := rs.Scan(&name, &value); err != nil {
				return err
			}
			defaults[name] = value
			return nil
		}, q.schema, q.table)
		if err != nil {
			return empty, err
		}
		for _, col := range out["columns"].([]object) {
			col["default"] = defaults[col["name"].(string)]
		}
	}
	if q.args.IndexHealth {
		h := indexHealth(len(out["indexes"].([]object)), len(out["primaryKey"].([]string)))
		out["indexHealth"] = h
		if stmt := queries["issues"]; stmt != "" {
			issues, err := objects(ctx, tx, stmt, q.schema, q.table)
			if err != nil {
				return empty, err
			}
			h["issues"] = append(h["issues"].([]object), issues...)
			h["checkedIndexStatus"] = true
		}
		for _, key := range []string{"usage", "heapTupleEstimate"} {
			if stmt := queries[key]; stmt != "" {
				rows, err := objects(ctx, tx, stmt, q.schema, q.table)
				if err != nil {
					return empty, err
				}
				if key == "usage" {
					h["indexUsage"] = rows
				} else if len(rows) > 0 {
					h[key] = rows[0]
				}
			}
		}
	}
	return structured(out, false)
}

// Get the actual source declaration, including the routine body and
// parameters. A login may see a catalog entry but lack SHOW CREATE rights.
func (q query) mysqlDefinition(ctx context.Context, tx *sql.Tx, kind, schema, name string) (string, error) {
	switch kind {
	case "view", "function", "procedure", "trigger", "sequence":
	default:
		return "", errObject
	}
	rows, err := tx.QueryContext(ctx, "SHOW CREATE "+strings.ToUpper(kind)+" "+q.quote(schema)+"."+q.quote(name))
	if err != nil {
		return "", err
	}
	defer rows.Close()
	names, err := rows.Columns()
	if err != nil {
		return "", err
	}
	if !rows.Next() {
		return "", errObject
	}
	values := make([]sql.NullString, len(names))
	dest := make([]any, len(names))
	for i := range dest {
		dest[i] = &values[i]
	}
	if err := rows.Scan(dest...); err != nil {
		return "", err
	}
	for i, col := range names {
		if strings.HasPrefix(strings.ToLower(col), "create ") || strings.EqualFold(col, "SQL Original Statement") {
			return values[i].String, nil
		}
	}
	return "", errObject
}
