package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
	"slices"
	"strings"
)

// Catalog queries return bounded JSON objects. The worker supplies all SQL
// and binds catalog names. The same visibility checks apply to both listing
// and describing a table, a view, or the table owning a trigger. The server
// still writes the values, so each row is priced against budget before it is
// decoded. One answer passes the same budget to all of its queries, because
// it keeps the rows of every one of them until it is encoded.
func objects(ctx context.Context, tx *sql.Tx, budget *jsonbudget.Budget, stmt string, args ...any) ([]object, error) {
	out := []object{}
	bytes := 0
	err := scan(ctx, tx, stmt, func(rs *sql.Rows) error {
		// database/sql would quote the column name into its error for a
		// value no []byte takes, such as go-ora's handle of a file column.
		var value any
		if err := rs.Scan(&value); err != nil {
			return err
		}
		raw, ok := asBytes(value)
		if !ok {
			return errAnswer
		}
		bytes += len(raw)
		if bytes > gpp.MaxFrameBytes || len(out) > 20000 {
			return errObject
		}
		if err := budget.Spend(raw); err != nil {
			return err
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
	var decoded jsonbudget.Budget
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
		items, err := objects(ctx, tx, &decoded, stmt, schema, pattern, q.table, detail)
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
				// A login may see an object without the right to read its
				// definition, and the object is listed without it. A driver
				// failure closed the connection, so the call fails rather
				// than report a success without this definition and the
				// ones after it.
				if q.kind == "mysql" {
					definition, err := q.mysqlDefinition(ctx, tx, kind, sch, name)
					if errors.Is(err, errDriverFailed) {
						return empty, err
					}
					if err == nil && definition != "" {
						obj["definition"] = definition
					}
				}
				if q.kind == "oracle" {
					var value any
					err := tx.QueryRowContext(ctx, "SELECT DBMS_METADATA.GET_DDL(:1,:2,:3) FROM DUAL", strings.ToUpper(kind), name, sch).Scan(&value)
					if errors.Is(err, errDriverFailed) {
						return empty, err
					}
					if ddl, ok := asText(value); err == nil && ok {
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
	// full is set once a table is left out of the list. Every later table is
	// left out too, so the list ends where it stops being complete.
	cut, full := false, false
	seen, size := 0, 0
	// keep reports whether n more bytes fit what the listing may keep, and
	// counts them if they do. The listing is encoded, and may grow several
	// times, only after the last row. Rows it leaves out, by policy or past
	// the limit, count for nothing.
	keep := func(n int) bool {
		if size+n > gpp.MaxFrameBytes/2 {
			cut = true
			return false
		}
		size += n
		return true
	}
	err := scan(ctx, tx, stmt, func(rs *sql.Rows) error {
		seen++
		if seen > 20000 {
			cut = true
			return nil
		}
		var row [5]any // schema, name, kind, estimated rows, comment
		if err := rs.Scan(&row[0], &row[1], &row[2], &row[3], &row[4]); err != nil {
			return err
		}
		schema, ok := asText(row[0])
		name, okName := optional(row[1], asText)
		kind, okKind := optional(row[2], asText)
		estimate, okEstimate := optional(row[3], asCount)
		comment, okComment := optional(row[4], asText)
		if !ok || !okName || !okKind || !okEstimate || !okComment {
			return errAnswer
		}
		if !q.allowed(schema, "") {
			return nil
		}
		// table reports whether the row names a table the list may show.
		table := name != nil && kind != nil && q.allowed(schema, *name)
		entry := counts[schema]
		if entry == nil {
			if !keep(len(schema)) {
				// The table is left out with its schema.
				full = full || table
				return nil
			}
			entry = object{"name": schema, "tables": 0, "views": 0}
			counts[schema] = entry
			schemas = append(schemas, entry)
		}
		if !table {
			return nil
		}
		key := "tables"
		if strings.Contains(*kind, "view") {
			key = "views"
		}
		entry[key] = entry[key].(int) + 1
		full = full || len(tables) >= q.limit || !keep(len(schema)+len(*name)+len(*kind)+length(comment))
		if full {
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

// optional reads a value of a nullable column with read, and returns nil for
// NULL.
func optional[T any](value any, read func(any) (T, bool)) (*T, bool) {
	if value == nil {
		return nil, true
	}
	v, ok := read(value)
	return &v, ok
}

// length returns the length of an optional catalog value.
func length(s *string) int {
	if s == nil {
		return 0
	}
	return len(*s)
}

// deref returns an optional value, or the zero value for NULL.
func deref[T any](p *T) T {
	if p == nil {
		var zero T
		return zero
	}
	return *p
}

func (q query) remoteTable(ctx context.Context, tx *sql.Tx, queries map[string]string) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	out := object{}
	var decoded jsonbudget.Budget
	for _, key := range []string{"table", "columns", "primaryKey", "foreignKeys", "referencedBy", "indexes", "checks"} {
		rows, err := objects(ctx, tx, &decoded, queries[key], q.schema, q.table)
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
			var row [2]any // column name, default
			if err := rs.Scan(&row[0], &row[1]); err != nil {
				return err
			}
			name, ok := asText(row[0])
			value, okValue := optional(row[1], asText)
			if !ok || !okValue {
				return errAnswer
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
		if stmt := queries["issues"]; stmt != "" && !q.cockroach {
			issues, err := objects(ctx, tx, &decoded, stmt, q.schema, q.table)
			if err != nil {
				return empty, err
			}
			if limit := min(100, max(1, q.limit)); len(issues) > limit {
				h["truncated"] = true
				issues = issues[:limit]
			}
			h["issues"] = append(h["issues"].([]object), issues...)
			h["checkedIndexStatus"] = true
		}
		if err := q.indexStatistics(ctx, tx, h); err != nil {
			return empty, err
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
		// A panic in Columns, which cannot return an error, leaves Next to
		// report it.
		if err := rows.Err(); err != nil {
			return "", err
		}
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
