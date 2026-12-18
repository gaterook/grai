package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
)

func structured(value any, truncated bool) (gpp.ToolResult, error) {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > gpp.MaxFrameBytes/2 {
		return gpp.ToolResult{}, errObject
	}
	result := gpp.ToolResult{StructuredContent: raw, Truncated: truncated}
	if truncated {
		result.TruncatedReason = "row_limit"
	}
	return result, nil
}

func (q query) list(ctx context.Context, tx *sql.Tx) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	pattern := q.pattern
	if pattern == "" {
		pattern = "%"
	}
	stmt := "SELECT table_name, table_type FROM information_schema.tables WHERE table_schema=" + q.bind(1) + " AND table_name LIKE " + q.bind(2) + " AND table_type IN ('BASE TABLE','VIEW') ORDER BY table_name LIMIT 20001"
	var args = []any{q.schema, pattern}
	if q.kind == "sqlite" {
		stmt = `SELECT name, type FROM main.sqlite_schema WHERE type IN ('table','view') AND name NOT LIKE 'sqlite\_%' ESCAPE '\' AND name LIKE ? ORDER BY name LIMIT 20001`
		args = []any{pattern}
	}
	rows, err := tx.QueryContext(ctx, stmt, args...)
	if err != nil {
		return empty, err
	}
	defer rows.Close()
	var tables, views int
	items := make([]map[string]any, 0)
	for rows.Next() {
		var name, kind string
		if err := rows.Scan(&name, &kind); err != nil {
			return empty, err
		}
		if len(name) > 4096 {
			return empty, errObject
		}
		if strings.EqualFold(kind, "view") {
			kind = "view"
			views++
		} else {
			kind = "table"
			tables++
		}
		if len(items) < q.limit {
			items = append(items, map[string]any{"name": name, "kind": kind, "schema": q.schema, "estimatedRows": nil})
		}
	}
	if err := rows.Err(); err != nil {
		return empty, err
	}
	cut := tables+views > len(items)
	schemas := []map[string]any{{"name": q.schema, "tables": tables, "views": views}}
	return structured(map[string]any{"schemas": schemas, "tables": items, "truncated": cut}, cut)
}

type column struct {
	Name     string  `json:"name"`
	Type     string  `json:"type"`
	Nullable bool    `json:"nullable"`
	Default  *string `json:"default,omitempty"`
}

// Resolve ordinary tables before executing. SQLite can otherwise silently
// interpret a quoted missing column as a string literal. Views and virtual
// tables have a different execution surface and are outside the pilot.
func (q query) metadata(ctx context.Context, tx *sql.Tx) ([]column, []string, error) {
	var valid int
	var err error
	var stmt string
	args := []any{q.schema, q.table}
	switch q.kind {
	case "sqlite":
		args = []any{q.table}
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM main.sqlite_schema WHERE name=? COLLATE NOCASE AND type='table' AND sql LIKE 'CREATE TABLE %'`, args...).Scan(&valid)
		stmt = `SELECT name,type,"notnull"=0 AND pk=0,dflt_value,pk FROM pragma_table_info(?, 'main') ORDER BY cid LIMIT 513`
	case "postgres":
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relname=$2 AND c.relkind='r' AND NOT c.relhassubclass`, args...).Scan(&valid)
		stmt = `SELECT column_name, data_type, is_nullable='YES', column_default, 0 FROM information_schema.columns WHERE table_schema=$1 AND table_name=$2 ORDER BY ordinal_position LIMIT 513`
	case "mysql":
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM information_schema.tables WHERE table_schema=? AND table_name=? AND table_type='BASE TABLE' AND engine='InnoDB'`, args...).Scan(&valid)
		stmt = `SELECT column_name,column_type,is_nullable='YES',column_default,0 FROM information_schema.columns WHERE table_schema=? AND table_name=? ORDER BY ordinal_position LIMIT 513`
	}
	if err != nil {
		return nil, nil, errObject
	}
	rows, err := tx.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var columns []column
	var primary = []string{}
	for rows.Next() {
		var col column
		var pk int
		if err := rows.Scan(&col.Name, &col.Type, &col.Nullable, &col.Default, &pk); err != nil {
			return nil, nil, err
		}
		if len(columns) >= 512 || pk < 0 || pk > 512 || len(col.Name)+len(col.Type) > 4096 {
			return nil, nil, errObject
		}
		if col.Default != nil && len(*col.Default) > 4096 {
			col.Default = nil
		}
		if pk > 0 {
			for len(primary) < pk {
				primary = append(primary, "")
			}
			primary[pk-1] = col.Name
		}
		columns = append(columns, col)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	if len(columns) == 0 {
		return nil, nil, errObject
	}
	for _, name := range q.columns {
		found := false
		for _, col := range columns {
			if col.Name == name || q.kind != "postgres" && strings.EqualFold(col.Name, name) {
				found = true
				break
			}
		}
		if !found {
			return nil, nil, errObject
		}
	}
	return columns, primary, nil
}

func (q query) describe(ctx context.Context, tx *sql.Tx) (gpp.ToolResult, error) {
	cols, pk, err := q.metadata(ctx, tx)
	if err != nil {
		return gpp.ToolResult{}, err
	}
	out := map[string]any{"schema": q.schema, "name": q.table, "kind": "table", "columns": cols}
	if q.kind == "sqlite" {
		out["primaryKey"] = pk
		indexes, err := tx.QueryContext(ctx, `SELECT name,"unique",origin='pk' FROM pragma_index_list(?, 'main') ORDER BY seq LIMIT 513`, q.table)
		if err != nil {
			return gpp.ToolResult{}, err
		}
		defer indexes.Close()
		idx := []map[string]any{}
		for indexes.Next() {
			var name string
			var unique, primary bool
			if err := indexes.Scan(&name, &unique, &primary); err != nil {
				return gpp.ToolResult{}, err
			}
			if len(idx) >= 512 || len(name) > 4096 {
				return gpp.ToolResult{}, errObject
			}
			idx = append(idx, map[string]any{"name": name, "unique": unique, "primary": primary})
		}
		if err := indexes.Err(); err != nil {
			return gpp.ToolResult{}, err
		}
		out["indexes"] = idx
		refs, err := tx.QueryContext(ctx, `SELECT id,"table","from","to" FROM pragma_foreign_key_list(?, 'main') ORDER BY id,seq LIMIT 513`, q.table)
		if err != nil {
			return gpp.ToolResult{}, err
		}
		defer refs.Close()
		keys := []map[string]any{}
		var previous = -1
		var count int
		for refs.Next() {
			var id int
			var name, from string
			var to *string
			if err := refs.Scan(&id, &name, &from, &to); err != nil {
				return gpp.ToolResult{}, err
			}
			count++
			if count > 512 || id < 0 {
				return gpp.ToolResult{}, errObject
			}
			if id != previous {
				keys = append(keys, map[string]any{"refSchema": "main", "refTable": name, "columns": []string{}, "refColumns": []string{}})
				previous = id
			}
			key := keys[len(keys)-1]
			key["columns"] = append(key["columns"].([]string), from)
			if to != nil {
				key["refColumns"] = append(key["refColumns"].([]string), *to)
			}
		}
		if err := refs.Err(); err != nil {
			return gpp.ToolResult{}, err
		}
		out["foreignKeys"] = keys
	}
	return structured(out, false)
}

func (q query) run(ctx context.Context, tx *sql.Tx, limits gpp.Limits) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	if q.table != "" {
		if _, _, err := q.metadata(ctx, tx); err != nil {
			return empty, err
		}
	}
	rows, err := tx.QueryContext(ctx, q.statement, q.values...)
	if err != nil {
		return empty, err
	}
	defer rows.Close()
	types, err := rows.ColumnTypes()
	if err != nil {
		return empty, err
	}
	if len(types) > 512 {
		return empty, errObject
	}
	table := &gpp.Table{Rows: []any{}}
	for _, t := range types {
		col := gpp.Column{Name: t.Name(), Type: t.DatabaseTypeName(), SourceSchema: q.schema, SourceTable: q.table}
		if q.table != "" {
			col.SourceColumn = col.Name
		}
		if len(q.origin) == len(types) {
			original := q.origin[len(table.Columns)]
			if original.Type == "" {
				original.Type = col.Type
			}
			col = original
		}
		table.Columns = append(table.Columns, col)
	}
	n, err := json.Marshal(table.Columns)
	if err != nil || len(n) > gpp.MaxFrameBytes/4 {
		return empty, errObject
	}
	left := min(limits.MaxResponseBytes, int64(gpp.MaxFrameBytes/2)) - int64(len(n))
	reason := ""
	for rows.Next() {
		if len(table.Rows) >= q.limit {
			reason = "row_limit"
			break
		}
		values := make([]any, len(types))
		dest := make([]any, len(types))
		for i := range values {
			dest[i] = &values[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return empty, err
		}
		for i, value := range values {
			switch v := value.(type) {
			case []byte:
				if !utf8.Valid(v) || strings.EqualFold(types[i].DatabaseTypeName(), "BLOB") {
					values[i] = fmt.Sprintf("[binary: %d bytes]", len(v))
				} else {
					values[i] = string(v)
				}
			case int64:
				// The core decodes table cells through encoding/json.
				if v > 1<<53-1 || v < -(1<<53-1) {
					values[i] = strconv.FormatInt(v, 10)
				}
			case float64:
				if math.IsInf(v, 0) || math.IsNaN(v) {
					return empty, errObject
				}
			case time.Time:
				values[i] = v.Format(time.RFC3339Nano)
			case string, bool, nil:
			default:
				return empty, fmt.Errorf("unsupported SQL result type %T", v)
			}
			if text, ok := values[i].(string); ok && (int64(len(text)) > left || limits.MaxCellChars > 0 && utf8.RuneCountInString(text) > limits.MaxCellChars) {
				reason = "size_limit"
				break
			}
		}
		if reason != "" {
			break
		}
		encoded, err := json.Marshal(values)
		if err != nil {
			return empty, err
		}
		left -= int64(len(encoded) + 1)
		if left < 0 {
			reason = "size_limit"
			break
		}
		table.Rows = append(table.Rows, values)
	}
	if err := rows.Err(); err != nil {
		return empty, err
	}
	// The core masks cells using source metadata, then renders the single
	// masked table into both structured and text responses.
	return gpp.ToolResult{Table: table, Truncated: reason != "", TruncatedReason: reason}, nil
}
