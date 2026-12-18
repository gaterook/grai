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

func (q query) run(ctx context.Context, tx *sql.Tx, limits gpp.Limits) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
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
		if q.kind == "mysql" {
			alias, name, ok := strings.Cut(col.Name, ".")
			if ok {
				if ref, found := q.aliases[alias]; found {
					col.SourceTable = ref.name
					col.SourceSchema = ref.schema
					col.SourceColumn = name
					col.Name = name
				}
			}
		}
		if len(q.origin) == len(types) {
			original := q.origin[len(table.Columns)]
			if original.Name == "" {
				original.Name = col.Name
			}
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
