package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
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

// escapedLength returns the length of s once encoding/json has escaped it,
// without its quotes and without copying s. encoding/json writes U+FFFD in
// place of a byte that is not UTF-8.
func escapedLength(s string) int {
	n := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"' || c == '\\' || c == '\b' || c == '\f' || c == '\n' || c == '\r' || c == '\t':
				n += 2
			case c < 0x20 || c == '<' || c == '>' || c == '&':
				n += 6
			default:
				n++
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			n += len("\ufffd")
		case r == '\u2028' || r == '\u2029':
			n += 6
		default:
			n += size
		}
		i += size
	}
	return n
}

// floatCell is the cell of a floating-point number. A number of a column that
// holds 32 bits reads as the shortest decimal that is the same 32-bit number,
// 0.1 rather than the 0.10000000149011612 that float64 would write, unless 32
// bits cannot hold it. JSON has no infinity or NaN, so they read as the text
// PostgreSQL writes.
func floatCell(f float64, single bool) any {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	case single && float64(float32(f)) == f:
		f, _ = strconv.ParseFloat(strconv.FormatFloat(f, 'g', -1, 32), 64)
	}
	return f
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
		// A panic in a method that reports a column's type, which cannot
		// return an error, leaves the rows' next call to report it.
		if err := rows.Close(); errors.Is(err, errDriverFailed) {
			return empty, err
		}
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
	// Names come from the server. Measure them as encoding will write them,
	// where a control byte takes six bytes, before encoding them.
	size := 0
	for _, col := range table.Columns {
		size += escapedLength(col.Name) + escapedLength(col.Type) + escapedLength(col.SourceSchema) + escapedLength(col.SourceTable) + escapedLength(col.SourceColumn)
	}
	if size > gpp.MaxFrameBytes/4 {
		return empty, errObject
	}
	n, err := json.Marshal(table.Columns)
	if err != nil || len(n) > gpp.MaxFrameBytes/4 {
		return empty, errObject
	}
	left := min(limits.MaxResponseBytes, int64(gpp.MaxFrameBytes/2)) - int64(len(n))
	reason := ""
	for rows.Next() {
		// rows.Next has read the whole row. The checks below bound what the
		// result keeps of all rows, so the read budget only bounds each row.
		q.budget.Renew()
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
			// A value that becomes text only here gets the cell limit and
			// what the response may still take, so that it writes no more
			// of its text than it needs to tell whether the cell fits.
			if cell, ok := q.driverCell(types[i].DatabaseTypeName(), value, limits.MaxCellChars, left); ok {
				value, values[i] = cell, cell
			}
			switch v := value.(type) {
			case []byte:
				if !utf8.Valid(v) || strings.EqualFold(types[i].DatabaseTypeName(), "BLOB") {
					values[i] = fmt.Sprintf("[binary: %d bytes]", len(v))
				} else if int64(len(v)) > left || limits.MaxCellChars > 0 && utf8.RuneCount(v) > limits.MaxCellChars {
					// Measure text before copying it: the check below
					// would drop it anyway.
					reason = "size_limit"
				} else {
					values[i] = string(v)
				}
			case int64:
				// The core decodes table cells through encoding/json.
				if v > 1<<53-1 || v < -(1<<53-1) {
					values[i] = strconv.FormatInt(v, 10)
				}
			case float32:
				values[i] = floatCell(float64(v), true)
			case float64:
				if math.IsInf(v, 0) || math.IsNaN(v) {
					values[i] = floatCell(v, false)
				}
			case time.Time:
				values[i] = v.Format(time.RFC3339Nano)
			case string, bool, nil:
			default:
				return empty, fmt.Errorf("unsupported SQL result type %T", v)
			}
			if text, ok := values[i].(string); ok && (int64(len(text)) > left || limits.MaxCellChars > 0 && utf8.RuneCountInString(text) > limits.MaxCellChars) {
				reason = "size_limit"
			}
			if reason != "" {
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
	if q.tool == "sql_execute" && q.kind != "sqlite" {
		// A change commits only after its statement has run to the end. Read
		// the RETURNING rows the result leaves out here, one budget per row,
		// rather than in rows.Close with one budget for all of them. SQLite
		// makes every change in the first step and keeps the rows in memory.
		for rows.Next() {
			q.budget.Renew()
		}
	}
	if err := rows.Err(); err != nil {
		if !oversized(err, q.budget) {
			return empty, err
		}
		// Keep the rows read before a row larger than the worker reads. A
		// change fails instead and rolls back, and so does a result that
		// would keep no row at all.
		if q.tool == "sql_execute" || len(table.Rows) == 0 {
			return empty, errTooLarge
		}
		reason = "size_limit"
	}
	// The core masks cells using source metadata, then renders the single
	// masked table into both structured and text responses.
	return gpp.ToolResult{Table: table, Truncated: reason != "", TruncatedReason: reason}, nil
}
