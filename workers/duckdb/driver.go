package duckdb

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/localpath"
	"github.com/gaterook/grai/internal/worker"
)

type obj = map[string]any

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
func Drivers() map[string]worker.Driver {
	return map[string]worker.Driver{"duckdb": {Tools: []string{query, list, describe, execute}, Classify: classify, Preview: preview, Test: probe, Execute: run, Suggest: suggest}}
}
func classify(p gpp.ClassifyParams) gpp.Classification {
	q, err := build(p.Connection, p.Call.Tool, p.Call.Arguments, false)
	if err != nil || p.Call.Template != nil {
		rule := "read-only"
		if err == fileDenied || errors.Is(err, localpath.ErrRefused) {
			rule = "config"
		} else if p.Call.Tool == execute {
			rule = "change"
		}
		if err == nil {
			err = invalid
		}
		return gpp.Classification{Kind: gpp.ClassificationDeny, RuleID: p.Policy.Rule(rule), Reason: err.Error()}
	}
	if p.Call.Tool != execute {
		return gpp.Classification{Kind: gpp.ClassificationRead}
	}
	return gpp.Classification{Kind: gpp.ClassificationMutation, Reason: q.verb + " " + q.target + " changes " + p.Connection.Name + ".", Facts: raw(obj{"statement": q.verb, "target": q.target})}
}
func preview(p gpp.DescribeActionParams) gpp.ActionPreview {
	a := gpp.ActionPreview{Kind: "TEXT", Language: "text", Text: string(p.Call.Arguments), Summary: p.Call.Tool + " on " + p.Connection.Name, Target: p.Connection.Name}
	q, err := build(p.Connection, p.Call.Tool, p.Call.Arguments, false)
	if err != nil {
		return a
	}
	a.Target += " · " + q.config.target()
	a.Fields = []gpp.ActionField{{Label: "Limits", Value: fmt.Sprintf("%d MB, %d threads, %d ms", q.Options.MemoryLimitMB, q.Options.Threads, q.Options.StatementTimeoutMs)}}
	if p.Call.Tool == list || p.Call.Tool == describe {
		a.Payload = p.Call.Arguments
		return a
	}
	a.Kind = "SQL"
	a.Language = "sql"
	a.Text = q.SQL
	a.AuditFacets = map[string]string{"statement": q.verb}
	if p.Call.Tool == execute {
		a.Payload = raw(obj{"sql": q.SQL})
		a.AuditFacets["tables"] = q.target
		a.Warnings = []string{"This statement changes the database file."}
		a.Summary = q.verb + " " + q.target + " on " + p.Connection.Name
	} else {
		a.Payload = raw(obj{"sql": q.SQL, "limit": q.Limit})
	}
	return a
}

// fileMessage is the message of a file that cannot be used: a refused local
// path keeps its own, which says what to choose instead.
func fileMessage(err error) string {
	if errors.Is(err, localpath.ErrRefused) {
		return err.Error()
	}
	return fileDenied.Error()
}

func probe(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.TestResult {
	start := time.Now()
	fail := func(err error) gpp.TestResult {
		return gpp.TestResult{Error: &gpp.TestError{Code: "file", Message: fileMessage(err)}}
	}
	c, err := settings(p.Connection)
	if err != nil {
		return fail(err)
	}
	ctx, cancel := c.deadline(ctx, p.Limits)
	defer cancel()
	db, real, err := c.open(ctx, s, false)
	if err != nil {
		return fail(err)
	}
	defer db.Close()
	var version string
	var tables, views int
	if db.QueryRowContext(ctx, `SELECT version(), (SELECT count(*) FROM duckdb_tables() WHERE database_name=current_database() AND NOT internal), (SELECT count(*) FROM duckdb_views() WHERE database_name=current_database() AND NOT internal)`).Scan(&version, &tables, &views) != nil {
		return fail(fileDenied)
	}
	fi, err := os.Stat(real)
	if err != nil {
		return fail(fileDenied)
	}
	// The mode bits say whether approved changes could write the file and
	// its write-ahead log beside it: a probe may run in a worker that may
	// not write them, so opening the file for writing would not tell.
	dir, err := os.Stat(filepath.Dir(real))
	writable := err == nil && fi.Mode().Perm()&0o222 != 0 && dir.Mode().Perm()&0o222 != 0
	level := "READ"
	if writable {
		level = "WRITE"
	}
	details := obj{"file": obj{"name": filepath.Base(c.File), "sizeBytes": fi.Size()}, "duckdbVersion": version, "tables": tables, "views": views, "dataFolders": len(c.DataFolders), "memoryLimitMb": c.Options.MemoryLimitMB, "threads": c.Options.Threads, "writable": writable, "totalMs": time.Since(start).Milliseconds()}
	return gpp.TestResult{OK: true, ServerVersion: "DuckDB " + version, Details: raw(details), Permissions: &gpp.TestPermissions{Level: level}, MetadataUpdate: raw(obj{"serverVersion": "DuckDB " + version}), LatencyMs: time.Since(start).Milliseconds(), Checks: []gpp.TestCheck{{Name: "Open database", OK: true}}}
}
func suggest(_ context.Context, s worker.Session, p gpp.SuggestParams) gpp.Suggestions {
	result := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	c, err := settings(p.Connection)
	if err != nil {
		result.Notes = []string{fileMessage(err)}
		return result
	}
	real, err := localpath.Resolve(c.File, localpath.FollowLocalLinks)
	if errors.Is(err, localpath.ErrRefused) {
		result.Notes = []string{err.Error()}
	}
	if err != nil {
		return result
	}
	// Only a regular file outside the sensitive roots is offered; a FIFO
	// or a device is never opened.
	if fi, err := os.Lstat(real); err == nil && fi.Mode().IsRegular() && s.Protected.CheckFile(real) == nil {
		result.Fields["/file"] = gpp.SuggestedField{Value: c.File, Source: "local file", Options: []gpp.SuggestedOption{{Value: c.File, Label: filepath.Base(c.File)}}}
	}
	return result
}
func value(v any, chars int) any {
	switch x := v.(type) {
	case []byte:
		return "0x" + hex.EncodeToString(x[:min(len(x), 256)])
	case int64:
		if x > 1<<53 || x < -(1<<53) {
			return fmt.Sprint(x)
		}
	case uint64:
		if x > 1<<53 {
			return fmt.Sprint(x)
		}
	case *big.Int:
		if x.BitLen() > 53 {
			return x.String()
		}
		return x.Int64()
	case time.Time:
		return x.Format(time.RFC3339Nano)
	case string:
		if chars > 0 && len(x) > chars && len([]rune(x)) > chars {
			return string([]rune(x)[:chars]) + "…"
		}
	case []any:
		for i, y := range x {
			x[i] = value(y, chars)
		}
	case obj:
		for k, y := range x {
			x[k] = value(y, chars)
		}
	case fmt.Stringer:
		return x.String()
	}
	return v
}

func answer(rows *sql.Rows, limit int, lim gpp.Limits, drain bool) (gpp.ToolResult, int64, error) {
	defer rows.Close()
	var out gpp.ToolResult
	cols, err := rows.ColumnTypes()
	if err != nil {
		return out, 0, invalid
	}
	t := &gpp.Table{Rows: []any{}}
	for _, col := range cols {
		t.Columns = append(t.Columns, gpp.Column{Name: col.Name(), Type: col.DatabaseTypeName()})
	}
	var total int64
	budget := lim.MaxResponseBytes
	if budget <= 0 || budget > 3<<20 {
		budget = 3 << 20
	}
	for rows.Next() {
		total++
		if total > int64(limit) || out.Truncated {
			if !out.Truncated {
				out.Truncated = true
				out.TruncatedReason = "row_limit"
			}
			if !drain {
				break
			}
			continue
		}
		vals, dst := make([]any, len(cols)), make([]any, len(cols))
		for i := range vals {
			dst[i] = &vals[i]
		}
		if rows.Scan(dst...) != nil {
			return out, 0, invalid
		}
		for i, v := range vals {
			vals[i] = value(v, lim.MaxCellChars)
		}
		b, err := json.Marshal(vals)
		if err != nil {
			return out, 0, invalid
		}
		budget -= int64(len(b) + 1)
		if budget < 0 {
			out.Truncated = true
			out.TruncatedReason = "byte_limit"
			if !drain {
				break
			}
			continue
		}
		t.Rows = append(t.Rows, vals)
	}
	if rows.Err() != nil {
		return out, 0, invalid
	}
	out.Table = t
	return out, total, nil
}
func run(ctx context.Context, s worker.Session, p gpp.ExecuteParams) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	q, err := build(p.Connection, p.Tool, p.Arguments, true)
	if err != nil {
		return empty, err
	}
	if p.Template != nil {
		return empty, unsafeSQL
	}
	writing := p.Tool == execute
	if writing {
		var approved args
		if !p.Approved || json.Unmarshal(p.ApprovedPayload, &approved) != nil || approved.SQL != q.SQL {
			return empty, worker.PublicError("The SQL statement requires a matching approval.")
		}
	}
	if p.Limits.MaxRows > 0 {
		q.Limit = min(q.Limit, p.Limits.MaxRows)
	}
	ctx, cancel := q.deadline(ctx, p.Limits)
	defer cancel()
	db, _, err := q.open(ctx, s, writing)
	if err != nil {
		return empty, err
	}
	defer db.Close()
	switch p.Tool {
	case list:
		return q.tables(ctx, db, p.Limits)
	case describe:
		return q.describe(ctx, db, p.Limits)
	}
	if err := verify(ctx, db, q.SQL, writing); err != nil {
		return empty, err
	}
	if !writing {
		rows, err := db.QueryContext(ctx, q.SQL)
		if err != nil {
			return empty, invalid
		}
		out, _, err := answer(rows, q.Limit, p.Limits, false)
		return out, err
	}
	start := time.Now()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return empty, invalid
	}
	defer tx.Rollback()
	info := obj{"statement": q.verb, "target": q.target}
	if q.returning {
		rows, err := tx.QueryContext(ctx, q.SQL)
		if err != nil {
			return empty, invalid
		}
		out, count, err := answer(rows, q.Limit, p.Limits, true)
		if err != nil {
			return empty, err
		}
		names := []string{}
		for _, col := range out.Table.Columns {
			names = append(names, col.Name)
		}
		info["columns"] = names
		info["returned"] = out.Table.Rows
		info["rowsChanged"] = count
		info["truncated"] = out.Truncated
	} else {
		res, err := tx.ExecContext(ctx, q.SQL)
		if err != nil {
			return empty, invalid
		}
		if n, err := res.RowsAffected(); err == nil {
			info["rowsChanged"] = n
		} else {
			info["rowsChanged"] = nil
		}
	}
	if err := tx.Commit(); err != nil {
		return empty, worker.PublicError("The commit outcome is unknown. Verify the database before retrying.")
	}
	info["elapsedMs"] = time.Since(start).Milliseconds()
	return gpp.ToolResult{StructuredContent: raw(info), Content: []gpp.Content{gpp.TextContent(q.verb + " " + q.target + " completed.")}}, nil
}

const objects = `SELECT schema_name AS "schema", table_name AS "name", 'table' AS kind, estimated_size AS estimated_rows, column_count AS "columns", comment,sql FROM duckdb_tables() WHERE database_name=current_database() AND NOT internal AND NOT temporary UNION ALL SELECT schema_name, view_name, 'view', NULL, column_count, comment,sql FROM duckdb_views() WHERE database_name=current_database() AND NOT internal AND NOT temporary`

func (q plan) tables(ctx context.Context, db *sql.DB, lim gpp.Limits) (gpp.ToolResult, error) {
	stmt := `SELECT * EXCLUDE(sql) FROM (` + objects + `) t WHERE true`
	var args []any
	if q.Schema != "" {
		stmt += ` AND lower("schema")=lower(?)`
		args = append(args, q.Schema)
	}
	if q.Like != "" {
		stmt += ` AND "name" ILIKE ?`
		args = append(args, q.Like)
	}
	rows, err := db.QueryContext(ctx, stmt+` ORDER BY "schema","name" LIMIT ?`, append(args, q.Limit+1)...)
	if err != nil {
		return gpp.ToolResult{}, invalid
	}
	out, _, err := answer(rows, q.Limit, lim, false)
	if err == nil {
		out.StructuredContent = raw(obj{"rowCount": len(out.Table.Rows), "truncated": out.Truncated})
	}
	return out, err
}

func (q plan) describe(ctx context.Context, db *sql.DB, lim gpp.Limits) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	rows, err := db.QueryContext(ctx, `SELECT "schema","name",kind,estimated_rows,comment,sql FROM (`+objects+`) t WHERE lower("name")=lower(?) AND (?='' OR lower("schema")=lower(?)) LIMIT 2`, q.Table, q.Schema, q.Schema)
	if err != nil {
		return empty, invalid
	}
	result, _, err := answer(rows, 2, lim, false)
	if err != nil || len(result.Table.Rows) != 1 {
		return empty, worker.PublicError("Table not found or ambiguous. Specify its schema.")
	}
	row := result.Table.Rows[0].([]any)
	out := obj{"schema": row[0], "name": row[1], "kind": row[2], "estimatedRows": row[3], "comment": row[4], "sql": row[5], "primaryKey": []any{}}
	for _, part := range []struct {
		name, stmt, order string
		keys              []string
	}{
		{"columns", "column_name,data_type,is_nullable,column_default,comment FROM duckdb_columns()", "column_index", []string{"name", "type", "nullable", "default", "comment"}},
		{"constraints", "constraint_type,constraint_text,constraint_column_names FROM duckdb_constraints()", "constraint_index", []string{"type", "text"}},
		{"indexes", "index_name,is_unique,sql FROM duckdb_indexes()", "index_name", []string{"name", "unique", "sql"}},
	} {
		rows, err := db.QueryContext(ctx, "SELECT "+part.stmt+" WHERE database_name=current_database() AND schema_name=? AND table_name=? ORDER BY "+part.order+" LIMIT 2000", row[0], row[1])
		if err != nil {
			return empty, invalid
		}
		res, _, err := answer(rows, 2000, lim, false)
		if err != nil {
			return empty, err
		}
		items := []obj{}
		for _, entry := range res.Table.Rows {
			vals := entry.([]any)
			item := obj{}
			for i, key := range part.keys {
				item[key] = vals[i]
			}
			if part.name == "constraints" && vals[0] == "PRIMARY KEY" {
				out["primaryKey"] = vals[2]
			}
			items = append(items, item)
		}
		out[part.name] = items
	}
	return gpp.ToolResult{StructuredContent: raw(out), Content: []gpp.Content{gpp.TextContent(fmt.Sprint(row[0], ".", row[1]))}}, nil
}
