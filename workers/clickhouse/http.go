package clickhouse

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

type result struct {
	Meta       []gpp.Column
	Data       [][]any
	Statistics struct {
		Elapsed float64
		Rows    any `json:"rows_read"`
	}
}

const lost = worker.PublicError("The ClickHouse write outcome is unknown. Check the table before retrying.")

func (s statement) send(ctx context.Context, session worker.Session, p gpp.ExecuteParams, id string, replace bool) (result, error) {
	var r result
	q := url.Values{"default_format": {"JSONCompact"}, "max_execution_time": {strconv.Itoa(s.Options.MaxExecutionSeconds)}, "max_result_rows": {strconv.Itoa(s.limit + 1)}, "result_overflow_mode": {"break"}}
	if s.Database != "" {
		q.Set("database", s.Database)
	}
	if s.tool == execute {
		q.Set("wait_end_of_query", "1")
	} else {
		q.Set("readonly", "1")
		q.Set("allow_ddl", "0")
	}
	if id != "" {
		q.Set("query_id", id)
	}
	if replace {
		q.Set("replace_running_query", "1")
	}
	for k, v := range s.params {
		q.Set("param_"+k, v)
	}
	req, err := http.NewRequestWithContext(ctx, "POST", s.base+"?"+q.Encode(), strings.NewReader(s.sql))
	if err != nil {
		return r, bad
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	req.Header.Set("X-ClickHouse-User", s.User)
	if slices.Contains(p.Connection.SecretFields, "/password") {
		pw, err := session.Secret(ctx, "/password")
		if err != nil {
			return r, worker.PublicError("ClickHouse password unavailable.")
		}
		req.Header.Set("X-ClickHouse-Key", pw)
	}
	resp, err := session.Do(req)
	if err != nil {
		if s.tool == execute {
			return r, lost
		}
		return r, worker.PublicError("Could not reach ClickHouse.")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		code, _ := strconv.Atoi(resp.Header.Get("X-ClickHouse-Exception-Code"))
		if code == 0 && resp.StatusCode >= 500 && s.tool == execute {
			return r, lost
		}
		return r, worker.PublicError(fmt.Sprintf("ClickHouse refused the request (HTTP %d, code %d).", resp.StatusCode, code))
	}
	n := p.Limits.MaxResponseBytes
	if n <= 0 || n > 3<<20 {
		n = 3 << 20
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, n+1))
	if s.tool == execute {
		if err != nil || len(strings.TrimSpace(string(data))) != 0 {
			return r, lost
		}
		return r, nil
	}
	if err != nil || int64(len(data)) > n || decode(data, &r) != nil || len(r.Meta) == 0 {
		return r, worker.PublicError("Invalid or oversized ClickHouse response.")
	}
	for _, row := range r.Data {
		if len(row) != len(r.Meta) {
			return r, worker.PublicError("Malformed JSONCompact row.")
		}
	}
	return r, nil
}

func table(columns []gpp.Column, data [][]any, limit int, info obj) gpp.ToolResult {
	rows := make([]any, 0, min(len(data), limit))
	for _, row := range data[:cap(rows)] {
		rows = append(rows, row)
	}
	r := gpp.ToolResult{Table: &gpp.Table{Columns: columns, Rows: rows}, Truncated: len(data) > limit}
	if r.Truncated {
		r.TruncatedReason = "row_limit"
	}
	if info == nil {
		info = obj{"rows": rows}
	} else {
		info["rowCount"] = len(rows)
		info["truncated"] = r.Truncated
	}
	r.StructuredContent = raw(info)
	return r
}
func (s statement) result(r result) gpp.ToolResult {
	info := obj{}
	if s.tool == query {
		names, types := []string{}, []string{}
		for _, col := range r.Meta {
			names = append(names, col.Name)
			types = append(types, col.Type)
		}
		info["columns"] = names
		info["types"] = types
		info["rows"] = r.Data[:min(len(r.Data), s.limit)]
		info["elapsedMs"] = int64(r.Statistics.Elapsed * 1000)
		info["rowsRead"] = r.Statistics.Rows
		info["truncatedReason"] = nil
		if len(r.Data) > s.limit {
			info["truncatedReason"] = "row_limit"
		}
	} else if s.tool == listTables {
		info["database"] = s.Database
	}
	return table(r.Meta, r.Data, s.limit, info)
}
func reply(x any, msg string) gpp.ToolResult {
	return gpp.ToolResult{Content: []gpp.Content{gpp.TextContent(msg)}, StructuredContent: raw(x)}
}
func (s statement) description(ctx context.Context, session worker.Session, p gpp.ExecuteParams) (gpp.ToolResult, error) {
	about := s
	about.sql = "SELECT engine, sorting_key, partition_key, primary_key, total_rows, total_bytes, comment FROM system.tables WHERE database = {db:String} AND name = {tbl:String}"
	about.limit = 1
	r, err := about.send(ctx, session, p, "", false)
	if err != nil {
		return gpp.ToolResult{}, err
	}
	if len(r.Data) == 0 || len(r.Data[0]) < 7 {
		return gpp.ToolResult{IsError: true, Content: []gpp.Content{gpp.TextContent("Table not found or not visible to this user.")}}, nil
	}
	t := r.Data[0]
	out := obj{"database": s.Database, "table": s.params["tbl"], "engine": t[0], "sortingKey": t[1], "partitionKey": t[2], "primaryKey": t[3], "totalRows": t[4], "totalBytes": t[5], "comment": t[6]}
	for _, k := range []string{"totalRows", "totalBytes"} {
		if n, err := strconv.ParseInt(text(out[k]), 10, 64); err == nil {
			out[k] = n
		}
	}
	r, err = s.send(ctx, session, p, "", false)
	if err != nil {
		return gpp.ToolResult{}, err
	}
	cols := []obj{}
	lines := []string{s.Database + "." + s.params["tbl"] + " · " + text(t[0])}
	for _, row := range r.Data {
		if len(row) < 7 {
			return gpp.ToolResult{}, bad
		}
		flag := func(v any) bool { return v == true || v == json.Number("1") || v == "1" }
		cols = append(cols, obj{"name": row[0], "type": row[1], "defaultKind": row[2], "defaultExpression": row[3], "comment": row[4], "inSortingKey": flag(row[5]), "inPrimaryKey": flag(row[6])})
		lines = append(lines, text(row[0])+" "+text(row[1]))
	}
	out["columns"] = cols
	return reply(out, strings.Join(lines, "\n")), nil
}
