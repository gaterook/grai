package influxdb

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
	"io"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

type row struct {
	series      string
	tags, cells obj
}
type rows struct {
	data               []row
	cols, tags         []string
	types              map[string]string
	series             map[string]bool
	cut                string
	bytes, limit, cell int
}

func (x *rows) add(series string, tags obj, cols []string, cells obj) bool {
	if len(x.data) >= x.limit {
		x.cut = "row_limit"
		return false
	}
	sz := len(raw(cells)) + len(raw(tags)) + len(series)
	if sz > x.bytes {
		x.cut = "size_limit"
		return false
	}
	x.bytes -= sz
	if series != "" {
		x.series[series] = true
	}
	for _, k := range slices.Sorted(maps.Keys(tags)) {
		if !slices.Contains(x.tags, k) {
			x.tags = append(x.tags, k)
		}
	}
	for _, k := range cols {
		if !slices.Contains(x.cols, k) {
			x.cols = append(x.cols, k)
		}
		kind := ""
		switch v := cells[k].(type) {
		case string:
			kind = "string"
			if x.cell > 0 && len([]rune(v)) > x.cell {
				cells[k] = string([]rune(v)[:x.cell]) + "…"
			}
		case json.Number:
			kind = "integer"
			if strings.ContainsAny(string(v), ".eE") {
				kind = "float"
			} else if n, e := v.Int64(); e != nil || n < -9007199254740991 || n > 9007199254740991 {
				cells[k] = v.String()
			}
		case bool:
			kind = "boolean"
		}
		if k == "time" {
			kind = "timestamp"
		}
		if x.types[k] == "" {
			x.types[k] = kind
		}
	}
	x.data = append(x.data, row{series, tags, cells})
	return true
}
func (x rows) table() *gpp.Table {
	table := &gpp.Table{Columns: []gpp.Column{}, Rows: []any{}}
	named := len(x.series) > 1 || len(x.tags) > 0
	if named {
		key := "measurement"
		if slices.Contains(x.cols, key) {
			key = "_measurement"
		}
		table.Columns = append(table.Columns, gpp.Column{Name: key, Type: "string"})
	}
	for _, k := range x.tags {
		if !slices.Contains(x.cols, k) {
			table.Columns = append(table.Columns, gpp.Column{Name: k, Type: "tag"})
		}
	}
	for _, k := range x.cols {
		kind := x.types[k]
		if kind == "" {
			kind = "unknown"
		}
		table.Columns = append(table.Columns, gpp.Column{Name: k, Type: kind})
	}
	for _, row := range x.data {
		vals := []any{}
		if named {
			vals = append(vals, row.series)
		}
		for _, k := range x.tags {
			if !slices.Contains(x.cols, k) {
				vals = append(vals, row.tags[k])
			}
		}
		for _, k := range x.cols {
			vals = append(vals, row.cells[k])
		}
		table.Rows = append(table.Rows, vals)
	}
	return table
}
func (x rows) names(keys ...string) []string {
	out := []string{}
	for _, row := range x.data {
		for _, k := range keys {
			if v, ok := row.cells[k].(string); ok {
				out = append(out, v)
				break
			}
		}
	}
	return out
}
func (c client) run(language, db, q string, params obj, limit int) (rows, error) {
	x := rows{bytes: c.budget, cell: c.cell, limit: limit, types: map[string]string{}, series: map[string]bool{}}
	var req request
	if c.Version == "3" {
		body := obj{"q": q, "format": "jsonl"}
		if db != "" {
			body["db"] = db
		}
		if len(params) > 0 {
			body["params"] = params
		}
		req = post("/api/v3/query_"+language, nil, "application/json", raw(body))
	} else {
		form := url.Values{"q": {q}, "chunked": {"true"}, "chunk_size": {strconv.Itoa(min(10000, limit+1))}}
		if db != "" {
			form.Set("db", db)
		}
		if len(params) > 0 {
			form.Set("params", string(raw(params)))
		}
		req = post("/query", nil, "application/x-www-form-urlencoded", []byte(form.Encode()))
	}
	reply, e := c.send(req)
	if e != nil {
		return x, e
	}
	defer reply.Body.Close()
	if reply.StatusCode < 200 || reply.StatusCode >= 300 {
		return x, failure
	}
	data := io.LimitedReader{R: reply.Body, N: int64(min(32<<20, c.budget*2+(1<<20)))}
	d := json.NewDecoder(&data)
	d.UseNumber()
	for {
		if deadline, ok := c.ctx.Deadline(); ok && time.Until(deadline) < 500*time.Millisecond {
			x.cut = "time_limit"
			return x, nil
		}
		var b json.RawMessage
		if e := d.Decode(&b); e != nil {
			if data.N == 0 {
				x.cut = "size_limit"
				return x, nil
			}
			if e == io.EOF {
				return x, nil
			}
			return x, failure
		}
		if c.Version == "3" {
			// Price the whole row once before its fields are decoded.
			if e := jsonbudget.Check(b); e != nil {
				return x, e
			}
			// Preserve the server's column order rather than sorting map keys.
			fields := json.NewDecoder(bytes.NewReader(b))
			fields.UseNumber()
			if tok, e := fields.Token(); e != nil || tok != json.Delim('{') {
				return x, failure
			}
			cols := []string{}
			cells := obj{}
			for fields.More() {
				token, e := fields.Token()
				k, ok := token.(string)
				if e != nil || !ok || len(cols) > 4096 {
					return x, failure
				}
				var val any
				if fields.Decode(&val) != nil {
					return x, failure
				}
				cols = append(cols, k)
				cells[k] = val
			}
			if !x.add("", nil, cols, cells) {
				return x, nil
			}
			continue
		}
		var chunk struct {
			Error   any
			Results []struct {
				Error  any
				Series []struct {
					Name    string
					Tags    obj
					Columns []string
					Values  [][]any
				}
			}
		}
		if e := decode(b, &chunk); e != nil || chunk.Error != nil || chunk.Results == nil {
			if jsonbudget.Refused(e) {
				return x, e
			}
			return x, failure
		}
		for _, part := range chunk.Results {
			if part.Error != nil {
				return x, failure
			}
			for _, series := range part.Series {
				if len(series.Columns) > 4096 {
					return x, failure
				}
				for _, values := range series.Values {
					if len(values) != len(series.Columns) {
						return x, failure
					}
					cells := obj{}
					for i, k := range series.Columns {
						cells[k] = values[i]
					}
					if !x.add(series.Name, series.Tags, series.Columns, cells) {
						return x, nil
					}
				}
			}
		}
	}
}
func (c client) databases() ([]string, error) {
	c.budget = 4 << 20
	if c.Version == "3" {
		b, code, e := c.read(get("/api/v3/configure/database", url.Values{"format": {"json"}}), c.budget)
		if e == nil {
			var dbs []obj
			if e := decode(b, &dbs); e != nil {
				if jsonbudget.Refused(e) {
					return nil, e
				}
				return nil, failure
			}
			names := []string{}
			for _, d := range dbs {
				if n := str(d["iox::database"]); d["deleted"] != true && c.allows(n) {
					names = append(names, n)
				}
			}
			return names, nil
		}
		if code != 401 && code != 403 {
			return nil, e
		}
	}
	x, e := c.run("influxql", "", "SHOW DATABASES", nil, 1000)
	if e != nil {
		return nil, e
	}
	return slices.DeleteFunc(x.names("iox::database", "name"), func(db string) bool { return !c.allows(db) }), nil
}
func (c client) listMeasurementPage() (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	offset := 0
	if c.args["cursor"] != nil {
		handle, ok := strings.CutPrefix(str(c.args["cursor"]), "ifx1.")
		if !ok || handle == "" {
			return empty, invalid
		}
		b, e := c.session.Open(c.ctx, "influxdb", handle)
		var bound struct {
			Connection, Database, Tool string
			Offset                     int
		}
		if e != nil || json.Unmarshal(b, &bound) != nil || bound.Tool != c.tool || bound.Database != c.db || bound.Connection != c.conn.ID || bound.Offset <= 0 || bound.Offset > 1<<40 {
			return empty, invalid
		}
		offset = bound.Offset
	}
	lang, q, col := "influxql", "SHOW MEASUREMENTS", "name"
	if c.Version == "3" {
		lang, q, col = "sql", "SELECT table_name FROM information_schema.tables WHERE table_schema = 'iox' ORDER BY table_name", "table_name"
	}
	x, e := c.run(lang, c.db, fmt.Sprintf("%s LIMIT %d OFFSET %d", q, c.limit+1, offset), nil, c.limit+1)
	if e != nil {
		return empty, e
	}
	names := x.names(col)
	out := obj{"database": c.db, "measurements": names[:min(c.limit, len(names))]}
	if len(names) > c.limit || x.cut == "size_limit" && len(names) > 0 {
		h, e := c.session.Seal(c.ctx, "influxdb", raw(obj{"connection": c.conn.ID, "tool": c.tool, "database": c.db, "offset": offset + min(c.limit, len(names))}), 86400)
		if e != nil {
			return empty, e
		}
		out["nextCursor"] = "ifx1." + h
	}
	return result(out), nil
}
func (c client) readTool() (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	switch c.tool {
	case listDB:
		dbs, e := c.databases()
		if e != nil {
			return empty, e
		}
		return result(obj{"databases": dbs}), nil
	case listMeasurements:
		return c.listMeasurementPage()
	case describeMeasurement:
		c.budget = 4 << 20
		fields, e := c.run("influxql", c.db, "SHOW FIELD KEYS FROM "+quote(c.measurement), nil, 10000)
		if e != nil {
			return empty, e
		}
		tags, e := c.run("influxql", c.db, "SHOW TAG KEYS FROM "+quote(c.measurement), nil, 10000)
		if e != nil {
			return empty, e
		}
		list := []obj{}
		for _, row := range fields.data {
			list = append(list, obj{"name": row.cells["fieldKey"], "type": row.cells["fieldType"]})
		}
		return result(obj{"database": c.db, "measurement": c.measurement, "time": "timestamp (UTC)", "fields": list, "tags": tags.names("tagKey")}), nil
	case query:
		x, e := c.run(c.language, c.db, c.q, c.params, c.limit)
		if e != nil {
			return empty, e
		}
		if c.statement == "SHOW DATABASES" {
			x.data = slices.DeleteFunc(x.data, func(v row) bool {
				db := str(v.cells["iox::database"])
				if db == "" {
					db = str(v.cells["name"])
				}
				return !c.allows(db)
			})
		}
		facts := obj{"language": c.language, "statement": c.statement, "rows": len(x.data)}
		if c.db != "" {
			facts["database"] = c.db
		}
		if x.cut != "" {
			facts["more"] = true
			facts["hint"] = "Narrow the time range or select fewer rows."
		}
		r := result(facts)
		r.Table = x.table()
		r.Truncated = x.cut != ""
		r.TruncatedReason = x.cut
		return r, nil
	}
	return empty, invalid
}
