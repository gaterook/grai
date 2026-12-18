package cloudflare

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
)

const (
	d1Fields = "uuid name created_at version file_size num_tables jurisdiction read_replication"
	d1Meta   = "rows_read rows_written duration changed_db changes last_row_id size_after served_by_primary served_by_region"
	d1Tables = "SELECT type, name, tbl_name, sql FROM sqlite_schema WHERE substr(name, 1, 4) <> '_cf_' AND substr(tbl_name, 1, 4) <> '_cf_' AND substr(name, 1, 17) <> 'sqlite_autoindex_' ORDER BY CASE type WHEN 'table' THEN 0 WHEN 'view' THEN 1 WHEN 'index' THEN 2 ELSE 3 END, tbl_name, name"
)

func (c *call) d1Raw(id string, body obj) (obj, error) {
	res, e := c.api("POST", c.catalogPath()+"/"+id+"/raw", body)
	if e != nil {
		return nil, e
	}
	items := array(res.data)
	if len(items) != 1 || at(items[0], "success") == false || object(at(items[0], "results")) == nil {
		return nil, malformed
	}
	return object(items[0]), nil
}
func (c *call) cell(v any) (any, string) {
	switch x := v.(type) {
	case nil:
		return nil, "unknown"
	case bool:
		return x, "boolean"
	case json.Number:
		if strings.ContainsAny(x.String(), "eE.") {
			return x, "real"
		}
		if n, e := x.Int64(); e != nil || n < -9007199254740991 || n > 9007199254740991 {
			return x.String(), "integer"
		}
		return x, "integer"
	case []any:
		blob := true
		for _, b := range x {
			n := num(b, -1)
			if n < 0 || n > 255 {
				blob = false
			}
		}
		if blob {
			return fmt.Sprintf("‹blob, %d bytes›", len(x)), "blob"
		}
	}
	value, ok := v.(string)
	if !ok {
		value = string(raw(v))
	}
	if n := c.limits.MaxCellChars; n > 0 && len(value) > n {
		chars := []rune(value)
		if len(chars) > n {
			value = fmt.Sprintf("%s…‹%d characters›", string(chars[:n]), len(chars))
		}
	}
	return value, "text"
}
func (c *call) d1Read() (gpp.ToolResult, error) {
	if c.view == "databases" {
		res, e := c.get(c.catalogPath(), c.page(100))
		if e != nil {
			return gpp.ToolResult{}, e
		}
		return c.list(res, d1Fields)
	}
	db, e := c.resolveCatalog(c.view == "database")
	if e != nil {
		return gpp.ToolResult{}, e
	}
	if c.view == "database" {
		return c.item(pick(db, d1Fields))
	}
	body := pick(c.args, "sql params")
	if c.view == "tables" {
		body = obj{"sql": d1Tables}
	}
	res, e := c.d1Raw(str(db["uuid"]), body)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	columns, rows := array(at(res, "results", "columns")), array(at(res, "results", "rows"))
	o := c.envelope()
	o["database"] = pick(db, "uuid name")
	if c.view == "tables" {
		items := []any{}
		for _, row := range rows {
			item := obj{}
			for i, v := range array(row) {
				if i >= len(columns) {
					return gpp.ToolResult{}, malformed
				}
				key := str(columns[i])
				if key == "tbl_name" {
					key = "table"
				}
				item[key], _ = c.cell(v)
			}
			items = append(items, item)
		}
		o["items"] = items
		return c.answer(o)
	}
	t := &gpp.Table{Rows: []any{}}
	for _, v := range columns {
		t.Columns = append(t.Columns, gpp.Column{Name: str(v), Type: "unknown"})
	}
	budget := c.budget() - len(raw(t.Columns))
	reason := ""
	for _, row := range rows {
		if c.limits.MaxRows > 0 && len(t.Rows) >= c.limits.MaxRows {
			reason = "row_limit"
			break
		}
		if len(array(row)) != len(columns) {
			return gpp.ToolResult{}, malformed
		}
		cells := make([]any, len(columns))
		for i, v := range array(row) {
			x, kind := c.cell(v)
			cells[i] = x
			if t.Columns[i].Type == "unknown" {
				t.Columns[i].Type = kind
			}
		}
		budget -= len(raw(cells)) + 1
		if budget < 0 {
			reason = "size_limit"
			break
		}
		t.Rows = append(t.Rows, cells)
	}
	o["statement"] = c.sql[0].kind
	meta := pick(res["meta"], d1Meta)
	o["meta"] = meta
	o["returned"] = len(rows)
	o["truncated"] = reason != ""
	notes := []string{}
	if num(meta["rows_written"], 0) > 0 || meta["changed_db"] == true {
		warning := "D1 reported a write during a read. Review the statement and database."
		o["wrote"] = true
		o["warning"] = warning
		notes = append(notes, warning)
	}
	o["notes"] = notes
	return gpp.ToolResult{Table: t, StructuredContent: raw(o), Truncated: reason != "", TruncatedReason: reason}, nil
}

func (c *call) d1Change(m change) (change, error) {
	db, e := c.resolveCatalog(true)
	if e != nil {
		return m, e
	}
	m.extra = pick(db, "uuid name")
	m.view = "d1.execute"
	m.target = str(db["uuid"])
	m.path = c.catalogPath() + "/" + m.target + "/query"
	if name := str(db["name"]); name != "" {
		m.fields = append(m.fields, gpp.ActionField{Label: "Database", Value: name})
	}
	if len(c.sql) == 1 {
		m.body = pick(c.args, "sql params")
	} else {
		var batch []obj
		for _, st := range c.sql {
			batch = append(batch, obj{"sql": st.sql})
		}
		m.body = obj{"batch": batch}
	}
	m.state = obj{"database": m.extra}
	for _, st := range c.sql {
		title := st.kind + " " + strings.Join(st.name, ".")
		if strings.HasPrefix(st.kind, "DROP") || strings.HasPrefix(st.kind, "ALTER") {
			m.warnings = append(m.warnings, title+" changes the database schema.")
		}
		if !st.count || len(st.name) == 0 {
			continue
		}
		if st.kind != "DROP TABLE" {
			m.warnings = append(m.warnings, title+" has no WHERE clause.")
		}
		parts := make([]string, len(st.name))
		for i, name := range st.name {
			parts[i] = "\"" + strings.ReplaceAll(name, "\"", "\"\"") + "\""
		}
		table := strings.Join(parts, ".")
		if m.state[table] != nil {
			continue
		}
		res, e := c.d1Raw(str(db["uuid"]), obj{"sql": "SELECT COUNT(*) FROM " + table})
		rows := array(at(res, "results", "rows"))
		if e != nil || len(rows) != 1 || len(array(rows[0])) != 1 {
			m.warnings = append(m.warnings, "Could not count rows in "+table+".")
			continue
		}
		count := fmt.Sprint(array(rows[0])[0])
		m.state[table] = count
		m.fields = append(m.fields, gpp.ActionField{Label: "Rows in " + table, Value: count})
	}
	return m, nil
}
func (c *call) d1Changed(res response, m change) (gpp.ToolResult, error) {
	out := c.envelope()
	out["database"] = m.extra
	out["request"] = m.method + " " + m.path
	items := []any{}
	limit := 100
	if c.limits.MaxRows > 0 {
		limit = min(limit, c.limits.MaxRows)
	}
	for i, v := range array(res.data) {
		if i >= len(c.sql) {
			return gpp.ToolResult{}, malformed
		}
		st := c.sql[i]
		item := pick(v, "success")
		item["statement"] = strings.TrimSpace(st.kind + " " + strings.Join(st.name, " "))
		item["meta"] = pick(at(v, "meta"), d1Meta)
		if rows := array(at(v, "results")); len(rows) > 0 {
			if len(rows) > limit {
				rows = rows[:limit]
				item["rowsCut"] = true
			}
			for _, row := range rows {
				for k, x := range object(row) {
					object(row)[k], _ = c.cell(x)
				}
			}
			item["rows"] = rows
		}
		items = append(items, item)
	}
	out["items"] = items
	if len(items) < len(c.sql) {
		return c.answer(out, "D1 returned fewer results than statements. Check the database before resubmitting.")
	}
	return c.answer(out)
}
