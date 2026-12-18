package warehouses

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

const (
	snowTables  = "SELECT TABLE_CATALOG, TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE, ROW_COUNT, BYTES, COMMENT FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA <> 'INFORMATION_SCHEMA'"
	snowSchemas = "SELECT CATALOG_NAME, SCHEMA_NAME, COMMENT FROM INFORMATION_SCHEMA.SCHEMATA WHERE SCHEMA_NAME <> 'INFORMATION_SCHEMA'"
	snowTable   = "SELECT TABLE_TYPE, ROW_COUNT, BYTES, COMMENT, CLUSTERING_KEY FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?"
	snowColumns = "SELECT COLUMN_NAME, DATA_TYPE, CHARACTER_MAXIMUM_LENGTH, NUMERIC_PRECISION, NUMERIC_SCALE, IS_NULLABLE, COLUMN_DEFAULT, COMMENT FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION LIMIT 2001"
)

func (s *snowflake) show(r *request, sql string, limit int) ([]obj, error) {
	p, rows, e := s.rows(r, snowStatement{text: sql, limit: limit}, limit)
	if e != nil {
		return nil, e
	}
	columns := array(object(p["resultSetMetaData"])["rowType"])
	out := []obj{}
	for _, row := range rows {
		if len(row) != len(columns) {
			return nil, malformed
		}
		item := obj{}
		for i, v := range row {
			c := object(columns[i])
			item[strings.ToLower(str(c["name"]))] = snowValue(v, c, r.limits.MaxCellChars)
		}
		out = append(out, item)
	}
	return out, nil
}
func yes(v any) bool {
	switch strings.ToUpper(fmt.Sprint(v)) {
	case "TRUE", "Y", "YES", "1":
		return true
	}
	return false
}
func (s *snowflake) databases(r *request) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	limit := r.limit(1000, 1000)
	ask := limit + 1
	if len(s.Tables) > 0 {
		ask = 10000
	}
	rows, e := s.show(r, "SHOW DATABASES LIMIT "+strconv.Itoa(ask), ask)
	if e != nil {
		return empty, e
	}
	list := []obj{}
	cut := len(rows) >= 10000
	for _, v := range rows {
		n := str(v["name"])
		if n == "" || !s.allows(n) {
			continue
		}
		if len(list) >= limit {
			cut = true
			break
		}
		kind := str(v["kind"])
		if kind == "" {
			kind = "STANDARD"
		}
		item := obj{"name": n, "kind": kind, "owner": v["owner"], "comment": v["comment"], "createdOn": v["created_on"], "origin": v["origin"], "current": yes(v["is_current"]), "default": yes(v["is_default"])}
		if days := number(v["retention_time"], -1); days >= 0 {
			item["retentionDays"] = days
		}
		list = append(list, item)
	}
	out := obj{"databases": list}
	if r.args["warehouses"] == true {
		rows, e = s.show(r, "SHOW WAREHOUSES", limit+1)
		if e != nil {
			return empty, e
		}
		warehouses := []obj{}
		for _, v := range rows {
			if len(warehouses) >= limit {
				cut = true
				break
			}
			w := obj{"name": v["name"], "state": v["state"], "size": v["size"], "current": yes(v["is_current"]), "default": yes(v["is_default"]), "autoResume": yes(v["auto_resume"]), "comment": v["comment"]}
			if sec := number(v["auto_suspend"], -1); sec >= 0 {
				w["autoSuspendSeconds"] = sec
			}
			warehouses = append(warehouses, w)
		}
		out["warehouses"] = warehouses
	}
	out["truncated"] = cut
	return result(out, fmt.Sprintf("%d databases.", len(list))), nil
}
func snowKind(v any) string {
	k := strings.ToLower(str(v))
	if k == "" || k == "base table" {
		return "table"
	}
	return k
}
func snowLike(glob string) string { return strings.NewReplacer("_", "!_", "*", "%").Replace(glob) }
func attrs(o obj, row []any, index, cell int) {
	if n := number(row[index], -1); n >= 0 {
		o["rows"] = n
	}
	if n := number(row[index+1], -1); n >= 0 {
		o["bytes"] = n
	}
	if text := str(row[index+2]); text != "" {
		o["comment"] = clip(text, cell)
	}
}
func (s *snowflake) schemas(r *request) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	db, schema, e := s.listNames(r)
	if e != nil {
		return empty, e
	}
	limit := r.limit(500, 1000)
	q := snowStatement{text: snowTables, database: db, catalog: true}
	meta := snowStatement{text: snowSchemas, database: db, catalog: true}
	if schema != "" {
		q.text += " AND TABLE_SCHEMA = ?"
		q.bindings = append(q.bindings, schema)
		meta.text += " AND SCHEMA_NAME = ?"
		meta.bindings = append(meta.bindings, schema)
	}
	if pat := get(r.args, "pattern"); pat != "" {
		q.text += " AND TABLE_NAME ILIKE ?"
		q.bindings = append(q.bindings, pat)
	}
	if len(s.patterns) > 0 {
		var parts []string
		for _, p := range s.patterns {
			if !matches(p[:1], db) {
				continue
			}
			parts = append(parts, "(TABLE_SCHEMA ILIKE ? ESCAPE '!' AND TABLE_NAME ILIKE ? ESCAPE '!')")
			q.bindings = append(q.bindings, snowLike(p[1]), snowLike(p[2]))
		}
		if len(parts) == 0 {
			return empty, denied
		}
		q.text += " AND (" + strings.Join(parts, " OR ") + ")"
	}
	q.text += " ORDER BY TABLE_SCHEMA, TABLE_NAME LIMIT " + strconv.Itoa(limit+1)
	meta.text += " ORDER BY SCHEMA_NAME LIMIT 1001"
	_, rows, e := s.rows(r, q, limit+1)
	if e != nil {
		return empty, e
	}
	tables := []obj{}
	schemas := []obj{}
	cut := len(rows) > limit
	for _, row := range rows[:min(len(rows), limit)] {
		if len(row) < 7 {
			return empty, malformed
		}
		if !s.allows(str(row[0]), str(row[1]), str(row[2])) {
			continue
		}
		item := obj{"database": row[0], "schema": row[1], "name": row[2], "kind": snowKind(row[3])}
		attrs(item, row, 4, r.limits.MaxCellChars)
		tables = append(tables, item)
	}
	_, rows, e = s.rows(r, meta, 1001)
	if e != nil {
		return empty, e
	}
	for _, row := range rows[:min(len(rows), 1000)] {
		if len(row) < 3 {
			return empty, malformed
		}
		if !s.allows(str(row[0]), str(row[1])) {
			continue
		}
		info := obj{"database": row[0], "name": row[1]}
		if comment := str(row[2]); comment != "" {
			info["comment"] = clip(comment, r.limits.MaxCellChars)
		}
		schemas = append(schemas, info)
	}
	out := obj{"database": db, "schemas": schemas, "tables": tables, "truncated": cut || len(rows) > 1000}
	return result(out, fmt.Sprintf("%d schemas and %d tables.", len(schemas), len(tables))), nil
}
func (s *snowflake) describeTable(r *request) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	n, e := qualified(get(r.args, "table"), "snowflake")
	if e != nil {
		return empty, e
	}
	n, e = s.full(n)
	if e != nil {
		return empty, e
	}
	q := snowStatement{text: snowTable, database: n[0], bindings: n[1:], catalog: true}
	_, rows, e := s.rows(r, q, 1)
	if e != nil {
		return empty, e
	}
	if len(rows) == 0 || len(rows[0]) < 5 {
		return empty, worker.PublicError("This role cannot see that table.")
	}
	table := rows[0]
	out := obj{"database": n[0], "schema": n[1], "name": n[2], "kind": snowKind(table[0])}
	attrs(out, table, 1, r.limits.MaxCellChars)
	if v := str(table[4]); v != "" {
		out["clusteringKey"] = clip(v, r.limits.MaxCellChars)
	}
	q.text = snowColumns
	_, rows, e = s.rows(r, q, 2001)
	if e != nil {
		return empty, e
	}
	cols := []obj{}
	for _, row := range rows[:min(len(rows), 2000)] {
		if len(row) < 8 {
			return empty, malformed
		}
		typ := strings.ToUpper(str(row[1]))
		if typ == "NUMBER" && str(row[3]) != "" {
			typ = fmt.Sprintf("NUMBER(%s,%d)", str(row[3]), number(row[4], 0))
		}
		if typ == "TEXT" && str(row[2]) != "" {
			typ = "VARCHAR(" + str(row[2]) + ")"
		}
		if typ == "BINARY" && str(row[2]) != "" {
			typ = "BINARY(" + str(row[2]) + ")"
		}
		col := obj{"name": row[0], "type": typ, "nullable": !strings.EqualFold(str(row[5]), "NO")}
		for j, key := range []string{"default", "comment"} {
			if v := str(row[6+j]); v != "" {
				col[key] = clip(v, r.limits.MaxCellChars)
			}
		}
		cols = append(cols, col)
	}
	out["columns"] = cols
	out["truncated"] = len(rows) > 2000
	return result(out, strings.Join(n, ".")), nil
}
