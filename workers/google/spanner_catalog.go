package google

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
)

const spDialect = "SELECT 'POSTGRESQL' AS DIALECT FROM INFORMATION_SCHEMA.SCHEMATA WHERE SCHEMA_NAME = 'information_schema' UNION ALL SELECT 'GOOGLE_STANDARD_SQL' AS DIALECT FROM INFORMATION_SCHEMA.SCHEMATA WHERE SCHEMA_NAME = 'INFORMATION_SCHEMA' AND CATALOG_NAME = ''"

func (s *spanner) selectRows(r *request, sql string, args ...string) ([]any, error) {
	body := obj{"sql": sql, "transaction": obj{"singleUse": obj{"readOnly": obj{"strong": true}}}, "requestOptions": obj{"requestTag": "gaterook-schema"}}
	if len(args) > 0 {
		params, types := obj{}, obj{}
		for i, v := range args {
			name := []string{"schema", "name"}[i]
			if s.pg {
				sql = strings.ReplaceAll(sql, "@"+name, "$"+strconv.Itoa(i+1))
				name = "p" + strconv.Itoa(i+1)
			}
			params[name] = v
			types[name] = obj{"code": "STRING"}
		}
		body["params"] = params
		body["paramTypes"] = types
	}
	if s.pg {
		body["sql"] = strings.ToLower(sql)
	}
	p, e := r.api("POST", s.session+":executeSql", body)
	return array(p["rows"]), e
}
func (s *spanner) dialect(r *request) error {
	rows, e := s.selectRows(r, spDialect)
	if e != nil {
		return e
	}
	if len(rows) > 0 && len(array(rows[0])) > 0 {
		s.pg = str(array(rows[0])[0]) == "POSTGRESQL"
	}
	return nil
}
func (s *spanner) dialectName() string {
	if s.pg {
		return "PostgreSQL"
	}
	return "GoogleSQL"
}
func (s *spanner) label() string { return s.project + "/" + s.instance + "/" + s.database }
func (s *spanner) qualify(schema, table string) string {
	if schema == "" || s.pg && schema == "public" {
		return table
	}
	return schema + "." + table
}
func (s *spanner) list(r *request) (gpp.ToolResult, error) {
	limit := r.limit(200, 1000)
	sql := "SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE, PARENT_TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA NOT IN ('INFORMATION_SCHEMA','SPANNER_SYS')"
	if s.pg {
		sql = strings.Replace(sql, "'SPANNER_SYS'", "'SPANNER_SYS','pg_catalog'", 1)
	}
	var args []string
	if schema, ok := r.args["schema"].(string); ok {
		sql += " AND TABLE_SCHEMA = @schema"
		args = []string{schema}
	}
	sql += " ORDER BY TABLE_SCHEMA, TABLE_NAME LIMIT " + strconv.Itoa(limit+1)
	rows, e := s.selectRows(r, sql, args...)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	tables := []obj{}
	for _, v := range rows[:min(len(rows), limit)] {
		row := array(v)
		if len(row) < 4 {
			return gpp.ToolResult{}, malformed
		}
		kind := "table"
		if strings.EqualFold(str(row[2]), "VIEW") {
			kind = "view"
		}
		item := obj{"table": s.qualify(str(row[0]), str(row[1])), "kind": kind}
		if n := str(row[3]); n != "" {
			item["parent"] = n
		}
		tables = append(tables, item)
	}
	out := obj{"database": s.label(), "dialect": s.dialectName(), "tables": tables}
	if len(rows) > limit {
		out["more"] = true
	}
	return result(out, fmt.Sprintf("%d tables.", len(tables))), nil
}
func spYes(v any) bool {
	return v == true || strings.EqualFold(str(v), "YES") || strings.EqualFold(str(v), "true")
}
func (s *spanner) table(r *request) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	schema, name, ok := strings.Cut(str(r.args["table"]), ".")
	if !ok {
		name = schema
		schema = ""
		if s.pg {
			schema = "public"
		}
	}
	filter := " WHERE TABLE_SCHEMA = @schema AND TABLE_NAME = @name"
	rows, e := s.selectRows(r, "SELECT TABLE_TYPE, PARENT_TABLE_NAME, ON_DELETE_ACTION FROM INFORMATION_SCHEMA.TABLES"+filter, schema, name)
	if e != nil {
		return empty, e
	}
	if len(rows) == 0 || len(array(rows[0])) < 3 {
		return empty, invalid
	}
	info := array(rows[0])
	full := s.qualify(schema, name)
	out := obj{"table": full, "kind": "table"}
	if strings.EqualFold(str(info[0]), "VIEW") {
		out["kind"] = "view"
	}
	if str(info[1]) != "" {
		out["parent"] = info[1]
		out["onDelete"] = info[2]
	}
	def := "CAST(COLUMN_DEFAULT AS STRING)"
	if s.pg {
		def = "COLUMN_DEFAULT"
	}
	rows, e = s.selectRows(r, "SELECT COLUMN_NAME, SPANNER_TYPE, IS_NULLABLE, "+def+", GENERATION_EXPRESSION FROM INFORMATION_SCHEMA.COLUMNS"+filter+" ORDER BY ORDINAL_POSITION", schema, name)
	if e != nil {
		return empty, e
	}
	cols := []obj{}
	for _, v := range rows {
		row := array(v)
		if len(row) < 5 {
			return empty, malformed
		}
		c := obj{"name": row[0], "type": row[1], "nullable": spYes(row[2])}
		if str(row[3]) != "" {
			c["default"] = clip(str(row[3]), 500)
		}
		if str(row[4]) != "" {
			c["generated"] = clip(str(row[4]), 500)
		}
		cols = append(cols, c)
	}
	out["columns"] = cols
	rows, e = s.selectRows(r, "SELECT i.INDEX_NAME, i.INDEX_TYPE, i.IS_UNIQUE, i.IS_NULL_FILTERED, c.COLUMN_NAME, c.ORDINAL_POSITION, c.COLUMN_ORDERING FROM INFORMATION_SCHEMA.INDEXES AS i JOIN INFORMATION_SCHEMA.INDEX_COLUMNS AS c ON c.TABLE_SCHEMA = i.TABLE_SCHEMA AND c.TABLE_NAME = i.TABLE_NAME AND c.INDEX_NAME = i.INDEX_NAME WHERE i.TABLE_SCHEMA = @schema AND i.TABLE_NAME = @name ORDER BY i.INDEX_NAME, c.ORDINAL_POSITION", schema, name)
	if e != nil {
		return empty, e
	}
	pk := []string{}
	indexes := []obj{}
	byName := map[string]obj{}
	for _, v := range rows {
		row := array(v)
		if len(row) < 7 {
			return empty, malformed
		}
		n, column := str(row[0]), str(row[4])
		value := column
		if strings.EqualFold(str(row[6]), "DESC") {
			value += " DESC"
		}
		if strings.EqualFold(n, "PRIMARY_KEY") || strings.EqualFold(str(row[1]), "PRIMARY_KEY") {
			pk = append(pk, value)
			continue
		}
		idx := byName[n]
		if idx == nil {
			idx = obj{"name": n, "unique": spYes(row[2]), "nullFiltered": spYes(row[3]), "columns": []any{}}
			byName[n] = idx
			indexes = append(indexes, idx)
		}
		if row[5] != nil {
			idx["columns"] = append(array(idx["columns"]), value)
		} else {
			idx["storing"] = append(array(idx["storing"]), column)
		}
	}
	out["primaryKey"] = pk
	out["indexes"] = indexes
	if ddl, e := r.api("GET", s.base+s.db+"/ddl", nil); e == nil {
		var statements []string
		size := 0
		for _, item := range array(ddl["statements"]) {
			sql := str(item)
			t, e := scan(sql)
			if e != nil || size+len(sql) > 20000 {
				continue
			}
			for i, tok := range t {
				if (tok.word == "TABLE" || tok.word == "VIEW" || tok.word == "ON") && strings.EqualFold(t.name(t.skip(i+1, "IF NOT EXISTS")), full) {
					statements = append(statements, sql)
					size += len(sql)
					break
				}
			}
		}
		if len(statements) > 0 {
			out["ddl"] = statements
		}
	} else {
		out["ddlNote"] = "The database DDL is unavailable."
	}
	return result(out, full), nil
}
func (s *spanner) test(r *request, health bool) (gpp.TestResult, error) {
	var t gpp.TestResult
	if e := s.open(r); e != nil {
		return t, e
	}
	defer s.cleanup(r, "")
	if health {
		_, e := s.selectRows(r, "SELECT 1")
		return t, e
	}
	if e := s.dialect(r); e != nil {
		return t, e
	}
	if _, e := s.list(r); e != nil {
		return t, e
	}
	t.ServerVersion = "Spanner · " + s.dialectName()
	t.Identity = r.auth.Identity
	if r.emulator != "" {
		t.Identity = "Local Spanner emulator"
	}
	t.MetadataUpdate = raw(obj{"serverVersion": t.ServerVersion, "dialect": s.dialectName()})
	t.Checks = []gpp.TestCheck{{Name: "session", OK: true, Detail: s.label()}, {Name: "tables", OK: true}}
	return t, nil
}
func (s *spanner) describe(r *request, name string) obj {
	o := obj{"database": s.label(), "role": s.role, "reads": "One read-only snapshot per query, paged at the same timestamp.", "changes": "DML runs in a transaction. DDL uses a tracked schema operation."}
	if r.emulator != "" {
		o["emulator"] = r.emulator
	}
	if name != "" {
		o["table"] = "Call spanner_describe_table with table " + name + "."
	}
	return o
}
func (s *spanner) suggest(r *request, scope gpp.SuggestScope) gpp.Suggestions {
	out := r.projectSuggestions(scope)
	if scope != gpp.SuggestScopeService || s.project == "" {
		return out
	}
	path := s.base + "projects/" + s.project + "/instances"
	for _, key := range []string{"instance", "database"} {
		p, e := r.api("GET", path, nil)
		if e != nil {
			out.Notes = append(out.Notes, msg(e))
			break
		}
		var names []string
		for _, v := range array(p[key+"s"]) {
			n := text(v, "name")
			if i := strings.LastIndex(n, "/"); i >= 0 {
				names = append(names, n[i+1:])
			}
		}
		out.Fields["/"+key] = options(names, "Spanner")
		if s.instance == "" {
			break
		}
		path += "/" + s.instance + "/databases"
	}
	return out
}
