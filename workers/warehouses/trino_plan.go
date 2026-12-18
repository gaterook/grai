package warehouses

import (
	"slices"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func (s *trino) permitted(parts []string) bool {
	if len(parts) == 0 || len(parts) > 3 {
		return false
	}
	catalog, schema := s.Catalog, s.Schema
	if len(parts) >= 2 {
		schema = parts[len(parts)-2]
	}
	if len(parts) == 3 {
		catalog = parts[0]
	}
	if (catalog == "" || strings.EqualFold(catalog, "system")) && (schema == "" || strings.EqualFold(schema, "runtime")) {
		switch strings.ToLower(parts[len(parts)-1]) {
		case "queries", "transactions", "tasks":
			return false
		}
	}
	return matches(s.Catalogs, catalog)
}

// Metadata statements and definitions can have an empty IO plan. Check their
// written names as well as the coordinator's eventual list of inputs.
func (s *trino) refs(st statement) error {
	t := st.tokens
	if st.write {
		n, _ := t.name(st.targetStart)
		if strings.HasSuffix(st.kind, " COLUMN") && len(n) > 1 {
			n = n[:len(n)-1]
		}
		if strings.HasSuffix(st.kind, " SCHEMA") {
			n = append(n, "_")
		}
		if !s.permitted(n) {
			return denied
		}
	}
	if st.kind == "SHOW" && t.word(1) == "CATALOGS" && len(s.Catalogs) > 0 {
		return denied
	}
	for i, v := range t {
		switch v.word {
		case "FROM", "JOIN", "DESCRIBE", "DESC", "USING", "LIKE", "TO", "TABLE", "VIEW":
			n, _ := t.name(i + 1)
			if len(n) == 0 {
				continue
			}
			if st.kind == "SHOW" {
				switch t.word(1) {
				case "SCHEMAS":
					n = append(n, "_", "_")
				case "TABLES", "FUNCTIONS":
					n = append(n, "_")
				}
			}
			if !s.permitted(n) {
				return denied
			}
		case "CALL", "GRANT", "REVOKE", "DENY", "AUTHORIZATION", "LOCATION", "EXTERNAL_LOCATION", "EXTERNAL_TABLE_LOCATION", "REDIRECTED_TO":
			return denied
		case "EXECUTE":
			if t.word(0) != "ALTER" || t.word(1) != "TABLE" {
				return denied
			}
		}
		if v.name != "" && t.word(i-1) != "." {
			name, j := t.name(i)
			if len(name) == 0 {
				continue
			}
			if t.word(j) == "(" {
				fn := strings.ToLower(name[len(name)-1])
				if fn == "query" || fn == "execute" || fn == "kill_query" || fn == "raw_query" || fn == "passthrough" || fn == "query_passthrough" || fn == "read_csv" {
					return denied
				}
				if len(name) > 1 && !s.permitted(name) {
					return denied
				}
			}
			if v.word == "TABLE" && t.word(i+1) == "(" {
				f, _ := t.name(i + 2)
				if len(f) != 1 || !slices.Contains([]string{"sequence", "exclude_columns"}, strings.ToLower(f[0])) {
					return denied
				}
			}
		}
	}
	return nil
}
func sliceSQL(s statement, start, end int) string {
	if start < 0 || end > len(s.tokens) || end <= start {
		return ""
	}
	return s.text[s.tokens[start].start:s.tokens[end-1].end]
}
func top(t tokens, i int, word string) int {
	for ; i < len(t); i++ {
		if t[i].depth == 0 && t.word(i) == word {
			return i
		}
	}
	return len(t)
}

// A Trino EXPLAIN of INSERT, MERGE or CTAS can itself begin a write. Build
// the corresponding read explicitly, and inspect that read before submission.
func trinoRead(st statement) (string, bool, error) {
	t := st.tokens
	if !st.write {
		if st.kind == "EXPLAIN" {
			i := t.afterGroup(1)
			return sliceSQL(st, i, len(t)), false, nil
		}
		return st.text, false, nil
	}
	i := st.targetEnd
	from := " FROM " + st.target
	switch t.word(0) {
	case "INSERT":
		j := t.afterGroup(i)
		if j < len(t) && t.word(i+1) != "SELECT" && t.word(i+1) != "WITH" && t.word(i+1) != "VALUES" {
			i = j
		}
		return sliceSQL(st, i, len(t)), false, nil
	case "DELETE":
		if i < len(t) && t.word(i) != "WHERE" {
			return "", false, denied
		}
		return strings.TrimSpace("SELECT 1" + from + " " + sliceSQL(st, i, len(t))), false, nil
	case "UPDATE":
		if t.word(i) != "SET" {
			return "", false, denied
		}
		where := top(t, i+1, "WHERE")
		var values []string
		for i++; i < where; {
			eq := top(t, i, "=")
			next := min(top(t, i, ","), where)
			if eq+1 >= next {
				return "", false, denied
			}
			values = append(values, sliceSQL(st, eq+1, next))
			i = next + 1
		}
		if len(values) == 0 {
			return "", false, denied
		}
		return strings.TrimSpace("SELECT " + strings.Join(values, ", ") + from + " " + sliceSQL(st, where, len(t))), false, nil
	case "MERGE":
		using := top(t, i, "USING")
		when := top(t, using+1, "WHEN")
		if using >= when || when == len(t) {
			return "", false, invalid
		}
		for j := when; j < len(t); j++ {
			if t.word(j) == "SELECT" || t.word(j) == "FROM" {
				return "", false, denied
			}
		}
		return "SELECT 1 FROM " + sliceSQL(st, st.targetStart, using) + " JOIN " + sliceSQL(st, using+1, when), false, nil
	case "REFRESH", "ANALYZE":
		return "SELECT 1" + from, false, nil
	case "CREATE":
		if j := top(t, i, "AS"); j < len(t) {
			end := len(t)
			if t.word(end-1) == "DATA" && t.word(end-2) == "NO" && t.word(end-3) == "WITH" {
				end -= 3
			} else if t.word(end-1) == "DATA" && t.word(end-2) == "WITH" {
				end -= 2
			}
			return sliceSQL(st, j+1, end), false, nil
		}
	case "ALTER":
		if j := top(t, i, "EXECUTE"); j < len(t) {
			return strings.TrimSpace("SELECT 1" + from + " " + sliceSQL(st, top(t, j, "WHERE"), len(t))), false, nil
		}
	}
	return st.text, true, nil
}
func (s *trino) plan(r *request) ([]string, error) {
	read, definition, err := trinoRead(r.sql)
	if err != nil {
		return nil, err
	}
	if !definition {
		check := request{op: "query", args: obj{"sql": read}}
		if check.parse("trino") != nil || check.sql.kind == "EXPLAIN" || s.refs(check.sql) != nil {
			return nil, denied
		}
	}
	t, err := s.read(r, "EXPLAIN (TYPE IO, FORMAT JSON) "+read, 2)
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(t.cell(0, 0))
	if text == "" || len(t.rows) != 1 || t.cut != "" {
		return nil, malformed
	}
	if definition {
		if strings.HasPrefix(text, "{") {
			return nil, denied
		}
		return nil, nil
	}
	var plan obj
	if decode([]byte(text), &plan) != nil || array(plan["inputTableColumnInfos"]) == nil || plan["outputTable"] != nil {
		return nil, worker.PublicError("A verified read-only Trino IO plan is required.")
	}
	var names []string
	for _, item := range array(plan["inputTableColumnInfos"]) {
		table := object(object(item)["table"])
		schemaTable := object(table["schemaTable"])
		n := []string{str(table["catalog"]), str(schemaTable["schema"]), str(schemaTable["table"])}
		if slices.Contains(n, "") || !s.permitted(n) {
			return nil, denied
		}
		name := strings.ToLower(strings.Join(n, "."))
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names, nil
}
func (s *trino) prepare(r *request, v *gpp.ActionPreview) error {
	if r.sql.text == "" {
		return nil
	}
	inputs, e := s.plan(r)
	if e != nil {
		return e
	}
	if r.sql.write {
		v.Impact = append(v.Impact, gpp.ActionField{Label: "Writes", Value: r.sql.target})
	}
	v.Impact = append(v.Impact, gpp.ActionField{Label: "Reads", Value: clip(strings.Join(inputs, ", "), 2000)})
	return nil
}
