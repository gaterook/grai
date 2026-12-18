package warehouses

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

const (
	statementAPI = "/api/2.0/sql/statements"
	warehouseAPI = "/api/2.0/sql/warehouses"
	unityAPI     = "/api/2.1/unity-catalog/"
)

var (
	dbxID     = regexp.MustCompile("^[A-Za-z0-9-]{1,64}$")
	dbxPart   = regexp.MustCompile("^[A-Za-z0-9_-]{1,255}$")
	dbxClient = regexp.MustCompile("^[A-Za-z0-9._-]{1,128}$")
	dbxHost   = regexp.MustCompile("^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
	dbxParam  = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]{0,127}$")
	dbxType   = regexp.MustCompile("^(STRING|BOOLEAN|TINYINT|BYTE|SMALLINT|SHORT|INT|INTEGER|BIGINT|LONG|FLOAT|REAL|DOUBLE|DATE|TIMESTAMP|TIMESTAMP_NTZ|BINARY|DECIMAL([(][0-9]{1,2}(, ?[0-9]{1,2})?[)])?)$")
)

type databricks struct {
	Host, WarehouseID, Catalog, Schema string
	Catalogs, Schemas                  []string
	Auth                               struct{ Method, ClientID string }
	token                              string
	parameters                         []obj
}

func openDatabricks(c gpp.ConnectionConfig) (backend, error) {
	s := new(databricks)
	if decode(c.Config, s) != nil {
		return nil, invalid
	}
	u, e := url.Parse(strings.TrimSpace(s.Host))
	if e != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" || u.Hostname() == "" || len(u.Hostname()) > 253 {
		return nil, invalid
	}
	if !net.ParseIP(u.Hostname()).IsLoopback() {
		labels := strings.Split(u.Hostname(), ".")
		for _, label := range labels {
			if !dbxHost.MatchString(label) {
				return nil, invalid
			}
		}
		if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
			return nil, invalid
		}
	}
	s.Host = "https://" + strings.ToLower(u.Host)
	s.Catalog = strings.ToLower(s.Catalog)
	s.Schema = strings.ToLower(s.Schema)
	if s.WarehouseID != "" && !dbxID.MatchString(s.WarehouseID) || s.Catalog != "" && !dbxPart.MatchString(s.Catalog) || s.Schema != "" && !dbxPart.MatchString(s.Schema) {
		return nil, invalid
	}
	if s.Auth.Method != "token" && ((s.Auth.Method != "" && s.Auth.Method != "oauth") || !dbxClient.MatchString(s.Auth.ClientID)) {
		return nil, invalid
	}
	if !s.allowed(s.Catalog, s.Schema) {
		return nil, denied
	}
	if s.Schema == "" {
		s.Schema = "default"
	}
	return s, nil
}
func (s *databricks) allowed(c, sch string) bool {
	if !matches(s.Catalogs, c) {
		return false
	}
	for _, x := range s.Schemas {
		g, name, ok := strings.Cut(x, ".")
		if !ok {
			g = ""
			name = x
		}
		if (g == "" || matches([]string{g}, c)) && matches([]string{name}, sch) {
			return true
		}
	}
	return len(s.Schemas) == 0
}
func (s *databricks) location(r *request) (string, string) {
	c, a := get(r.args, "catalog"), get(r.args, "schema")
	if c == "" {
		c = s.Catalog
	}
	if a == "" {
		a = s.Schema
	}
	return strings.ToLower(c), strings.ToLower(a)
}
func (s *databricks) table(n []string) ([]string, error) {
	if len(n) == 0 || len(n) > 3 {
		return nil, invalid
	}
	if len(n) == 1 {
		n = append([]string{s.Schema}, n...)
	}
	if len(n) == 2 {
		n = append([]string{s.Catalog}, n...)
	}
	if !s.allowed(n[0], n[1]) {
		return nil, denied
	}
	if n[0] == "" || strings.EqualFold(n[0], "system") {
		var schema string
		switch strings.ToLower(n[2]) {
		case "history":
			schema = "query"
		case "audit", "table_lineage", "column_lineage":
			schema = "access"
		case "job_run_timeline", "job_task_run_timeline", "pipeline_update_timeline":
			schema = "lakeflow"
		case "warehouse_events":
			schema = "compute"
		}
		if schema != "" && (n[1] == "" || strings.EqualFold(n[1], schema)) {
			return nil, denied
		}
	}
	for _, v := range n {
		if strings.ContainsAny(v, "/:\\") {
			return nil, denied
		}
	}
	return n, nil
}
func (s *databricks) describeName(name string) (string, error) {
	parts := strings.Split(strings.ToLower(name), ".")
	for i, p := range parts {
		if len(p) > 2 && p[0] == 96 && p[len(p)-1] == 96 {
			p = p[1 : len(p)-1]
			parts[i] = p
		}
		if !dbxPart.MatchString(p) {
			return "", invalid
		}
	}
	n, e := s.table(parts)
	if e != nil || n[0] == "" || n[1] == "" {
		return "", denied
	}
	return strings.Join(n, "."), nil
}
func (s *databricks) validate(r *request) error {
	if s.WarehouseID == "" {
		return invalid
	}
	switch r.op {
	case "list_catalogs":
		return nil
	case "list_schemas", "list_tables":
		c, a := s.location(r)
		if !dbxPart.MatchString(c) || !matches(s.Catalogs, c) || r.op == "list_tables" && (!dbxPart.MatchString(a) || !s.allowed(c, a)) {
			return denied
		}
	case "describe_table":
		_, e := s.describeName(get(r.args, "table"))
		return e
	case "warehouse_action":
		if act := get(r.args, "action"); act != "start" && act != "stop" {
			return invalid
		}
	case "query", "execute":
		if e := r.parse("databricks"); e != nil {
			return e
		}
		if e := s.refs(r.sql); e != nil {
			return e
		}
		return s.params(r)
	default:
		return invalid
	}
	return nil
}
func (s *databricks) params(r *request) error {
	t := r.sql.tokens
	used := map[string]bool{}
	for i, v := range t {
		if v.word == "?" {
			return invalid
		}
		if v.word == ":" && t.word(i-1) != ":" && t.word(i+1) != ":" {
			n := t.at(i + 1).name
			if !dbxParam.MatchString(n) {
				return invalid
			}
			used[n] = true
		}
	}
	a := array(r.args["parameters"])
	if r.args["parameters"] != nil && a == nil || len(a) > 50 {
		return invalid
	}
	for _, v := range a {
		p := object(v)
		name := str(p["name"])
		typ := str(p["type"])
		if !used[name] || typ != "" && !dbxType.MatchString(typ) {
			return invalid
		}
		delete(used, name)
		value, ok := p["value"]
		if !ok {
			return invalid
		}
		param := obj{"name": name, "value": nil}
		if value != nil {
			param["value"] = fmt.Sprint(value)
			switch n := value.(type) {
			case string:
			case bool:
				if typ == "" {
					typ = "BOOLEAN"
				}
			case json.Number:
				if typ == "" {
					typ = "BIGINT"
					if strings.ContainsAny(n.String(), ".eE") {
						typ = "DOUBLE"
					}
				}
			default:
				return invalid
			}
		}
		if typ != "" {
			param["type"] = typ
		}
		s.parameters = append(s.parameters, param)
	}
	if len(used) > 0 {
		return worker.PublicError("Provide a value for each named SQL parameter.")
	}
	return nil
}
func (s *databricks) refs(st statement) error {
	t := st.tokens
	if st.kind == "SHOW" && (t.word(1) == "CATALOGS" && len(s.Catalogs) > 0 || (t.word(1) == "SCHEMAS" || t.word(1) == "DATABASES") && len(s.Schemas) > 0) {
		return denied
	}
	inFrom := map[int]bool{}
	for i, v := range t {
		switch v.word {
		case "CREDENTIAL", "MASK", "LOCATION", "OPTIONS", "OWNER", "CALL", "EXECUTE", "EXTERNAL", "OVERWRITE":
			if v.word != "OVERWRITE" || !st.write {
				return denied
			}
		case "ROW":
			if t.word(i+1) == "FILTER" {
				return denied
			}
		case "WHERE", "GROUP", "HAVING", "ORDER", "LIMIT", "OFFSET", "UNION", "EXCEPT", "MINUS", "INTERSECT", "WINDOW", "QUALIFY", "SELECT", "CLUSTER", "DISTRIBUTE", "SORT", "INSERT", "WHEN", "SET":
			inFrom[v.depth] = false
		case "(":
			inFrom[v.depth+1] = false
		case "FROM":
			inFrom[v.depth] = true
		}
		if v.name != "" && t.word(i+1) == "(" {
			fn := strings.ToLower(v.name)
			if strings.HasPrefix(fn, "ai_") {
				return denied
			}
			switch fn {
			case "read_files", "http_request", "read_kafka", "read_kinesis", "read_pubsub", "read_pulsar", "read_eventhubs", "read_statestore", "read_state_metadata", "cloud_files", "cloud_files_state", "secret", "try_secret", "list_secrets", "java_method", "reflect", "try_reflect", "remote_query", "vector_search", "python_exec", "identifier":
				return denied
			}
		}
		if v.name != "" && t.word(i-1) != "." && t.word(i+1) == "." {
			n, j := t.name(i)
			if len(n) > 1 && t.word(j) == "(" {
				if _, e := s.table(n); e != nil {
					return denied
				}
			}
		}
		role := "table"
		switch v.word {
		case "FROM", "JOIN", "INTO", "UPDATE", "TABLE", "VIEW", "USING", "CLONE", "OVERWRITE", "OPTIMIZE", "VACUUM", "RESTORE", "DESC", "DESCRIBE":
		case ",":
			if !inFrom[v.depth] {
				continue
			}
		case "SCHEMA", "DATABASE":
			role = "schema"
		case "CATALOG":
			role = "catalog"
		case "LIKE":
			if !st.write {
				continue
			}
		case "TO":
			if t.word(i-1) != "RENAME" {
				continue
			}
		case "IN":
			if t.word(0) != "SHOW" {
				continue
			}
			role = "schema"
		default:
			continue
		}
		if st.kind == "SHOW" && (v.word == "FROM" || v.word == "IN") {
			role = "schema"
			if t.word(1) == "SCHEMAS" || t.word(1) == "DATABASES" {
				role = "catalog"
			}
		}
		k := t.skip(i+1, "IF", "NOT", "EXISTS", "TABLE", "ONLY", "EXTENDED", "FORMATTED", "DETAIL", "HISTORY", "LATERAL", "TEMPORARY", "TEMP", "MATERIALIZED", "STREAMING", "OR", "REPLACE", "SHALLOW", "DEEP", "GLOBAL")
		n, _ := t.name(k)
		if len(n) == 0 {
			if t.word(k) == "(" || k >= len(t) {
				continue
			}
			return denied
		}
		if (v.word == "DESCRIBE" || v.word == "DESC") && (t.word(k) == "SCHEMA" || t.word(k) == "CATALOG" || t.word(k) == "DATABASE") {
			continue
		}
		switch role {
		case "catalog":
			if len(n) != 1 || !matches(s.Catalogs, n[0]) {
				return denied
			}
			continue
		case "schema":
			n = append(n, "_")
		}
		if _, e := s.table(n); e != nil {
			return denied
		}
	}
	return nil
}
