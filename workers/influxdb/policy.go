package influxdb

import (
	"bytes"
	"encoding/json"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
	"github.com/influxdata/influxql"
	lp "github.com/influxdata/line-protocol/v2/lineprotocol"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type obj = map[string]any

func raw(x any) json.RawMessage { b, _ := json.Marshal(x); return b }

// decode returns the JSON budget's refusal for a document that would decode
// into too many values.
func decode(b []byte, v any) error {
	if !json.Valid(b) {
		return invalid
	}
	if e := jsonbudget.Check(b); e != nil {
		return e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	return d.Decode(v)
}
func str(x any) string { v, _ := x.(string); return v }
func arr(x any) []any  { v, _ := x.([]any); return v }

const (
	invalid     = worker.PublicError("Invalid InfluxDB request.")
	configError = worker.PublicError("Check the InfluxDB URL, family, database filters and authentication settings.")
	scopeError  = worker.PublicError("Choose a permitted InfluxDB database.")
	unsafe      = worker.PublicError("Only a single read-only SQL or InfluxQL statement is allowed.")
	approval    = worker.PublicError("Approval does not match the current InfluxDB request and target.")
	failure     = worker.PublicError("InfluxDB refused the request or returned an invalid response.")
	unknown     = worker.PublicError("InfluxDB did not confirm this operation. Check its outcome before retrying.")
)
const (
	listDB              = "influxdb_list_databases"
	listMeasurements    = "influxdb_list_measurements"
	describeMeasurement = "influxdb_describe"
	query               = "influxdb_query"
	write               = "influxdb_write"
	create              = "influxdb_create_database"
	remove              = "influxdb_delete"
)

var tools = []string{listDB, listMeasurements, describeMeasurement, query, write, create, remove}

type config struct {
	URL, Version, Organization string
	Auth                       struct{ Method, Username string }
	Databases                  []string
	Advanced                   struct{ MaxRows, MaxResponseKB, MaxWritePoints int }
	SSHTunnel                  struct{ Host string }
	filters                    []*regexp.Regexp
}

var name = regexp.MustCompile("^[^\\x00-\\x1f\\x7f]{1,255}$")
var safe = regexp.MustCompile("^[^\\x00-\\x1f\\x7f\"\\\\]{1,255}$")
var parameter = regexp.MustCompile("^[a-zA-Z_][a-zA-Z0-9_]{0,63}$")
var tagName = regexp.MustCompile("^[a-zA-Z][a-zA-Z0-9_]{0,63}$")

func settings(c gpp.ConnectionConfig) (config, error) {
	var s config
	s.Version = "3"
	s.Auth.Method = "token"
	s.Advanced.MaxRows = 1000
	s.Advanced.MaxWritePoints = 1000
	s.Advanced.MaxResponseKB = 1024
	if json.Unmarshal(c.Config, &s) != nil {
		return s, configError
	}
	u, e := url.Parse(s.URL)
	if e != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || strings.ContainsAny(u.Path, "\\\r\n") || u.RawPath != "" {
		return s, configError
	}
	for _, part := range strings.Split(u.Path, "/") {
		if part == "." || part == ".." {
			return s, configError
		}
	}
	if u.Scheme != "https" && (u.Scheme != "http" || s.SSHTunnel.Host == "" && !slices.Contains([]string{"127.0.0.1", "localhost", "::1"}, u.Hostname())) {
		return s, configError
	}
	s.URL = strings.TrimRight(s.URL, "/")
	if !slices.Contains([]string{"1", "2", "3"}, s.Version) || s.Organization != "" && !name.MatchString(s.Organization) {
		return s, configError
	}
	switch s.Auth.Method {
	case "password":
		if s.Version != "1" || !name.MatchString(s.Auth.Username) || strings.Contains(s.Auth.Username, ":") {
			return s, configError
		}
	case "token":
		if s.Version == "1" {
			return s, configError
		}
	case "none":
		if c.Env == gpp.EnvProd || s.Version == "2" {
			return s, configError
		}
	default:
		return s, configError
	}
	s.Advanced.MaxRows = max(1, min(10000, s.Advanced.MaxRows))
	s.Advanced.MaxWritePoints = max(1, min(10000, s.Advanced.MaxWritePoints))
	s.Advanced.MaxResponseKB = max(16, min(16384, s.Advanced.MaxResponseKB))
	for _, g := range s.Databases {
		if !name.MatchString(g) {
			return s, configError
		}
		pat := strings.NewReplacer("\\*", ".*", "\\?", ".").Replace(regexp.QuoteMeta(g))
		re, e := regexp.Compile("^" + pat + "$")
		if e != nil {
			return s, configError
		}
		s.filters = append(s.filters, re)
	}
	return s, nil
}
func (s config) allows(db string) bool {
	return name.MatchString(db) && strings.TrimSpace(db) == db && (len(s.filters) == 0 || slices.ContainsFunc(s.filters, func(re *regexp.Regexp) bool { return re.MatchString(db) }))
}

type plan struct {
	config
	conn                                                                gpp.ConnectionConfig
	tool, db, measurement, rp, precision, lines, language, q, statement string
	start, stop                                                         time.Time
	tags                                                                map[string]string
	args, params                                                        obj
	limit, budget, cell, points                                         int
	measurements                                                        []string
	mutate                                                              bool
}

func build(c gpp.ConnectionConfig, tool string, b []byte, l gpp.Limits) (plan, error) {
	cfg, e := settings(c)
	r := plan{config: cfg, conn: c, tool: tool}
	if e != nil {
		return r, e
	}
	if !slices.Contains(tools, tool) || decode(b, &r.args) != nil || r.args == nil {
		return r, invalid
	}
	a := r.args
	r.db = str(a["database"])
	r.measurement = str(a["measurement"])
	r.rp = str(a["retentionPolicy"])
	r.limit = 100
	if tool == listMeasurements {
		r.limit = 200
	}
	if v, ok := a["limit"]; ok {
		n, ok := v.(json.Number)
		count, e := strconv.Atoi(n.String())
		if !ok || e != nil || count < 1 {
			return r, invalid
		}
		r.limit = count
	}
	r.limit = min(r.limit, cfg.Advanced.MaxRows)
	if l.MaxRows > 0 {
		r.limit = min(r.limit, l.MaxRows)
	}
	r.budget = cfg.Advanced.MaxResponseKB * 1024
	if l.MaxResponseBytes > 0 {
		r.budget = min(r.budget, int(l.MaxResponseBytes))
	}
	r.cell = l.MaxCellChars
	if tool != listDB && (tool != query || a["database"] != nil) && !cfg.allows(r.db) {
		return r, scopeError
	}
	r.mutate = tool == write || tool == create || tool == remove
	if r.mutate {
		if strings.HasPrefix(r.db, "_") || cfg.Version == "2" && strings.TrimSpace(cfg.Organization) == "" {
			return r, scopeError
		}
		if l.MaxRequestBytes > 0 && int64(len(b)) > l.MaxRequestBytes {
			return r, invalid
		}
	}
	switch tool {
	case describeMeasurement:
		if !safe.MatchString(r.measurement) {
			return r, invalid
		}
	case query:
		r.q = str(a["query"])
		r.language = str(a["language"])
		if r.language == "" {
			r.language = "influxql"
			if cfg.Version == "3" {
				r.language = "sql"
			}
		}
		if len(r.q) == 0 || len(r.q) > 20000 || !utf8.ValidString(r.q) {
			return r, unsafe
		}
		if a["parameters"] != nil {
			params, ok := a["parameters"].(obj)
			if !ok || len(params) > 50 {
				return r, invalid
			}
			for k, v := range params {
				if !parameter.MatchString(k) {
					return r, invalid
				}
				switch x := v.(type) {
				case string:
					if len(x) > 10000 {
						return r, invalid
					}
				case bool:
				case json.Number:
					if _, e := x.Float64(); e != nil {
						return r, invalid
					}
				default:
					return r, invalid
				}
			}
			r.params = params
		}
		if r.language == "sql" && r.Version == "3" && r.db != "" {
			r.statement, e = sqlRead(r.q, r.db)
		} else if r.language == "influxql" {
			e = r.influxRead()
		} else {
			return r, unsafe
		}
	case write:
		r.precision = "ns"
		if v, ok := a["precision"]; ok {
			r.precision = str(v)
		}
		if a["retentionPolicy"] != nil && (cfg.Version != "1" || !name.MatchString(r.rp)) {
			return r, invalid
		}
		e = r.parseLines(str(a["lines"]))
	case create, remove:
		if !safe.MatchString(r.db) {
			return r, invalid
		}
		fields := strings.Fields("connection database note")
		if tool == remove {
			fields = append(fields, "measurement", "tags", "retentionPolicy", "start", "stop")
			if cfg.Version == "3" || !safe.MatchString(r.measurement) || strings.TrimSpace(r.measurement) == "" || cfg.Version == "1" && !safe.MatchString(r.rp) || cfg.Version != "1" && a["retentionPolicy"] != nil {
				return r, invalid
			}
			for field, dest := range map[string]*time.Time{"start": &r.start, "stop": &r.stop} {
				v, err := time.Parse(time.RFC3339Nano, str(a[field]))
				if err != nil || !time.Unix(0, v.UnixNano()).Equal(v) {
					return r, invalid
				}
				*dest = v.UTC()
			}
			if !r.stop.After(r.start) {
				return r, invalid
			}
			r.tags = map[string]string{}
			if tags, exists := a["tags"]; exists {
				m, ok := tags.(obj)
				if !ok || len(m) > 16 {
					return r, invalid
				}
				for k, v := range m {
					if !tagName.MatchString(k) || strings.EqualFold(k, "time") || !safe.MatchString(str(v)) || strings.TrimSpace(str(v)) == "" {
						return r, invalid
					}
					r.tags[k] = str(v)
				}
			}
		}
		for k := range a {
			if !slices.Contains(fields, k) {
				return r, invalid
			}
		}
	}
	return r, e
}
func (r *plan) parseLines(input string) error {
	units := map[string]int64{"ns": 1, "us": 1000, "ms": 1000000, "s": 1000000000}
	scale := units[r.precision]
	if len(input) > 1<<20 || scale == 0 || strings.ContainsRune(input, 0) {
		return invalid
	}
	lines := []string{}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(input, "\r\n", "\n"), "\n") {
		if line == "" {
			continue
		}
		if strings.ContainsAny(line, "\r\t") {
			return invalid
		}
		dec := lp.NewDecoder(strings.NewReader(line))
		if !dec.Next() {
			return invalid
		}
		m, e := dec.Measurement()
		if e != nil || len(m) == 0 {
			return invalid
		}
		measurement := string(m)
		if !seen[measurement] {
			seen[measurement] = true
			r.measurements = append(r.measurements, measurement)
		}
		names := map[string]bool{"time": true}
		for {
			k, _, e := dec.NextTag()
			if e != nil {
				return invalid
			}
			if k == nil {
				break
			}
			if names[string(k)] {
				return invalid
			}
			names[string(k)] = true
		}
		fields := 0
		for {
			k, v, e := dec.NextField()
			if e != nil {
				return invalid
			}
			if k == nil {
				break
			}
			if names[string(k)] || r.Version == "1" && v.Kind() == lp.Uint {
				return invalid
			}
			names[string(k)] = true
			fields++
		}
		ts, e := dec.TimeBytes()
		if e != nil || fields == 0 || dec.Next() || dec.Err() != nil {
			return invalid
		}
		if ts != nil {
			n, e := strconv.ParseInt(string(ts), 10, 64)
			if e != nil || n > 9223372036854775806/scale || n < -9223372036854775806/scale {
				return invalid
			}
		}
		lines = append(lines, line)
		if len(lines) > r.Advanced.MaxWritePoints {
			return invalid
		}
	}
	r.points = len(lines)
	if r.points == 0 {
		return invalid
	}
	r.lines = strings.Join(lines, "\n")
	return nil
}
func (r *plan) influxRead() error {
	if strings.Contains(r.q, "/*") || strings.Contains(r.q, "--") || strings.Contains(r.q, "|>") {
		return unsafe
	}
	parser := influxql.NewParser(strings.NewReader(r.q))
	params := map[string]any{}
	for k, v := range r.params {
		if n, ok := v.(json.Number); ok {
			v, _ = n.Float64()
		}
		params[k] = v
	}
	parser.SetParams(params)
	q, e := parser.ParseQuery()
	if e != nil || len(q.Statements) != 1 {
		return unsafe
	}
	stmt := q.Statements[0]
	switch st := stmt.(type) {
	case *influxql.ShowDatabasesStatement:
		r.statement = "SHOW DATABASES"
		return nil
	case *influxql.SelectStatement:
		r.statement = "SELECT"
	case *influxql.ExplainStatement:
		if st.Analyze {
			return unsafe
		}
		r.statement = "EXPLAIN"
		stmt = st.Statement
	case *influxql.ShowMeasurementsStatement, *influxql.ShowMeasurementCardinalityStatement, *influxql.ShowFieldKeysStatement, *influxql.ShowFieldKeyCardinalityStatement, *influxql.ShowTagKeysStatement, *influxql.ShowTagKeyCardinalityStatement, *influxql.ShowTagValuesStatement, *influxql.ShowTagValuesCardinalityStatement, *influxql.ShowSeriesStatement, *influxql.ShowSeriesCardinalityStatement, *influxql.ShowRetentionPoliciesStatement:
		r.statement = "SHOW"
	default:
		return unsafe
	}
	def := r.db
	if d, ok := stmt.(interface{ DefaultDatabase() string }); ok && d.DefaultDatabase() != "" {
		def = d.DefaultDatabase()
		if !r.allows(def) {
			return scopeError
		}
	}
	if def == "" && r.statement == "SHOW" {
		return scopeError
	}
	var refusal error
	influxql.WalkFunc(stmt, func(n influxql.Node) {
		switch x := n.(type) {
		case *influxql.SelectStatement:
			if x.Target != nil {
				refusal = unsafe
			}
		case *influxql.Measurement:
			db := x.Database
			if db == "" {
				db = def
			}
			if !r.allows(db) || strings.EqualFold(db, "_internal") && (strings.EqualFold(x.Name, "query_log") || x.Regex != nil) {
				refusal = scopeError
			}
		}
	})
	return refusal
}
