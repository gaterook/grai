package google

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

const bqAPI = "https://bigquery.googleapis.com/bigquery/v2/projects/"

var (
	bqProject  = regexp.MustCompile("^([a-z0-9.-]{1,63}:)?[a-z][a-z0-9-]{4,28}[a-z0-9]$")
	bqDataset  = regexp.MustCompile("^[A-Za-z0-9_]+$")
	bqTable    = regexp.MustCompile("^[\\p{L}\\p{M}\\p{N}\\p{Pc}\\p{Pd} $*-]+$")
	bqLocation = regexp.MustCompile("^[A-Za-z0-9-]{2,40}$")
	bqJobID    = regexp.MustCompile("^[A-Za-z0-9_-]+$")
	bqHistory  = regexp.MustCompile("(?i)(^|[.])INFORMATION_SCHEMA[.](JOBS|JOB_CHANGES|JOB_TIMELINE|SESSIONS|RESERVATIONS_TIMELINE|QUERY_INSIGHTS)")
)

type bigquery struct {
	jobs                          *bqJobs
	project, location, base, kind string
	maxBytes                      int64
	datasets                      []string
	parameters                    []obj
	target                        []string
}

func bigqueryDriver() worker.Driver {
	jobs := new(bqJobs)
	return driver("bigquery", func(r *request) (provider, error) {
		b := &bigquery{jobs: jobs, project: str(r.cfg["project"]), location: str(r.cfg["location"])}
		if b.project != "" && !bqProject.MatchString(b.project) || b.project == "" && r.op != "" || b.location != "" && !bqLocation.MatchString(b.location) {
			return nil, invalid
		}
		b.base = bqAPI + url.PathEscape(b.project)
		b.maxBytes = max(10, min(100<<20, num(at(r.cfg, "advanced", "maxMbBilled"), 10240))) << 20
		for _, g := range array(r.cfg["datasets"]) {
			if str(g) == "" {
				return nil, invalid
			}
			b.datasets = append(b.datasets, str(g))
		}
		r.scope = "https://www.googleapis.com/auth/bigquery"
		return b, nil
	}, "list_datasets", "list_tables", "describe_table", "preview_rows", "dry_run", "query", "execute", "list_routines", "list_models", "job_history", "job_status", "job_cancel")
}
func (b *bigquery) allowed(project, dataset string) bool {
	for _, g := range b.datasets {
		p, d := b.project, g
		if i := strings.LastIndexByte(g, '.'); i >= 0 {
			p = g[:i]
			d = g[i+1:]
		}
		yes, _ := path.Match(strings.ToLower(p), strings.ToLower(project))
		ok, _ := path.Match(d, dataset)
		if yes && ok {
			return true
		}
	}
	return len(b.datasets) == 0
}
func (b *bigquery) name(s string, table bool) ([]string, error) {
	if len(s) >= 2 && s[0] == 96 && s[len(s)-1] == 96 {
		s = s[1 : len(s)-1]
	}
	name := ""
	if table {
		i := strings.LastIndexByte(s, '.')
		if i < 0 {
			return nil, invalid
		}
		name, s = s[i+1:], s[:i]
		if len(name) > 1024 || !bqTable.MatchString(name) || bqHistory.MatchString(s+"."+name) {
			return nil, denied
		}
	}
	project, dataset := b.project, s
	if i := strings.LastIndexByte(s, '.'); i >= 0 {
		project, dataset = s[:i], s[i+1:]
	}
	if !bqProject.MatchString(project) || len(dataset) > 1024 || !bqDataset.MatchString(dataset) {
		return nil, invalid
	}
	if !b.allowed(project, dataset) {
		return nil, denied
	}
	n := []string{project, dataset}
	if table {
		n = append(n, name)
	}
	return n, nil
}
func (b *bigquery) validate(r *request) error {
	r.preview.Target = b.project
	switch r.op {
	case "list_datasets", "job_history":
		return nil
	case "job_cancel", "job_status":
		r.write = r.op == "job_cancel"
		if str(r.args["handle"]) == "" {
			return invalid
		}
		return nil
	case "list_tables", "list_routines", "list_models":
		n, e := b.name(str(r.args["dataset"]), false)
		if e != nil {
			return e
		}
		b.target = n
		return nil
	case "describe_table", "preview_rows":
		n, e := b.name(str(r.args["table"]), true)
		if e != nil {
			return e
		}
		b.target = n
		if r.op == "preview_rows" {
			if strings.ContainsAny(n[2], "*$") || len(array(r.args["fields"])) > 100 {
				return invalid
			}
			for _, v := range array(r.args["fields"]) {
				if !bqDataset.MatchString(str(v)) {
					return invalid
				}
			}
		}
		return nil
	case "query", "dry_run", "execute":
		return b.validateSQL(r)
	}
	return invalid
}
func (b *bigquery) validateSQL(r *request) error {
	t, e := scan(str(r.args["sql"]))
	if e != nil {
		return e
	}
	i := t.skip(0, "(")
	b.kind = t.word(i)
	change := false
	switch b.kind {
	case "SELECT", "WITH":
	case "INSERT", "DELETE", "UPDATE", "MERGE", "TRUNCATE", "CREATE", "ALTER", "DROP", "UNDROP":
		change = true
		j := t.skip(i+1, "OR REPLACE IF NOT EXISTS INTO FROM MATERIALIZED TEMP TEMPORARY")
		switch t.word(j) {
		case "CAPACITY", "RESERVATION", "ASSIGNMENT", "BI_CAPACITY", "PROJECT", "ORGANIZATION", "ROW", "EXTERNAL", "CONNECTION", "PROCEDURE":
			return denied
		}
		schema := t.word(j) == "SCHEMA"
		j = t.skip(j, "VIEW TABLE SCHEMA MODEL FUNCTION IF NOT EXISTS")
		if len(b.datasets) > 0 {
			n, e := b.name(t.name(j), !schema)
			if e != nil {
				return denied
			}
			b.target = n
		}
	default:
		return denied
	}
	if r.op != "dry_run" && change != (r.op == "execute") {
		return denied
	}
	r.write = r.op == "execute"
	for j, v := range t {
		if v.name == "" || t.word(j-1) == "." {
			continue
		}
		name := t.name(j)
		up := strings.ToUpper(name)
		if bqHistory.MatchString(up) || strings.HasPrefix(up, "EXTERNAL_QUERY") || strings.HasPrefix(up, "EXTERNAL_OBJECT_TRANSFORM") || strings.HasPrefix(up, "ML.GENERATE") || strings.HasPrefix(up, "ML.PROCESS_DOCUMENT") || strings.HasPrefix(up, "ML.TRANSLATE") || strings.HasPrefix(up, "ML.TRANSCRIBE") || strings.HasPrefix(up, "ML.UNDERSTAND_TEXT") || strings.HasPrefix(up, "ML.ANNOTATE_IMAGE") || strings.HasPrefix(up, "AI.") {
			return denied
		}
		if i := strings.Index(up, "INFORMATION_SCHEMA."); i >= 0 && len(b.datasets) > 0 {
			if i == 0 {
				return denied
			}
			if _, e = b.name(strings.TrimSuffix(name[:i], "."), false); e != nil {
				return denied
			}
		}
		if !change {
			switch v.word {
			case "DELETE", "UPDATE", "MERGE", "INSERT", "TRUNCATE", "CREATE", "ALTER", "DROP", "EXECUTE", "CALL", "EXPORT", "LOAD", "GRANT", "REVOKE":
				return denied
			}
		}
	}
	params := array(r.args["parameters"])
	if len(params) > 100 || r.args["parameters"] != nil && params == nil {
		return invalid
	}
	seen := map[string]bool{}
	for _, v := range params {
		p := object(v)
		name, kind := str(p["name"]), str(p["type"])
		if !paramName.MatchString(name) || seen[name] {
			return invalid
		}
		switch kind {
		case "STRING", "INT64", "FLOAT64", "NUMERIC", "BIGNUMERIC", "BOOL", "DATE", "DATETIME", "TIME", "TIMESTAMP":
		default:
			return invalid
		}
		value, ok := p["value"]
		if !ok {
			return invalid
		}
		switch value.(type) {
		case string, bool, json.Number:
			value = fmt.Sprint(value)
		case nil:
		default:
			return invalid
		}
		seen[name] = true
		b.parameters = append(b.parameters, obj{"name": name, "parameterType": obj{"type": kind}, "parameterValue": obj{"value": value}})
	}
	if len(params) > 0 {
		r.preview.Fields = append(r.preview.Fields, gpp.ActionField{Label: "Parameters", Value: string(raw(params))})
	}
	return nil
}
func (b *bigquery) queryConfig(sql string) obj {
	o := obj{"query": sql, "useLegacySql": false}
	if len(b.parameters) > 0 {
		o["parameterMode"] = "NAMED"
		o["queryParameters"] = b.parameters
	}
	return o
}
func (b *bigquery) dry(r *request, sql string) (obj, error) {
	ref := obj{"projectId": b.project}
	if b.location != "" {
		ref["location"] = b.location
	}
	body := obj{"jobReference": ref, "configuration": obj{"dryRun": true, "query": b.queryConfig(sql)}}
	p, e := r.api("POST", b.base+"/jobs", body)
	if e != nil {
		return nil, e
	}
	stats := object(p["statistics"])
	q := object(stats["query"])
	kind := str(q["statementType"])
	if kind == "" || at(p, "status", "errorResult") != nil {
		return nil, malformed
	}
	n := num(q["totalBytesProcessed"], num(stats["totalBytesProcessed"], 0))
	out := obj{"statementType": kind, "bytesProcessed": n, "maxBytesBilled": b.maxBytes, "withinLimit": n <= b.maxBytes, "note": "A dry run. Nothing ran and nothing was billed."}
	if a := q["totalBytesProcessedAccuracy"]; a != nil {
		out["bytesAccuracy"] = a
	}
	for key, field := range map[string]string{"referencedTables": "tables", "referencedLogicalViews": "views", "ddlTargetTable": "target", "ddlTargetRoutine": "target", "ddlTargetDataset": "target", "ddlDestinationTable": "destination"} {
		items := array(q[key])
		if field == "target" || field == "destination" {
			if q[key] == nil {
				continue
			}
			items = []any{q[key]}
		}
		names := []string{}
		for _, v := range items {
			project, dataset, table := text(v, "projectId"), text(v, "datasetId"), text(v, "tableId")
			if key == "ddlTargetRoutine" {
				table = text(v, "routineId")
			}
			if project == "" || dataset == "" || !b.allowed(project, dataset) || bqHistory.MatchString(dataset+"."+table) {
				return nil, denied
			}
			name := project + "." + dataset
			if table != "" {
				name += "." + table
			}
			if field == "target" {
				out[field] = name
			} else if len(names) < 100 {
				names = append(names, name)
			}
		}
		if field == "tables" || field == "views" {
			out[field] = names
		}
	}
	if fields := array(at(q, "schema", "fields")); fields != nil {
		cols := bqColumns(fields)
		if len(cols) > 200 {
			out["moreColumns"] = len(cols) - 200
			cols = cols[:200]
		}
		out["columns"] = cols
	}
	if r.op != "dry_run" {
		if n > b.maxBytes {
			return nil, worker.PublicError("The BigQuery dry run exceeds this connection's billing limit.")
		}
		if r.write == (kind == "SELECT") {
			return nil, denied
		}
		if r.write {
			for _, off := range []string{"SCRIPT", "EXPORT", "LOAD", "CALL", "ROW_ACCESS_POLIC", "CAPACITY", "RESERVATION", "ASSIGNMENT", "UNKNOWN"} {
				if strings.Contains(kind, off) {
					return nil, denied
				}
			}
		}
	}
	if n <= b.maxBytes {
		if kind == "SELECT" {
			out["runsWith"] = "bigquery_query"
		} else {
			out["runsWith"] = "bigquery_execute"
		}
	}
	return out, nil
}
func (b *bigquery) prepare(r *request) error {
	if r.op == "job_cancel" {
		_, e := b.job(r, true)
		return e
	}
	if r.op != "execute" && r.op != "query" {
		return nil
	}
	out, e := b.dry(r, str(r.args["sql"]))
	if e != nil {
		return e
	}
	for _, key := range []string{"statementType", "target", "tables", "views", "bytesProcessed", "maxBytesBilled"} {
		if value := out[key]; value != nil {
			r.preview.Impact = append(r.preview.Impact, gpp.ActionField{Label: key, Value: fmt.Sprint(value)})
		}
	}
	return nil
}
func (b *bigquery) run(r *request) (gpp.ToolResult, error) {
	switch r.op {
	case "query", "execute":
		return b.query(r)
	case "dry_run":
		out, e := b.dry(r, str(r.args["sql"]))
		if e != nil {
			return gpp.ToolResult{}, e
		}
		return result(out, str(out["note"])), nil
	case "job_history", "job_status", "job_cancel":
		return b.job(r, false)
	case "preview_rows", "describe_table":
		return b.table(r)
	default:
		return b.list(r)
	}
}
func (b *bigquery) test(r *request, health bool) (gpp.TestResult, error) {
	var t gpp.TestResult
	if b.project == "" {
		return t, invalid
	}
	start := time.Now()
	p, e := r.api("GET", b.base+"/datasets?maxResults=200", nil)
	if e != nil || health {
		return t, e
	}
	var names []string
	for _, v := range array(p["datasets"]) {
		if n := text(v, "datasetReference", "datasetId"); b.allowed(b.project, n) {
			names = append(names, n)
		}
	}
	t.Checks = []gpp.TestCheck{{Name: "datasets", OK: true, Detail: strings.Join(names[:min(5, len(names))], ", "), Ms: time.Since(start).Milliseconds()}}
	start = time.Now()
	if _, e = b.dry(r, "SELECT 1"); e != nil {
		return t, e
	}
	t.Checks = append(t.Checks, gpp.TestCheck{Name: "jobs", OK: true, Detail: "Dry run", Ms: time.Since(start).Milliseconds()})
	t.ServerVersion = "BigQuery"
	t.Identity = r.auth.Identity
	t.Permissions = &gpp.TestPermissions{Level: "UNKNOWN", Read: "BigQuery reads with a dry run and billing limit."}
	t.MetadataUpdate = raw(obj{"serverVersion": "BigQuery", "project": b.project})
	return t, nil
}
func (b *bigquery) describe(r *request, name string) obj {
	o := obj{"project": b.project, "location": b.location, "datasets": b.datasets, "maxBytesBilled": b.maxBytes, "reads": "SELECT queries are checked with a dry run.", "changes": "One approved DML or DDL statement."}
	if name != "" {
		o["table"] = "Call bigquery_describe_table with table " + name + "."
	}
	return o
}
func (b *bigquery) suggest(r *request, scope gpp.SuggestScope) gpp.Suggestions {
	out := r.projectSuggestions(scope)
	if scope != gpp.SuggestScopeService || b.project == "" {
		return out
	}
	p, e := r.api("GET", b.base+"/datasets?maxResults=200", nil)
	if e != nil {
		out.Notes = append(out.Notes, msg(e))
		return out
	}
	var names, locations []string
	seen := map[string]bool{}
	for _, d := range array(p["datasets"]) {
		n := text(d, "datasetReference", "datasetId")
		if !b.allowed(b.project, n) {
			continue
		}
		names = append(names, n)
		if l := text(d, "location"); l != "" && !seen[l] {
			seen[l] = true
			locations = append(locations, l)
		}
	}
	out.Fields["/datasets"] = options(names, "BigQuery")
	out.Fields["/location"] = options(locations, "BigQuery")
	return out
}
