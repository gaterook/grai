package google

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/google/uuid"
)

// spUnconfirmed reports a DML commit or a schema change that Spanner may have
// applied although it did not confirm it: the request that carried it ended
// as mayHaveApplied says, or Spanner accepted the schema change and polling
// its operation then failed.
const spUnconfirmed = worker.PublicError("Spanner did not confirm this change. Check its result before retrying.")

var (
	spInstance = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}[a-z0-9]$")
	spDatabase = regexp.MustCompile("^[a-z][a-z0-9_-]{0,28}[a-z0-9]$")
	spRole     = regexp.MustCompile("^[A-Za-z][A-Za-z0-9_]{0,127}$")
	spChild    = regexp.MustCompile("^[A-Za-z0-9._~-]+$")
	spHistory  = regexp.MustCompile("(?i)(QUERY_STATS_|READ_STATS_TOP_|TXN_STATS_TOP_|LOCK_STATS_TOP_|OLDEST_ACTIVE_QUERIES|ACTIVE_QUERIES_SUMMARY|ACTIVE_PARTITIONED_DMLS)")
	// Prediction functions send rows to a Vertex AI endpoint the statement names, so
	// any mention of them is refused, in whatever way the statement is read.
	spPredict = regexp.MustCompile("(?i)\\bml[._]predict")
)

type spanner struct {
	base, db, project, instance, database, role, session, kind string
	pg, ddl                                                    bool
}

func spannerDriver() worker.Driver {
	d := driver("spanner", openSpanner, "list_tables", "describe_table", "explain", "query", "execute", "batch_dml")
	d.Prepare = nil
	return d
}
func openSpanner(r *request) (provider, error) {
	s := &spanner{project: str(r.cfg["project"]), instance: str(r.cfg["instance"]), database: str(r.cfg["database"]), role: text(r.cfg, "advanced", "databaseRole")}
	if !projectID.MatchString(s.project) && !(r.op == "" && s.project == "") || s.instance != "" && !spInstance.MatchString(s.instance) || s.database != "" && !spDatabase.MatchString(s.database) || s.role != "" && !spRole.MatchString(s.role) {
		return nil, invalid
	}
	if r.op != "" && (s.instance == "" || s.database == "") {
		return nil, invalid
	}
	if e := r.emulate(); e != nil {
		return nil, e
	}
	s.base = "https://spanner.googleapis.com/v1/"
	if r.emulator != "" {
		if s.role != "" {
			return nil, denied
		}
		s.base = r.emulator + "/v1/"
	}
	s.db = "projects/" + s.project + "/instances/" + s.instance + "/databases/" + s.database
	r.scope = "https://www.googleapis.com/auth/spanner.data https://www.googleapis.com/auth/spanner.admin"
	return s, nil
}
func (s *spanner) validate(r *request) error {
	r.preview.Target = s.project + "/" + s.instance + "/" + s.database
	if r.emulator != "" {
		r.preview.Target = r.emulator + " · " + r.preview.Target
	}
	switch r.op {
	case "list_tables":
		if n := str(r.args["schema"]); n != "" && !paramName.MatchString(n) {
			return invalid
		}
	case "describe_table":
		parts := strings.Split(str(r.args["table"]), ".")
		if len(parts) > 2 {
			return invalid
		}
		for _, n := range parts {
			if !paramName.MatchString(n) {
				return invalid
			}
		}
	case "batch_dml":
		items := array(r.args["statements"])
		if len(items) == 0 || len(items) > 100 || r.limits.MaxRequestBytes > 0 && int64(len(raw(items))) > r.limits.MaxRequestBytes {
			return invalid
		}
		r.write = true
		for _, v := range items {
			if e := s.validateSQL(object(v), r.op); e != nil {
				return e
			}
		}
		r.preview.Kind = "CODE"
		r.preview.Language = "json"
		r.preview.Text = string(raw(items))
	case "execute", "query", "explain":
		if mode := str(r.args["mode"]); r.op == "explain" && mode != "" && mode != "plan" && mode != "profile" {
			return invalid
		}
		if e := s.validateSQL(r.args, r.op); e != nil {
			return e
		}
		r.write = r.op == "execute"
		if params := array(r.args["parameters"]); len(params) > 0 {
			r.preview.Fields = append(r.preview.Fields, gpp.ActionField{Label: "Parameters", Value: string(raw(params))})
		}
	default:
		return invalid
	}
	return nil
}
func (s *spanner) validateSQL(args obj, op string) error {
	kind, ddl, e := checkSpannerSQL(str(args["sql"]), op, len(array(args["parameters"])), false)
	if e != nil {
		return e
	}
	s.kind = kind
	if ddl {
		s.ddl = true
	}
	return s.bind(obj{}, args["parameters"])
}

// checkSpannerSQL reads one statement in the GoogleSQL or the PostgreSQL dialect and
// says what kind of statement it is.
func checkSpannerSQL(sql, op string, parameters int, pg bool) (kind string, ddl bool, err error) {
	read := scan
	if pg {
		read = scanPostgres
	}
	t, e := read(sql)
	if e != nil {
		return "", false, e
	}
	kind = t.word(t.skip(0, "("))
	write := op == "execute" || op == "batch_dml"
	switch kind {
	case "SELECT", "WITH", "GRAPH", "VALUES", "TABLE", "FROM":
		if write {
			return "", false, denied
		}
	case "INSERT", "UPDATE", "DELETE":
		if !write {
			return "", false, denied
		}
	case "CREATE", "ALTER", "DROP", "RENAME", "ANALYZE":
		if op != "execute" || parameters != 0 {
			return "", false, denied
		}
		ddl = true
		j := t.skip(1, "OR REPLACE IF NOT EXISTS")
		switch t.word(j) {
		case "ROLE", "DATABASE", "MODEL", "PLACEMENT", "LOCALITY":
			return "", false, denied
		}
	default:
		return "", false, denied
	}
	if spHistory.MatchString(sql) || spPredict.MatchString(sql) {
		return "", false, denied
	}
	for i, tok := range t {
		if tok.name != "" && t.word(i-1) != "." {
			name := strings.ToUpper(t.name(i))
			if strings.HasPrefix(name, "ML.PREDICT") || strings.HasPrefix(name, "SPANNER.ML_PREDICT") || strings.HasPrefix(name, "ML_PREDICT") {
				return "", false, denied
			}
		}
		if !write {
			switch tok.word {
			case "DELETE", "INSERT", "UPDATE", "CREATE", "ALTER", "DROP", "CALL", "EXECUTE", "GRANT", "REVOKE":
				return "", false, denied
			}
		}
	}
	return kind, ddl, nil
}

// recheckPostgres checks the statements again as PostgreSQL reads them. The
// database's dialect is known only once a session is open, after the call was
// classified, and nothing has run yet. Schema changes run without a session, only
// after the person approved their exact text.
func (s *spanner) recheckPostgres(r *request) error {
	statements := []obj{r.args}
	if r.op == "batch_dml" {
		statements = nil
		for _, v := range array(r.args["statements"]) {
			statements = append(statements, object(v))
		}
	}
	for _, st := range statements {
		kind, ddl, e := checkSpannerSQL(str(st["sql"]), r.op, len(array(st["parameters"])), true)
		if e != nil {
			return e
		}
		if ddl != s.ddl || r.op != "batch_dml" && kind != s.kind {
			return denied
		}
	}
	return nil
}
func (s *spanner) bind(body obj, parameters any) error {
	list := array(parameters)
	if parameters != nil && list == nil || len(list) > 100 {
		return invalid
	}
	if len(list) == 0 {
		return nil
	}
	params, types := obj{}, obj{}
	for _, v := range list {
		p := object(v)
		name, k := str(p["name"]), str(p["type"])
		value, ok := p["value"]
		if !ok || !paramName.MatchString(name) || types[name] != nil {
			return invalid
		}
		typ := obj{"code": k}
		if s.pg && k == "NUMERIC" {
			typ["typeAnnotation"] = "PG_NUMERIC"
		}
		if s.pg && k == "JSON" {
			typ["typeAnnotation"] = "PG_JSONB"
		}
		switch k {
		case "BOOL", "INT64", "FLOAT64", "NUMERIC", "DATE", "TIMESTAMP", "STRING", "JSON", "BYTES":
		default:
			return invalid
		}
		if value != nil {
			text := fmt.Sprint(value)
			var err error
			switch k {
			case "BOOL":
				if _, ok := value.(bool); !ok {
					return invalid
				}
			case "FLOAT64":
				if _, ok := value.(json.Number); !ok && text != "NaN" && text != "Infinity" && text != "-Infinity" {
					return invalid
				}
			case "INT64":
				_, err = strconv.ParseInt(text, 10, 64)
				value = text
			case "NUMERIC":
				_, err = strconv.ParseFloat(text, 64)
				value = text
			case "DATE":
				_, err = time.Parse("2006-01-02", text)
			case "TIMESTAMP":
				_, err = time.Parse(time.RFC3339Nano, text)
			case "BYTES":
				_, err = base64.StdEncoding.DecodeString(text)
			case "STRING", "JSON":
				if _, ok := value.(string); !ok {
					return invalid
				}
			}
			if err != nil {
				return invalid
			}
		}
		types[name] = typ
		params[name] = value
	}
	body["paramTypes"] = types
	body["params"] = params
	return nil
}
func (s *spanner) prepare(*request) error { return nil }
func (s *spanner) child(n, kind string) bool {
	id, ok := strings.CutPrefix(n, s.db+"/"+kind+"/")
	return ok && spChild.MatchString(id) && id != "." && id != ".."
}
func (s *spanner) open(r *request) error {
	if s.database == "" || s.instance == "" || s.project == "" {
		return invalid
	}
	session := obj{"labels": obj{"client": "gaterook"}}
	if s.role != "" {
		session["creatorRole"] = s.role
	}
	p, e := r.api("POST", s.base+s.db+"/sessions", obj{"session": session})
	if e != nil {
		return e
	}
	if !s.child(str(p["name"]), "sessions") {
		return malformed
	}
	s.session = s.base + str(p["name"])
	return nil
}
func (s *spanner) cleanup(r *request, tx string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), 3*time.Second)
	defer cancel()
	cleanup := *r
	cleanup.ctx = ctx
	if tx != "" {
		_, _ = cleanup.api("POST", s.session+":rollback", obj{"transactionId": tx})
	} else {
		_, _ = cleanup.api("DELETE", s.session, nil)
	}
}
func (s *spanner) run(r *request) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	if s.ddl {
		return s.schemaChange(r)
	}
	if e := s.open(r); e != nil {
		return empty, e
	}
	defer s.cleanup(r, "")
	if e := s.dialect(r); e != nil {
		return empty, e
	}
	if s.pg && (r.op == "query" || r.op == "explain" || r.op == "execute" || r.op == "batch_dml") {
		if e := s.recheckPostgres(r); e != nil {
			return empty, e
		}
	}
	switch r.op {
	case "list_tables":
		return s.list(r)
	case "describe_table":
		return s.table(r)
	case "execute", "batch_dml":
		return s.change(r)
	default:
		return s.read(r)
	}
}
func (s *spanner) schemaChange(r *request) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	id := r.approvalID
	if id == "" {
		id = r.callID
	}
	if id == "" {
		id = uuid.NewString()
	}
	digest := sha256.Sum256([]byte(id))
	operation := fmt.Sprintf("grai_%x", digest[:16])
	p, status, e := r.send("PATCH", s.base+s.db+"/ddl", obj{"operationId": operation, "statements": []any{r.args["sql"]}})
	if mayHaveApplied(status, e) {
		return empty, spUnconfirmed
	}
	if e != nil && status != 409 {
		return empty, e
	}
	var op obj
	// Spanner accepted the schema change, but its operation cannot be read.
	if status != 409 && decode(p, &op) != nil {
		return empty, spUnconfirmed
	}
	name := str(op["name"])
	if name == "" {
		name = s.db + "/operations/" + operation
	}
	if !s.child(name, "operations") {
		return empty, denied
	}
	for delay := 300 * time.Millisecond; op["done"] != true; delay = min(time.Second*2, delay*2) {
		if deadline, ok := r.ctx.Deadline(); ok && time.Until(deadline) < 2*time.Second {
			break
		}
		if wait(r.ctx, delay) != nil {
			break
		}
		// Spanner accepted the schema change and may still apply it, so a poll
		// that fails in any way, with any status or with none, says nothing
		// about the change and leaves it unconfirmed.
		if op, e = r.api("GET", s.base+name, nil); e != nil {
			return empty, spUnconfirmed
		}
		if str(op["name"]) != name {
			return empty, denied
		}
	}
	if op["error"] != nil {
		return empty, worker.PublicError("Spanner rejected this schema change.")
	}
	return result(obj{"statement": s.kind, "applied": op["done"] == true, "operation": name}, "Spanner schema operation "+name+"."), nil
}
func (s *spanner) change(r *request) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	tx, e := r.api("POST", s.session+":beginTransaction", obj{"options": obj{"readWrite": obj{}}, "requestOptions": obj{"transactionTag": "gaterook-change"}})
	if e != nil {
		return empty, e
	}
	id := str(tx["id"])
	if id == "" {
		return empty, malformed
	}
	commit := false
	defer func() {
		if !commit {
			s.cleanup(r, id)
		}
	}()
	body := obj{"seqno": "1", "transaction": obj{"id": id}}
	out := obj{"committed": true}
	if r.op == "batch_dml" {
		var statements []obj
		for _, v := range array(r.args["statements"]) {
			st := obj{"sql": text(v, "sql")}
			if e = s.bind(st, at(v, "parameters")); e != nil {
				return empty, e
			}
			statements = append(statements, st)
		}
		body["statements"] = statements
		answer, e := r.api("POST", s.session+":executeBatchDml", body)
		if e != nil {
			return empty, e
		}
		sets := array(answer["resultSets"])
		if object(answer["status"]) == nil || num(at(answer, "status", "code"), 0) != 0 || len(sets) != len(statements) {
			return empty, worker.PublicError("Batch rejected. No changes were committed.")
		}
		counts := []int64{}
		for _, v := range sets {
			counts = append(counts, num(at(v, "stats", "rowCountExact"), 0))
		}
		out["rowsAffected"] = counts
	} else {
		body["sql"] = r.args["sql"]
		body["requestOptions"] = obj{"requestTag": "gaterook-change"}
		if e = s.bind(body, r.args["parameters"]); e != nil {
			return empty, e
		}
		answer, e := r.api("POST", s.session+":executeSql", body)
		if e != nil {
			return empty, e
		}
		out["statement"] = s.kind
		out["rowsAffected"] = num(at(answer, "stats", "rowCountExact"), 0)
		if rows := array(answer["rows"]); len(rows) > 0 {
			out["returned"] = rows[:min(len(rows), r.limit(100, 100))]
		}
	}
	commit = true
	saved, status, e := r.call("POST", s.session+":commit", obj{"transactionId": id, "returnCommitStats": true})
	if e != nil {
		// A commit may have been applied when mayHaveApplied says so: its
		// request was written and got no answer, or Google answered with a
		// status or an unreadable body that can follow a commit. Any other
		// error status, such as 409 for ABORTED, committed nothing, and a
		// commit that failed before it was written never reached Spanner.
		if mayHaveApplied(status, e) {
			return empty, spUnconfirmed
		}
		return empty, e
	}
	if t := saved["commitTimestamp"]; t != nil {
		out["commitTimestamp"] = t
	}
	if n := at(saved, "commitStats", "mutationCount"); n != nil {
		out["mutations"] = integer(n)
	}
	return result(out, "Spanner committed the transaction."), nil
}
