package aws

import (
	"cmp"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/awsauth"
)

func init() {
	p := provider{"dynamodb", []string{"dynamodb_list_tables", "dynamodb_describe_table", "dynamodb_query", "dynamodb_scan", "dynamodb_partiql", "dynamodb_execute", "dynamodb_batch_write", "dynamodb_stream_records", "dynamodb_create_table", "dynamodb_delete_table", "dynamodb_update_ttl"}, openDynamo}
	factories[p.kind] = p.driver
}

var (
	dynamoName = regexp.MustCompile("^[A-Za-z0-9_.-]{3,255}$")
	dynamoGlob = regexp.MustCompile("^[A-Za-z0-9_.*-]{1,255}$")
)

const dynamoCursor = "dd1."

type dynamo struct {
	awsauth.RPC
	region, prefix, table, policy string
	tables, testTables            []string
	consistent                    bool
}

func openDynamo(r *request) (backend, error) {
	m := r.config
	creds, adv := object(m["credentials"]), object(m["advanced"])
	spec, e := awsauth.Parse(raw(creds), "/credentials", r.region)
	if e != nil {
		return nil, e
	}
	d := &dynamo{region: r.region, tables: texts(m["tables"]), testTables: texts(adv["testTables"]), consistent: adv["consistentReads"] == true, prefix: "arn:" + awsauth.Partition(r.region) + ":dynamodb:" + r.region + ":"}
	d.RPC = awsauth.RPC{Client: awsauth.Client{Spec: spec, Label: r.cfg.Name, NoPolicy: creds["sessionPolicy"] == "none"}, Target: "DynamoDB_20120810", Service: "dynamodb", ContentType: "application/x-amz-json-1.0"}
	if endpoint := get(adv, "endpoint"); endpoint != "" {
		u, e := url.Parse(endpoint)
		if e != nil || r.cfg.Env != gpp.EnvDev || spec.RoleARN != "" || !slices.Contains([]string{"http", "https"}, u.Scheme) || !slices.Contains([]string{"localhost", "127.0.0.1", "::1"}, u.Hostname()) || u.User != nil || u.ForceQuery || u.RawQuery != "" || strings.Contains(endpoint, "#") || u.EscapedPath() != "" && u.EscapedPath() != "/" {
			return nil, denied
		}
		n, e := strconv.Atoi(u.Port())
		if e != nil || n < 1 || n > 65535 {
			return nil, invalid
		}
		d.Endpoint = u.Scheme + "://" + u.Host + "/"
	}
	if m["tables"] != nil && (array(m["tables"]) == nil || len(d.tables) != len(array(m["tables"]))) {
		return nil, invalid
	}
	var resources []string
	for _, t := range d.tables {
		if !dynamoGlob.MatchString(t) {
			return nil, invalid
		}
		resources = append(resources, d.arn(t), d.arn(t)+"/index/*")
	}
	policy := func(resources []string) string {
		return awsauth.Policy(awsauth.Allow("dynamodb:DescribeTable dynamodb:DescribeTimeToLive dynamodb:Query dynamodb:Scan dynamodb:GetItem dynamodb:BatchGetItem dynamodb:PartiQLSelect", resources...), awsauth.Allow("dynamodb:ListTables"))
	}
	d.policy = policy(resources)
	if len(d.policy) > 2048 {
		d.policy = policy(nil)
	}
	return d, nil
}
func (d *dynamo) arn(t string) string { return d.prefix + "*:table/" + t }
func (d *dynamo) read(r *request, op string, req obj) (obj, error) {
	return d.Call(r.ctx, r.s, op, d.policy, req, false)
}
func (d *dynamo) write(r *request, op string, req obj, stmt awsauth.Statement) (obj, error) {
	return d.Call(r.ctx, r.s, op, awsauth.Policy(stmt), req, true)
}
func (d *dynamo) target(r *request) string {
	return strings.TrimSuffix(r.cfg.Name+" · "+cmp.Or(strings.TrimSuffix(d.Endpoint, "/"), d.region)+" · "+d.table, " · ")
}
func (d *dynamo) plan(r *request) (action, error) {
	d.table = str(r.args["table"])
	var verb string
	if r.tool == "dynamodb_partiql" || r.tool == "dynamodb_execute" {
		verb, d.table = partiQL(str(r.args["statement"]))
		if verb == "" || ((verb == "SELECT") != (r.tool == "dynamodb_partiql")) {
			return action{}, worker.PublicError("Use one PartiQL SELECT for a read or one INSERT, UPDATE or DELETE for an approved change.")
		}
		params := array(r.args["parameters"])
		if params == nil && r.args["parameters"] != nil {
			return action{}, invalid
		}
		for _, v := range params {
			if _, e := typed(v, 0, 0); e != nil {
				return action{}, e
			}
		}
	}
	if r.tool != "dynamodb_list_tables" && (!dynamoName.MatchString(d.table) || !allows(d.tables, d.table)) {
		return action{}, worker.PublicError("Select a table allowed on this connection.")
	}
	a := action{preview: gpp.ActionPreview{Kind: "JSON", Language: "json", Text: string(raw(r.args)), Target: d.target(r), Summary: r.tool + " on " + r.cfg.Name, AuditFacets: map[string]string{"tool": r.tool}}, facts: obj{"table": d.table}}
	v := &a.preview
	if d.Endpoint != "" {
		v.Fields = append(v.Fields, gpp.ActionField{Label: "Local endpoint", Value: d.Endpoint})
	}
	switch r.tool {
	case "dynamodb_list_tables":
		a.run = func() (gpp.ToolResult, error) { return d.list(r) }
	case "dynamodb_describe_table":
		a.run = func() (gpp.ToolResult, error) { return d.describeTable(r) }
	case "dynamodb_stream_records":
		a.run = func() (gpp.ToolResult, error) { return d.stream(r) }
	case "dynamodb_partiql", "dynamodb_query", "dynamodb_scan":
		if e := checkValues(r.args["values"]); e != nil {
			return action{}, e
		}
		if r.tool == "dynamodb_query" && get(r.args, "keyCondition") == "" {
			return action{}, worker.PublicError("Set keyCondition to a partition key expression.")
		}
		a.run = func() (gpp.ToolResult, error) { return d.items(r) }
		if r.tool == "dynamodb_scan" {
			v.Impact = []gpp.ActionField{{Label: "Reads", Value: "Scans the table or index up to the limit. Each item consumes read capacity."}}
		}
	case "dynamodb_execute":
		a.mutation = true
		a.facts["statement"] = verb
		v.Kind = "SQL"
		v.Language = "sql"
		v.Text = str(r.args["statement"])
		v.Summary = verb + " on " + d.table
		if params := r.args["parameters"]; params != nil {
			v.Fields = append(v.Fields, gpp.ActionField{Label: "Parameters", Value: clip(string(raw(params)), 2000)})
		}
		v.Impact = []gpp.ActionField{{Label: "Effect", Value: "One item by primary key. An unknown outcome is never retried."}}
		a.run = func() (gpp.ToolResult, error) {
			arn := d.arn(d.table)
			m, e := d.write(r, "ExecuteStatement", d.statement(r), awsauth.Allow("dynamodb:PartiQLInsert dynamodb:PartiQLUpdate dynamodb:PartiQLDelete dynamodb:PartiQLSelect", arn, arn+"/index/*"))
			if e != nil {
				return gpp.ToolResult{}, e
			}
			return result(obj{"committed": true, "statement": verb, "table": d.table, "consumedCapacity": capacity(m)}, verb+" on "+d.table+" completed."), nil
		}
	case "dynamodb_batch_write":
		return d.batch(r, a)
	case "dynamodb_create_table", "dynamodb_delete_table", "dynamodb_update_ttl":
		return d.change(r, a)
	default:
		return action{}, invalid
	}
	if a.mutation && (d.Spec.RoleARN == "" || d.NoPolicy) {
		v.Warnings = append(v.Warnings, "The credentials' own permissions apply to this change.")
	}
	return a, nil
}
func (d *dynamo) test(r *request, health bool) (gpp.TestResult, error) {
	var out gpp.TestResult
	start := time.Now()
	if health {
		_, e := d.read(r, "ListTables", obj{"Limit": 1})
		return out, e
	}
	meta := obj{"region": d.region, "serverVersion": "DynamoDB " + d.region}
	if d.Endpoint == "" {
		arn, account, e := d.Identity(r.ctx, r.s, d.policy)
		if e != nil {
			return out, e
		}
		meta["account"] = account
		out.Identity = arn
		out.Checks = append(out.Checks, gpp.TestCheck{Name: "identity", OK: true, Detail: arn, Ms: time.Since(start).Milliseconds()})
		if d.Spec.RoleARN == "" {
			out.Hints = append(out.Hints, gpp.TestHint{Severity: "WARNING", Code: "dynamodb.no-role", Field: "/credentials/roleArn", Text: "Use an assumed role to scope each AWS operation."})
		}
		if d.NoPolicy && d.Spec.RoleARN != "" {
			out.Hints = append(out.Hints, gpp.TestHint{Severity: "WARNING", Code: "dynamodb.no-session-policy", Field: "/credentials/sessionPolicy", Text: "This role has no generated session policy."})
		}
	} else {
		meta["serverVersion"] = "Local endpoint " + strings.TrimSuffix(d.Endpoint, "/")
		meta["endpoint"] = "local"
		out.Checks = append(out.Checks, gpp.TestCheck{Name: "endpoint", OK: true, Detail: d.Endpoint})
		out.Hints = append(out.Hints, gpp.TestHint{Severity: "INFO", Code: "dynamodb.local-endpoint", Field: "/advanced/endpoint", Text: "Requests go to " + d.Endpoint})
	}
	start = time.Now()
	m, e := d.read(r, "ListTables", obj{"Limit": 100})
	if e != nil {
		return out, e
	}
	n := 0
	for _, v := range texts(m["TableNames"]) {
		if allows(d.tables, v) {
			n++
		}
	}
	out.Checks = append(out.Checks, gpp.TestCheck{Name: "tables", OK: true, Detail: fmt.Sprintf("%d visible tables", n), Ms: time.Since(start).Milliseconds()})
	if n == 0 && m["LastEvaluatedTableName"] == nil {
		out.Hints = append(out.Hints, gpp.TestHint{Severity: "WARNING", Code: "dynamodb.no-tables", Field: "/tables", Text: "No visible tables matched this connection."})
	}
	mode := "none"
	if d.Spec.RoleARN != "" && !d.NoPolicy {
		mode = "generated per call"
	}
	out.ServerVersion = str(meta["serverVersion"])
	out.MetadataUpdate = raw(meta)
	out.Permissions = &gpp.TestPermissions{Level: "UNKNOWN", Read: "Query, Scan and PartiQL SELECT", Details: raw(obj{"sessionPolicy": mode})}
	return out, nil
}
func (d *dynamo) describe(name string) obj {
	m := obj{"region": d.region, "tables": d.tables, "reads": "Use dynamodb_query or dynamodb_scan with expressions, dynamodb_partiql with SELECT, or dynamodb_stream_records for stream shards and records.", "changes": "Approve one PartiQL change with dynamodb_execute or one table's puts and deletes with dynamodb_batch_write. Table creation and deletion are limited to configured test tables in dev."}
	if len(d.tables) == 0 {
		m["tables"] = "Every table the credentials may read"
	}
	if d.Endpoint != "" {
		m["endpoint"] = "Local endpoint " + d.Endpoint
	}
	if name != "" {
		m["table"] = "Call dynamodb_describe_table with table " + name + "."
	}
	return m
}
func (d *dynamo) suggest(r *request, _ gpp.SuggestScope) gpp.Suggestions {
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	var names []string
	req := obj{"Limit": 100}
	for range 5 {
		m, e := d.read(r, "ListTables", req)
		if e != nil {
			out.Notes = []string{message(e)}
			break
		}
		names = append(names, texts(m["TableNames"])...)
		if get(m, "LastEvaluatedTableName") == "" {
			delete(req, "ExclusiveStartTableName")
			break
		}
		req["ExclusiveStartTableName"] = m["LastEvaluatedTableName"]
	}
	f := options(names, cmp.Or(d.Endpoint, "DynamoDB"))
	f.Complete = req["ExclusiveStartTableName"] == nil
	out.Fields["/tables"] = f
	return out
}

// PartiQL binds the one statement to the name following its single FROM,
// INTO or initial UPDATE token. Literal contents never contribute keywords.
func partiQL(s string) (string, string) {
	if len(s) > 8192 {
		return "", ""
	}
	type token struct {
		text   string
		quoted bool
	}
	var words []token
	letter := func(c byte) bool {
		return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-'
	}
	for i := 0; i < len(s); {
		c := s[i]
		if strings.ContainsRune(" \n\r\t", rune(c)) {
			i++
			continue
		}
		if unicode.IsControl(rune(c)) || strings.HasPrefix(s[i:], "--") || strings.HasPrefix(s[i:], "/*") || c == ';' {
			return "", ""
		}
		if c == '\'' || c == '"' {
			var b strings.Builder
			i++
			for {
				if i >= len(s) {
					return "", ""
				}
				if s[i] == c {
					if i+1 < len(s) && s[i+1] == c {
						i++
					} else {
						i++
						break
					}
				}
				b.WriteByte(s[i])
				i++
			}
			v := b.String()
			if c == '\'' {
				v = ""
			}
			words = append(words, token{v, true})
			continue
		}
		j := i + 1
		if letter(c) {
			for j < len(s) && letter(s[j]) {
				if strings.HasPrefix(s[j:], "--") {
					return "", ""
				}
				j++
			}
		}
		words = append(words, token{s[i:j], false})
		i = j
	}
	if len(words) < 2 || words[0].quoted {
		return "", ""
	}
	verb := strings.ToUpper(words[0].text)
	keyword := map[string]string{"SELECT": "FROM", "DELETE": "FROM", "INSERT": "INTO", "UPDATE": "UPDATE"}[verb]
	if keyword == "" {
		return "", ""
	}
	table := ""
	for i, w := range words {
		if w.quoted {
			continue
		}
		if strings.EqualFold(w.text, keyword) {
			if i+1 >= len(words) || table != "" {
				return "", ""
			}
			table = words[i+1].text
			if !dynamoName.MatchString(table) {
				return "", ""
			}
		}
	}
	return verb, table
}
