package warehouses

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/awsauth"
)

func init() {
	addDriver("athena", openAthena, "list_catalogs", "list_databases", "list_tables", "describe_table", "query", "execute")
}

const defaultCatalog = "AwsDataCatalog"

var athenaCatalog = regexp.MustCompile(`^[a-zA-Z0-9_/:-]{1,256}$`)
var athenaDatabase = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,255}$`)
var athenaGroup = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,128}$`)
var athenaGlob = regexp.MustCompile(`^([a-zA-Z0-9_/:*?-]{1,256}\.)?[a-zA-Z0-9_*?-]{1,255}$`)
var outputURI = regexp.MustCompile(`^s3://([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])(/[^\p{Cc}]*)?$`)

type athena struct {
	awsWarehouse
	group, catalog, db, output, originalCatalog string
	databases                                   []string
	workgroup                                   obj
	tableName, targetDB                         string
	planned                                     string
	hive                                        bool
}

func openAthena(cfg gpp.ConnectionConfig) (backend, error) {
	w, m, e := warehouseSettings(cfg, "athena", "AmazonAthena")
	if e != nil {
		return nil, e
	}
	c := &athena{awsWarehouse: w, group: cmp.Or(get(m, "workgroup"), "primary"), catalog: cmp.Or(get(m, "catalog"), defaultCatalog), db: get(m, "database"), output: get(m, "outputLocation"), databases: awsStrings(m["databases"])}
	c.originalCatalog = c.catalog
	if !athenaGroup.MatchString(c.group) || !athenaCatalog.MatchString(c.catalog) || c.db != "" && !athenaDatabase.MatchString(c.db) || c.output != "" && !outputURI.MatchString(c.output) {
		return nil, invalid
	}
	for _, glob := range c.databases {
		if !athenaGlob.MatchString(glob) {
			return nil, invalid
		}
	}
	if c.db != "" && !c.allows(c.catalog, c.db) {
		return nil, denied
	}
	return c, nil
}
func (c *athena) split(glob string) (string, string) {
	cat, db, ok := strings.Cut(glob, ".")
	if !ok {
		return c.originalCatalog, glob
	}
	return cat, db
}
func (c *athena) allows(cat, db string) bool {
	for _, glob := range c.databases {
		a, b := c.split(glob)
		if matches([]string{a}, cat) && (db == "" || matches([]string{b}, db)) {
			return true
		}
	}
	return len(c.databases) == 0
}
func (c *athena) table(parts []string) (string, string, string, error) {
	if len(parts) == 0 || len(parts) > 3 {
		return "", "", "", invalid
	}
	cat, db := c.catalog, c.db
	if len(parts) == 3 {
		cat = parts[0]
	}
	if len(parts) > 1 {
		db = parts[len(parts)-2]
	}
	if !athenaCatalog.MatchString(cat) || db != "" && !athenaDatabase.MatchString(db) {
		return "", "", "", invalid
	}
	if db == "" && len(c.databases) > 0 || !c.allows(cat, db) {
		return "", "", "", denied
	}
	name := parts[len(parts)-1]
	if strings.EqualFold(cat, "system") && (db == "" || strings.EqualFold(db, "runtime")) && slices.Contains([]string{"queries", "tasks", "transactions"}, strings.ToLower(name)) {
		return "", "", "", denied
	}
	return cat, strings.ToLower(db), name, nil
}
func (c *athena) validate(r *request) error {
	switch r.op {
	case "list_catalogs":
		return nil
	case "list_databases", "list_tables":
		c.catalog = cmp.Or(get(r.args, "catalog"), c.catalog)
		db := ""
		if r.op == "list_tables" {
			db = cmp.Or(get(r.args, "database"), c.db)
			if !athenaDatabase.MatchString(db) {
				return invalid
			}
		}
		if !athenaCatalog.MatchString(c.catalog) || !c.allows(c.catalog, db) {
			return denied
		}
		c.db = db
		return nil
	case "describe_table":
		name := get(r.args, "table")
		dialect := "trino"
		if strings.ContainsRune(name, 96) {
			dialect = "databricks"
		}
		parts, e := qualified(name, dialect)
		if e != nil {
			return e
		}
		c.catalog, c.db, c.tableName, e = c.table(parts)
		if e != nil {
			return e
		}
		if c.db == "" {
			return invalid
		}
		return nil
	case "query", "execute":
		return c.parse(r)
	}
	return invalid
}
func (c *athena) parse(r *request) error {
	text := get(r.args, "sql")
	dialect := "trino"
	if strings.ContainsRune(text, 96) {
		if strings.ContainsAny(text, "\\\"") {
			return denied
		}
		dialect = "databricks"
	}
	t, e := scan(text, dialect)
	if e != nil {
		return e
	}
	text = text[:t[len(t)-1].end]
	first := t.word(0)
	switch first {
	case "SHOW", "DESC", "DESCRIBE":
		if r.op != "query" {
			return denied
		}
		c.hive = true
		r.sql = statement{text: text, tokens: t, kind: first}
		if first == "SHOW" {
			switch t.word(1) {
			case "DATABASES", "SCHEMAS":
				if len(c.databases) > 0 {
					return denied
				}
			case "TABLES", "COLUMNS", "PARTITIONS", "TBLPROPERTIES", "CREATE", "VIEWS", "FUNCTIONS":
			default:
				return denied
			}
		}
	case "OPTIMIZE", "VACUUM", "MSCK":
		if r.op != "execute" {
			return denied
		}
		j := 1
		if first == "MSCK" {
			if t.word(1) != "REPAIR" || t.word(2) != "TABLE" {
				return invalid
			}
			j = 3
			c.hive = true
		}
		n, end := t.name(j)
		if len(n) == 0 {
			return invalid
		}
		r.sql = statement{text: text, tokens: t, kind: first, target: text[t[j].start:t[end-1].end], targetStart: j, targetEnd: end, write: true}
	default:
		if first == "CREATE" || first == "DROP" || first == "ALTER" {
			if t.word(1) == "DATABASE" {
				dialect = "athena"
			}
			c.hive = true
		}
		if e := r.parse(dialect); e != nil {
			return e
		}
		if !slices.Contains([]string{"SELECT", "WITH", "VALUES", "EXPLAIN", "CREATE", "DROP", "ALTER", "INSERT", "UPDATE", "MERGE", "DELETE"}, t.word(t.skip(0, "("))) {
			return denied
		}
		if first == "INSERT" && t.word(1) != "INTO" || first == "DELETE" && t.word(1) != "FROM" || first == "MERGE" && t.word(1) != "INTO" {
			return invalid
		}
		if first == "CREATE" || first == "ALTER" || first == "DROP" {
			if !slices.Contains([]string{"TABLE", "DATABASE", "SCHEMA", "VIEW"}, t.word(t.skip(1, "OR", "REPLACE", "EXTERNAL"))) {
				return denied
			}
		}
	}
	st := r.sql
	if st.write {
		name, _ := t.name(st.targetStart)
		if strings.HasSuffix(st.kind, " DATABASE") || strings.HasSuffix(st.kind, " SCHEMA") {
			name = append(name, "_")
		}
		_, db, _, e := c.table(name)
		if e != nil {
			return e
		}
		c.targetDB = db
	}
	if e := c.refs(st); e != nil {
		return e
	}
	as := top(t, st.targetEnd, "AS")
	if !c.hive || first == "CREATE" && as < len(t) && t.word(as-1) != "STORED" && t.word(1) != "EXTERNAL" {
		read, definition, e := trinoRead(st)
		if e != nil {
			return e
		}
		if !definition {
			check := request{args: obj{"sql": read}, op: "query"}
			if check.parse(dialect) != nil || !slices.Contains([]string{"SELECT", "WITH", "VALUES"}, check.sql.kind) || c.refs(check.sql) != nil {
				return denied
			}
			c.planned = read
			c.hive = false
			if first == "CREATE" && st.kind == "CREATE TABLE" {
				r.sql.kind = "CREATE TABLE AS"
			}
		}
	}
	if c.hive && (strings.Contains(text, "/*") || strings.ContainsRune(text, '\\')) {
		return denied
	}
	return nil
}
func (c *athena) refs(st statement) error {
	t := st.tokens
	for i, v := range t {
		switch v.word {
		case "CALL", "GRANT", "REVOKE", "DENY", "EXECUTE", "UNLOAD", "AUTHORIZATION", "REDIRECTED_TO", "LAMBDA":
			return denied
		case "FROM", "JOIN", "DESCRIBE", "DESC", "USING", "LIKE", "TO", "TABLE", "VIEW", "PARTITIONS", "TBLPROPERTIES":
			j := t.skip(i+1, "EXTENDED", "FORMATTED", "VIEW", "IF", "NOT", "EXISTS")
			if j == st.targetStart && st.write {
				continue
			}
			n, _ := t.name(j)
			if len(n) == 0 {
				continue
			}
			if t.word(0) == "SHOW" && (t.word(1) == "TABLES" || t.word(1) == "VIEWS") {
				n = append(n, "_")
			}
			if _, _, _, e := c.table(n); e != nil {
				return e
			}
		case "IN":
			if t.word(0) == "SHOW" {
				n, _ := t.name(i + 1)
				if _, _, _, e := c.table(append(n, "_")); e != nil {
					return e
				}
			}
		}
		if v.name == "" || t.word(i-1) == "." || st.write && st.targetStart == i {
			continue
		}
		parts, end := t.name(i)
		if len(parts) == 0 || t.word(end) != "(" {
			continue
		}
		fn := strings.ToLower(parts[len(parts)-1])
		if strings.HasPrefix(fn, "ai_") || slices.Contains([]string{"query", "execute", "kill_query", "raw_query", "passthrough", "query_passthrough", "read_csv", "invoke_lambda"}, fn) {
			return denied
		}
		if len(parts) > 1 && !c.allows(parts[0], "") {
			return denied
		}
		if v.word == "TABLE" {
			n, _ := t.name(i + 2)
			if len(n) != 1 || !slices.Contains([]string{"sequence", "exclude_columns"}, strings.ToLower(n[0])) {
				return denied
			}
		}
	}
	return nil
}

func (c *athena) groupPolicy(actions string) string {
	return awsauth.Policy(awsauth.Allow(actions, c.arn("athena", "workgroup/"+c.group)))
}
func (c *athena) loadGroup(r *request) (obj, error) {
	if c.workgroup != nil {
		return c.workgroup, nil
	}
	m, e := c.rpc(r, "GetWorkGroup", c.groupPolicy("athena:GetWorkGroup"), obj{"WorkGroup": c.group}, false)
	if e != nil {
		return nil, e
	}
	wg := object(m["WorkGroup"])
	if get(wg, "Name") != c.group || wg["State"] != "ENABLED" {
		return nil, worker.PublicError("Choose an enabled Athena workgroup.")
	}
	c.workgroup = object(wg["Configuration"])
	if c.workgroup == nil {
		return nil, malformed
	}
	return c.workgroup, nil
}
func (c *athena) policy(r *request, write bool) (string, error) {
	if !c.generated() {
		return "", nil
	}
	wg, e := c.loadGroup(r)
	if e != nil {
		return "", e
	}
	location := c.output
	if location == "" || wg["EnforceWorkGroupConfiguration"] == true {
		location = get(object(wg["ResultConfiguration"]), "OutputLocation")
		if object(wg["ManagedQueryResultsConfiguration"])["Enabled"] == true {
			location = ""
		}
	}
	glue := func(path string) string { return c.arn("glue", path) }
	tables := func(dbs []string) []string {
		out := []string{glue("catalog")}
		for _, name := range dbs {
			out = append(out, glue("database/"+name), glue("table/"+name+"/*"))
		}
		return out
	}
	dbs := []string{}
	if len(c.databases) == 0 {
		dbs = append(dbs, "*")
	}
	for _, g := range c.databases {
		cat, db := c.split(g)
		if strings.EqualFold(cat, defaultCatalog) {
			dbs = append(dbs, strings.ToLower(db))
		}
	}
	statements := []awsauth.Statement{
		awsauth.Allow("athena:StartQueryExecution athena:StopQueryExecution athena:GetQueryExecution athena:GetQueryResults athena:GetWorkGroup", c.arn("athena", "workgroup/"+c.group)),
		awsauth.Allow("athena:List* athena:GetDataCatalog athena:GetDatabase athena:GetTableMetadata"),
		awsauth.Allow("glue:GetCatalog* glue:GetDatabase*", glue("catalog"), glue("database/*")),
		awsauth.Allow("glue:GetTable* glue:GetPartition* glue:BatchGetPartition", tables(dbs)...),
		awsauth.Allow("s3:GetObject s3:ListBucket s3:GetBucketLocation s3:ListBucketMultipartUploads lakeformation:GetDataAccess"),
	}
	if location != "" {
		parts := outputURI.FindStringSubmatch(location)
		if parts == nil {
			return "", invalid
		}
		prefix := strings.TrimSuffix(cmp.Or(parts[2], "/"), "*") + "*"
		statements = append(statements, awsauth.Allow("s3:PutObject s3:AbortMultipartUpload s3:ListMultipartUploadParts", "arn:"+c.partition+":s3:::"+parts[1]+prefix))
	}
	if write {
		statements = append(statements, awsauth.Allow("glue:*Table glue:*Partition glue:*Database", tables([]string{cmp.Or(c.targetDB, "*")})...), awsauth.Allow("s3:PutObject s3:DeleteObject s3:AbortMultipartUpload s3:ListMultipartUploadParts"))
	}
	p := awsauth.Policy(statements...)
	if len(p) > 2048 {
		statements[3].Resources = tables([]string{"*"})
		p = awsauth.Policy(statements...)
	}
	if len(p) > 2048 {
		return "", worker.PublicError("Athena role policy exceeds the STS size limit. Narrow database patterns.")
	}
	return p, nil
}

func (c *athena) prepare(r *request, v *gpp.ActionPreview) error {
	if r.op != "query" && r.op != "execute" {
		return nil
	}
	v.Fields = append(v.Fields, gpp.ActionField{Label: "Workgroup", Value: c.group}, gpp.ActionField{Label: "Region", Value: c.region})
	if r.sql.write {
		v.Impact = append(v.Impact, gpp.ActionField{Label: "Writes", Value: r.sql.target})
	}
	if c.planned != "" {
		policy, e := c.policy(r, false)
		if e != nil {
			return e
		}
		inputs, e := c.plan(r, policy)
		if e != nil {
			return e
		}
		v.Impact = append(v.Impact, gpp.ActionField{Label: "Reads", Value: clip(cmp.Or(strings.Join(inputs, ", "), "No tables in the IO plan"), 2000)})
	}
	if wg, e := c.loadGroup(r); e == nil {
		cutoff := "No per-query limit"
		if n := awsNumber(wg["BytesScannedCutoffPerQuery"]); n != nil {
			cutoff = fmt.Sprintf("%d bytes", n)
		}
		v.Impact = append(v.Impact, gpp.ActionField{Label: "Data limit", Value: cutoff})
	}
	return nil
}
