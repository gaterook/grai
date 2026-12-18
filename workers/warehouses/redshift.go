package warehouses

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/awsauth"
)

func init() {
	addDriver("redshift", openRedshift, "list_schemas", "list_tables", "describe_table", "query", "execute")
}

var (
	rsCluster   = regexp.MustCompile("^[a-z][a-z0-9]*(-[a-z0-9]+)*$")
	rsGroup     = regexp.MustCompile("^[a-z0-9-]{3,63}$")
	rsARN       = regexp.MustCompile("^arn:aws[a-z-]*:redshift-serverless:[a-z0-9-]+:[0-9]{12}:workgroup/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
	rsDB        = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_$]{0,126}$")
	rsUser      = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_+.@$-]{0,127}$")
	rsSecret    = regexp.MustCompile("^(arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:)?[A-Za-z0-9/_+=.@-]{1,512}$")
	rsParameter = regexp.MustCompile("^[0-9A-Za-z_]{1,128}$")
	rsHistory   = regexp.MustCompile("^(STL_|SVL_|SVCS_|SYS_QUERY_|SYS_EXTERNAL_QUERY_|SYS_.*(_HISTORY|_DETAIL)$|STV_WLM_QUERY|SVV_QUERY_|SYS_(MONITORING_DATA|PROCEDURE_CALL|PROCEDURE_MESSAGES|CONNECTION_LOG|UDF_LOG|USERLOG|COPY_REPLACEMENTS|RESTORE_LOG|DATASHARE_CHANGE_LOG)$|STV_(RECENTS|INFLIGHT|EXEC_STATE|ACTIVE_CURSORS|SESSIONS)$|SVV_(TRANSACTIONS|ACTIVE_CURSORS)$|PG_(STAT_ACTIVITY|STAT_STATEMENTS|STAT_GET_ACTIVITY|STAT_GET_BACKEND_ACTIVITY|LAST_QUERY_ID|LAST_QUERY_ID_COMPLETED|LAST_COPY_ID|LAST_UNLOAD_ID)$)")
)

type redshift struct {
	awsWarehouse
	database, cluster, group, user, secret, warehouse, signIn, resource string
	auth                                                                awsauth.Statement
	schema, table                                                       string
	parameters                                                          []obj
	explainable                                                         bool
}

func openRedshift(cfg gpp.ConnectionConfig) (backend, error) {
	w, m, e := warehouseSettings(cfg, "redshift-data", "RedshiftData")
	if e != nil {
		return nil, e
	}
	c := &redshift{awsWarehouse: w, database: get(m, "database"), signIn: "the AWS identity"}
	target, auth := object(m["target"]), object(m["databaseAuth"])
	if !rsDB.MatchString(c.database) {
		return nil, invalid
	}
	switch get(target, "kind") {
	case "serverless":
		c.group = get(target, "workgroup")
		c.resource = c.group
		if rsGroup.MatchString(c.group) {
			c.resource = c.arn("redshift-serverless", "workgroup/*")
		} else if !rsARN.MatchString(c.group) {
			return nil, invalid
		}
		c.warehouse = "workgroup " + c.group
		c.auth = awsauth.Allow("redshift-serverless:GetCredentials", c.resource)
	case "cluster", "":
		c.cluster = get(target, "cluster")
		if len(c.cluster) > 63 || !rsCluster.MatchString(c.cluster) {
			return nil, invalid
		}
		c.resource = c.arn("redshift", "cluster:"+c.cluster)
		c.warehouse = "cluster " + c.cluster
		c.auth = awsauth.Allow("redshift:GetClusterCredentialsWithIAM", c.arn("redshift", "dbname:"+c.cluster+"/"+c.database))
	default:
		return nil, invalid
	}
	switch get(auth, "method") {
	case "iam", "":
	case "dbUser":
		c.user = get(auth, "dbUser")
		if c.cluster == "" || !rsUser.MatchString(c.user) {
			return nil, invalid
		}
		c.signIn = "database user " + c.user
		c.auth = awsauth.Allow("redshift:GetClusterCredentials", c.arn("redshift", "dbuser:"+c.cluster+"/"+c.user), c.arn("redshift", "dbname:"+c.cluster+"/"+c.database))
	case "secret":
		c.secret = get(auth, "secretArn")
		if !rsSecret.MatchString(c.secret) {
			return nil, invalid
		}
		arn := c.secret
		if !strings.HasPrefix(arn, "arn:") {
			arn = c.arn("secretsmanager", "secret:"+arn+"-??????")
		}
		c.signIn = "secret " + c.secret
		c.auth = awsauth.Allow("secretsmanager:GetSecretValue", arn)
	default:
		return nil, invalid
	}
	return c, nil
}
func (c *redshift) target() obj {
	out := obj{"Database": c.database}
	if c.cluster != "" {
		out["ClusterIdentifier"] = c.cluster
	} else {
		out["WorkgroupName"] = c.group
	}
	if c.user != "" {
		out["DbUser"] = c.user
	}
	if c.secret != "" {
		out["SecretArn"] = c.secret
	}
	return out
}
func (c *redshift) policy(mode string) string {
	if !c.generated() {
		return ""
	}
	actions := "redshift-data:BatchExecuteStatement redshift-data:ListDatabases redshift-data:ListSchemas redshift-data:ListTables redshift-data:DescribeTable"
	jobs := "redshift-data:DescribeStatement redshift-data:GetStatementResult redshift-data:CancelStatement redshift-data:ListStatements"
	var statements []any
	switch mode {
	case "change":
		actions = "redshift-data:ExecuteStatement"
	case "suggest":
		actions = "redshift-data:ListDatabases"
		statements = append(statements, awsauth.Allow("redshift:DescribeClusters redshift-serverless:ListWorkgroups redshift-serverless:ListNamespaces secretsmanager:ListSecrets"))
	case "DescribeStatement", "CancelStatement":
		actions = ""
		jobs = "redshift-data:" + mode
	}
	if actions != "" {
		statements = append(statements, awsauth.Allow(actions, c.resource), c.auth)
	}
	statements = append(statements, obj{"Effect": "Allow", "Action": strings.Fields(jobs), "Resource": []string{"*"}, "Condition": obj{"StringEquals": obj{"redshift-data:statement-owner-iam-userid": "${aws:userid}"}}})
	return string(raw(obj{"Version": "2012-10-17", "Statement": statements}))
}
func (c *redshift) validate(r *request) error {
	switch r.op {
	case "list_schemas":
		return nil
	case "list_tables", "describe_table":
		key := "schema"
		if r.op == "describe_table" {
			key = "table"
		}
		s := get(r.args, key)
		t, e := scan(s, "redshift")
		if e != nil {
			return e
		}
		n, j := t.name(0)
		if len(n) == 0 || len(n) > 2 || j != len(t) || t[len(t)-1].end != len(s) || key == "schema" && len(n) != 1 {
			return invalid
		}
		for i, v := range n {
			if len(v) > 127 {
				return invalid
			}
			if t.word(i*2) != "" {
				n[i] = strings.ToLower(v)
			}
		}
		c.schema = n[0]
		if key == "table" {
			c.table = n[len(n)-1]
			if len(n) == 1 {
				c.schema = "public"
			}
		}
		return nil
	case "query", "execute":
		return c.parse(r)
	}
	return invalid
}
func (c *redshift) parse(r *request) error {
	text := str(r.args["sql"])
	t, e := scan(text, "redshift")
	if e != nil {
		return e
	}
	idx := t.skip(0, "(")
	first := t.word(idx)
	st := statement{text: text, tokens: t, kind: first, write: r.op == "execute"}
	switch first {
	case "SELECT", "WITH", "SHOW", "EXPLAIN":
		if st.write {
			return denied
		}
		if first == "EXPLAIN" && !slices.Contains([]string{"SELECT", "WITH"}, t.word(t.skip(idx+1, "VERBOSE"))) {
			return denied
		}
		c.explainable = first == "SELECT" || first == "WITH"
	case "INSERT", "UPDATE", "DELETE", "MERGE", "TRUNCATE", "CREATE", "ALTER", "DROP", "COMMENT", "VACUUM", "ANALYZE", "REFRESH":
		if !st.write || idx != 0 {
			return denied
		}
		j := 1
		if first == "CREATE" || first == "ALTER" || first == "DROP" {
			j = t.skip(j, "OR", "REPLACE", "TEMP", "TEMPORARY", "LOCAL")
			kind := t.word(j)
			j++
			if kind == "MATERIALIZED" {
				kind += " " + t.word(j)
				j++
			}
			if !slices.Contains([]string{"TABLE", "VIEW", "MATERIALIZED VIEW", "SCHEMA"}, kind) {
				return denied
			}
			st.kind += " " + kind
		} else if first == "COMMENT" {
			if t.word(1) != "ON" {
				return invalid
			}
			j = 3
		}
		j = t.skip(j, "INTO", "FROM", "TABLE", "VIEW", "MATERIALIZED", "IF", "NOT", "EXISTS", "ONLY", "FULL", "SORT", "DELETE", "REINDEX", "RECLUSTER", "BOOST", "VERBOSE", "COMPRESSION", "PREDICATE", "COLUMNS")
		if n, end := t.name(j); len(n) > 0 {
			st.target = text[t[j].start:t[end-1].end]
			st.targetStart = j
			st.targetEnd = end
		}
		c.explainable = first == "INSERT" || first == "UPDATE" || first == "DELETE" || st.kind == "CREATE TABLE" && top(t, j, "AS") < len(t)
	default:
		return denied
	}
	used := map[string]bool{}
	for i, v := range t {
		next := t.word(i + 1)
		if v.word == ":" && t.word(i-1) != ":" {
			j := v.end
			for j < len(text) && (letter(text[j]) || digit(text[j])) {
				j++
			}
			if j > v.end {
				used[text[v.end:j]] = true
			}
		}
		if !st.write && slices.Contains([]string{"INTO", "INSERT", "UPDATE", "DELETE", "MERGE"}, v.word) {
			return denied
		}
		if (first == "CREATE" || first == "ALTER") && (v.word == "OWNER" && next == "TO" || v.word == "AUTHORIZATION" || v.word == "LOCATION" && (t.word(i-1) == "SET" || next == "") || v.word == "ROW" && next == "LEVEL" && t.word(i+2) == "SECURITY") {
			return denied
		}
		if strings.Contains(text[v.start:v.end], "\\") {
			return denied
		}
		n := strings.ToUpper(v.name)
		if next == "(" && slices.Contains([]string{"PG_TERMINATE_BACKEND", "PG_CANCEL_BACKEND", "CHANGE_QUERY_PRIORITY", "CHANGE_SESSION_PRIORITY", "CHANGE_USER_PRIORITY", "SET_CONFIG"}, n) {
			return denied
		}
		if rsHistory.MatchString(n) && (t.word(i-1) != "." || slices.Contains([]string{"PG_CATALOG", "PG_INTERNAL", "SYS", "INFORMATION_SCHEMA"}, strings.ToUpper(t.at(i-2).name))) {
			return denied
		}
	}
	params := array(r.args["parameters"])
	if len(params) > 50 || len(params) != len(used) || params == nil && r.args["parameters"] != nil {
		return invalid
	}
	for _, v := range params {
		p := object(v)
		n := str(p["name"])
		if !rsParameter.MatchString(n) || !used[n] {
			return invalid
		}
		delete(used, n)
		switch val := p["value"].(type) {
		case string:
			if val == "" {
				return invalid
			}
		case json.Number, bool:
		default:
			return invalid
		}
		c.parameters = append(c.parameters, obj{"name": n, "value": fmt.Sprint(p["value"])})
	}
	r.sql = st
	return nil
}
func (c *redshift) describe(name string) obj {
	out := obj{"region": c.region, "warehouse": c.warehouse, "database": c.database, "signIn": c.signIn, "reads": "Use redshift_query with SELECT, WITH, SHOW or EXPLAIN and :name parameters, in a READ ONLY transaction rolled back after each query.", "changes": "Use redshift_execute with an approved INSERT, UPDATE, DELETE, MERGE or DDL statement."}
	if name != "" {
		out["table"] = "Call redshift_describe_table with table " + name + "."
	}
	return out
}
