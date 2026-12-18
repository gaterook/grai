package warehouses

import (
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/awsauth"
)

var rsVersion = regexp.MustCompile(`Redshift ([0-9]+(\.[0-9]+)+)`)

func (c *redshift) test(r *request, health bool) (gpp.TestResult, error) {
	var out gpp.TestResult
	policy := c.policy("read")
	if health {
		_, e := c.rpc(r, "ListStatements", policy, obj{"MaxResults": 1, "RoleLevel": false}, false)
		return out, e
	}
	account, e := c.probe(r, policy, &out)
	if e != nil {
		return out, e
	}
	start := time.Now()
	req := c.target()
	req["MaxResults"] = 100
	data, e := c.rpc(r, "ListSchemas", policy, req, false)
	count := len(array(data["Schemas"]))
	addAWSCheck(&out, start, "schemas", fmt.Sprintf("%d visible schemas", count), e)
	if e != nil {
		return out, e
	}
	start = time.Now()
	sub, e := c.batch(r, "SELECT current_user AS db_user, (SELECT usesuper FROM pg_user WHERE usename = current_user) AS superuser, version() AS version", true, false)
	var row []any
	if e == nil {
		data, e = c.rpc(r, "GetStatementResult", policy, obj{"Id": sub["Id"]}, false)
		if records := array(data["Records"]); len(records) > 0 {
			row = array(records[0])
		}
		if e == nil && len(row) < 3 {
			e = malformed
		}
	}
	addAWSCheck(&out, start, "read-only", "Ran a query in a read-only transaction.", e)
	if e != nil {
		return out, e
	}
	user := get(object(row[0]), "stringValue")
	super := object(row[1])["booleanValue"] == true
	version := "Amazon Redshift"
	if match := rsVersion.FindStringSubmatch(get(object(row[2]), "stringValue")); match != nil {
		version += " " + match[1]
	}
	if super {
		out.Hints = append(out.Hints, gpp.TestHint{Severity: "WARNING", Code: "redshift.superuser", Field: "/databaseAuth", Text: "Use a database user with only the required permissions."})
	}
	if count == 0 {
		out.Hints = append(out.Hints, gpp.TestHint{Severity: "WARNING", Code: "redshift.schemas", Field: "/database", Text: "The database user cannot see any schemas."})
	}
	mode := "none"
	if c.generated() {
		mode = "generated per call"
	}
	out.ServerVersion = version
	out.Permissions = &gpp.TestPermissions{Level: "UNKNOWN", Read: "SQL reads in read-only transactions as " + user, Details: raw(obj{"sessionPolicy": mode, "databaseUser": user, "superuser": super})}
	out.MetadataUpdate = raw(obj{"serverVersion": version, "account": account, "region": c.region, "databaseUser": user})
	return out, nil
}
func (c *redshift) suggest(r *request, scope gpp.SuggestScope) gpp.Suggestions {
	out, remote := c.setup(r, scope)
	if !remote {
		return out
	}
	policy := c.policy("suggest")
	if c.resource == "" {
		policy = awsauth.Policy(awsauth.Allow("redshift:DescribeClusters redshift-serverless:ListWorkgroups redshift-serverless:ListNamespaces secretsmanager:ListSecrets"))
	}
	arn, _, e := c.Identity(r.ctx, r.session, policy)
	if e != nil {
		out.Notes = append(out.Notes, message(e))
		return out
	}
	out.Notes = append(out.Notes, "Signed in as "+arn+".")
	set := func(path string, n []string) {
		if len(n) > 0 {
			out.Fields[path] = options(n, "Amazon Redshift")
		}
	}
	pages := func(service, target, operation, key string) []any {
		rpc := awsauth.RPC{Client: c.Client, Service: service, Target: target}
		args := obj{"MaxResults": 100}
		token := "NextToken"
		if service == "redshift-serverless" {
			args = obj{"maxResults": 100}
			token = "nextToken"
		}
		if operation == "ListDatabases" {
			args = c.target()
			args["MaxResults"] = 100
		}
		var rows []any
		for range 5 {
			m, e := rpc.Call(r.ctx, r.session, operation, policy, args, false)
			if e != nil {
				out.Notes = append(out.Notes, message(e))
				break
			}
			rows = append(rows, array(m[key])...)
			if get(m, token) == "" {
				break
			}
			args[token] = m[token]
		}
		return rows
	}
	var defaults []string
	clusters, e := c.clusters(r, policy)
	if e != nil {
		out.Notes = append(out.Notes, message(e))
	}
	var names []string
	for _, v := range clusters {
		if rsCluster.MatchString(v.Name) {
			names = append(names, v.Name)
			if v.Name == c.cluster && rsDB.MatchString(v.DB) {
				defaults = []string{v.DB}
			}
		}
	}
	set("/target/cluster", names)
	var workgroups []string
	namespace := ""
	for _, x := range pages("redshift-serverless", "RedshiftServerless", "ListWorkgroups", "workgroups") {
		m := object(x)
		name := get(m, "workgroupName")
		arn := get(m, "workgroupArn")
		if !rsGroup.MatchString(name) {
			continue
		}
		value := name
		if rsARN.MatchString(arn) {
			value = arn
		}
		workgroups = append(workgroups, value)
		if c.group == name || c.group == value {
			namespace = get(m, "namespaceName")
		}
	}
	set("/target/workgroup", workgroups)
	if namespace != "" {
		for _, x := range pages("redshift-serverless", "RedshiftServerless", "ListNamespaces", "namespaces") {
			m := object(x)
			if db := get(m, "dbName"); get(m, "namespaceName") == namespace && rsDB.MatchString(db) {
				defaults = []string{db}
			}
		}
	}
	if c.resource != "" && c.cluster != "" {
		var dbs []string
		for _, v := range pages("redshift-data", "RedshiftData", "ListDatabases", "Databases") {
			if rsDB.MatchString(str(v)) {
				dbs = append(dbs, str(v))
			}
		}
		if len(dbs) > 0 {
			defaults = dbs
		}
	}
	set("/database", defaults)
	if c.secret != "" {
		var secrets []string
		for _, v := range pages("secretsmanager", "secretsmanager", "ListSecrets", "SecretList") {
			if arn := get(object(v), "ARN"); rsSecret.MatchString(arn) {
				secrets = append(secrets, arn)
			}
		}
		set("/databaseAuth/secretArn", secrets)
	}
	return out
}

type rsWarehouse struct {
	Name string `xml:"ClusterIdentifier"`
	DB   string `xml:"DBName"`
}

func (c *redshift) clusters(r *request, policy string) ([]rsWarehouse, error) {
	keys, e := c.Credentials(r.ctx, r.session, policy)
	if e != nil {
		return nil, e
	}
	var rows []rsWarehouse
	params := url.Values{"Action": {"DescribeClusters"}, "MaxRecords": {"100"}, "Version": {"2012-12-01"}}
	for range 5 {
		data := params.Encode()
		req, e := http.NewRequestWithContext(r.ctx, http.MethodPost, "https://"+c.Spec.Endpoint("redshift")+"/", strings.NewReader(data))
		if e != nil {
			return nil, invalid
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
		if e = c.Spec.SignWith(r.ctx, r.session, keys, req, []byte(data), "redshift"); e != nil {
			return nil, e
		}
		resp, e := r.session.Do(req)
		if e != nil {
			return rows, malformed
		}
		var page struct {
			Items  []rsWarehouse `xml:"DescribeClustersResult>Clusters>Cluster"`
			Marker string        `xml:"DescribeClustersResult>Marker"`
		}
		e = xml.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&page)
		_ = resp.Body.Close()
		if e != nil || resp.StatusCode != 200 {
			return rows, malformed
		}
		rows = append(rows, page.Items...)
		if page.Marker == "" {
			break
		}
		params.Set("Marker", page.Marker)
	}
	return rows, nil
}

func awsSuggestions(r *request, scope gpp.SuggestScope) gpp.Suggestions {
	var m obj
	_ = decode(r.cfg.Config, &m)
	if scope != gpp.SuggestScopeService {
		w := awsWarehouse{}
		w.Spec.Profile = get(object(m["credentials"]), "profile")
		out, _ := w.setup(r, scope)
		return out
	}
	if r.cfg.Type == "redshift" {
		b, e := openRedshift(r.cfg)
		if e == nil {
			return b.suggest(r, scope)
		}
		w, _, e := warehouseSettings(r.cfg, "redshift-data", "RedshiftData")
		if e != nil {
			return gpp.Suggestions{Notes: []string{message(e)}}
		}
		c := redshift{awsWarehouse: w, cluster: get(object(m["target"]), "cluster"), group: get(object(m["target"]), "workgroup")}
		if get(object(m["databaseAuth"]), "method") == "secret" {
			c.secret = "pending"
		}
		return c.suggest(r, scope)
	}
	b, e := openAthena(r.cfg)
	if e != nil {
		return gpp.Suggestions{Notes: []string{message(e)}}
	}
	return b.suggest(r, scope)
}
