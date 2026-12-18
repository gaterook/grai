package warehouses

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/awsauth"
)

func (c *athena) test(r *request, health bool) (gpp.TestResult, error) {
	var out gpp.TestResult
	var account string
	if !health {
		id, e := c.probe(r, c.groupPolicy("athena:GetWorkGroup"), &out)
		if e != nil {
			return out, e
		}
		account = id
	}
	start := time.Now()
	wg, e := c.loadGroup(r)
	if health {
		return out, e
	}
	addAWSCheck(&out, start, "workgroup", c.group, e)
	if e != nil {
		return out, e
	}
	policy, e := c.policy(r, false)
	if e != nil {
		return out, e
	}
	start = time.Now()
	m, e := c.rpc(r, "ListDatabases", policy, obj{"WorkGroup": c.group, "CatalogName": c.catalog, "MaxResults": 50}, false)
	var dbs []string
	for _, v := range array(m["DatabaseList"]) {
		if db := get(object(v), "Name"); c.allows(c.catalog, db) {
			dbs = append(dbs, db)
		}
	}
	addAWSCheck(&out, start, "databases", strings.Join(dbs[:min(6, len(dbs))], ", "), e)
	if e != nil {
		return out, e
	}
	start = time.Now()
	id, _, e := c.submit(r, "EXPLAIN SELECT 1", policy, false, false)
	if e == nil {
		_, e = c.page(r, policy, awsPosition{ID: id}, 1)
	}
	addAWSCheck(&out, start, "query", "EXPLAIN SELECT 1", e)
	if e != nil {
		return out, e
	}
	engine := cmp.Or(get(object(wg["EngineVersion"]), "EffectiveEngineVersion"), get(object(wg["EngineVersion"]), "SelectedEngineVersion"), "unknown")
	out.ServerVersion = "Amazon Athena · " + engine + " · " + c.region
	details := obj{"sessionPolicy": "none", "workgroupEnforced": wg["EnforceWorkGroupConfiguration"] == true}
	if c.generated() {
		details["sessionPolicy"] = "generated"
	}
	if cutoff := awsNumber(wg["BytesScannedCutoffPerQuery"]); cutoff != nil {
		details["scanCutoffBytes"] = cutoff
	} else {
		out.Hints = append(out.Hints, gpp.TestHint{Severity: "WARNING", Code: "athena.no-scan-limit", Field: "/workgroup", Text: "The workgroup has no per-query limit on bytes scanned."})
	}
	if c.db != "" && !slices.Contains(dbs, c.db) && m["NextToken"] == nil {
		out.Hints = append(out.Hints, gpp.TestHint{Severity: "WARNING", Code: "athena.database", Field: "/database", Text: "The selected database was not listed."})
	}
	out.Permissions = &gpp.TestPermissions{Level: "UNKNOWN", Read: "Queries checked against Athena's IO plan", Details: raw(details)}
	out.MetadataUpdate = raw(obj{"serverVersion": "Athena " + engine, "account": account, "region": c.region, "workgroup": c.group})
	return out, nil
}
func (c *athena) describe(name string) obj {
	m := obj{"region": c.region, "workgroup": c.group, "catalog": c.catalog,
		"reads":   "Use athena_query with SELECT, WITH, VALUES, SHOW, DESCRIBE or EXPLAIN. Queries use Athena IO plans to verify the input scope.",
		"changes": "Use athena_execute with an approved INSERT, UPDATE, DELETE, MERGE, CREATE, ALTER, DROP, MSCK REPAIR TABLE, OPTIMIZE or VACUUM."}
	if c.db != "" {
		m["defaultDatabase"] = c.db
	}
	if len(c.databases) > 0 {
		m["databases"] = c.databases
	} else {
		m["databases"] = "Every database the credentials may read"
	}
	if name != "" {
		m["table"] = "Call athena_describe_table with table " + name + "."
	}
	return m
}
func (c *athena) suggest(r *request, scope gpp.SuggestScope) gpp.Suggestions {
	out, remote := c.setup(r, scope)
	if !remote {
		return out
	}
	policy := awsauth.Policy(awsauth.Allow("athena:ListWorkGroups athena:GetWorkGroup athena:ListDataCatalogs athena:ListDatabases"), awsauth.Allow("glue:GetCatalog* glue:GetDatabase*", c.arn("glue", "catalog"), c.arn("glue", "database/*")))
	type suggestion struct {
		op, key, field, path string
		args                 obj
	}
	for _, a := range []suggestion{
		{"ListWorkGroups", "WorkGroups", "Name", "/workgroup", obj{}},
		{"ListDataCatalogs", "DataCatalogsSummary", "CatalogName", "/catalog", obj{"WorkGroup": c.group}},
		{"ListDatabases", "DatabaseList", "Name", "/database", obj{"WorkGroup": c.group, "CatalogName": c.catalog}},
	} {
		f := gpp.SuggestedField{Source: "Amazon Athena"}
		for page := 0; page < 4; page++ {
			a.args["MaxResults"] = 50
			data, e := c.rpc(r, a.op, policy, a.args, false)
			if e != nil {
				out.Notes = append(out.Notes, message(e))
				break
			}
			for _, v := range array(data[a.key]) {
				item := object(v)
				name := get(item, a.field)
				if name == "" || item["State"] == "DISABLED" || len(f.Options) >= 200 {
					continue
				}
				f.Options = append(f.Options, gpp.SuggestedOption{Value: name, Detail: clip(get(item, "Description"), 250)})
			}
			token := get(data, "NextToken")
			if token == "" {
				f.Complete = true
				break
			}
			a.args["NextToken"] = token
		}
		out.Fields[a.path] = f
		if a.path == "/database" {
			out.Fields["/databases"] = f
		}
	}
	if wg, e := c.loadGroup(r); e == nil {
		if path := get(object(wg["ResultConfiguration"]), "OutputLocation"); outputURI.MatchString(path) {
			out.Fields["/outputLocation"] = options([]string{path}, "the workgroup")
		}
	}
	out.Notes = append(out.Notes, fmt.Sprintf("Athena workgroups and catalogs in %s.", c.region))
	return out
}
