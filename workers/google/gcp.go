package google

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/gcpauth"
	"github.com/gaterook/grai/workers/logs"
)

const (
	crmBase        = "https://cloudresourcemanager.googleapis.com"
	assetBase      = "https://cloudasset.googleapis.com/v1/"
	monitoringBase = "https://monitoring.googleapis.com/v3/projects/"
	storageBase    = "https://storage.googleapis.com"
)

var (
	cloudProject = regexp.MustCompile("^([a-z][a-z0-9-]{4,28}[a-z0-9]|[0-9]{1,19})$")
	cloudNumber  = regexp.MustCompile("^[0-9]{1,19}$")
	cloudScope   = regexp.MustCompile("^(projects/([a-z][a-z0-9-]{4,28}[a-z0-9]|[0-9]{1,19})|folders/[0-9]{1,19}|organizations/[0-9]{1,19})$")
	cloudRegion  = regexp.MustCompile("^[a-z]+-[a-z]+[0-9]+$")
)

type cloud struct {
	scopes, projects             []string
	numbers                      map[string]string
	consumer                     string
	live                         bool
	services, regions, resources []string
	maxDays, maxPoints, maxItems int
	metric                       cloudMetric
	api                          cloudMethod
	bucket, object, generation   string
	workload                     []string
}

func gcpDriver() worker.Driver {
	d := driver("gcp", openCloud, "describe", "metrics", "api_read", "api_change", "storage_read", "storage_change", "invoke", "logs_search", "logs_tail")
	d.Masked = true
	d.Quota = true
	d.EndpointTools = cloudTools
	d.DiscoverProjects = logs.Drivers()["gcp-logging"].DiscoverProjects
	return d
}
func unique(list []string, v string) []string {
	if slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}
func asStrings(values any) []string {
	var out []string
	for _, v := range array(values) {
		out = unique(out, strings.TrimSpace(str(v)))
	}
	return out
}
func openCloud(r *request) (provider, error) {
	c := &cloud{scopes: asStrings(r.cfg["scopes"]), projects: asStrings(r.cfg["metricsProjects"]), numbers: map[string]string{}, live: r.cfg["liveGet"] != false,
		maxDays: 14, maxPoints: 2000, maxItems: 100}
	if len(c.scopes) == 0 && r.op != "" {
		return nil, invalid
	}
	c.consumer = r.auth.QuotaProject
	if c.consumer == "" {
		_, name, _ := strings.Cut(r.auth.Impersonate, "@")
		id, ok := strings.CutSuffix(name, ".iam.gserviceaccount.com")
		if ok && cloudProject.MatchString(id) {
			c.consumer = id
		}
	}
	var projects []string
	for _, scope := range c.scopes {
		if !cloudScope.MatchString(scope) {
			return nil, invalid
		}
		if id, ok := strings.CutPrefix(scope, "projects/"); ok {
			projects = append(projects, id)
			if c.consumer == "" {
				c.consumer = id
			}
		}
	}
	if len(c.scopes) > 0 && c.consumer == "" {
		c.consumer = c.scopes[0]
	}
	if len(c.projects) == 0 {
		c.projects = projects
	}
	for _, p := range c.projects {
		if !cloudProject.MatchString(p) {
			return nil, invalid
		}
	}
	var meta obj
	if decode(r.conn.Metadata, &meta) == nil {
		for k, v := range object(meta["projects"]) {
			if cloudProject.MatchString(k) && cloudNumber.MatchString(str(v)) {
				c.numbers[k] = str(v)
			}
		}
	}
	var policy obj
	if len(r.policy.Section) > 0 && decode(r.policy.Section, &policy) != nil {
		return nil, denied
	}
	if r.conn.Env == gpp.EnvProd {
		c.maxDays = 7
		c.maxPoints = 1000
		c.maxItems = 50
	}
	for _, key := range []string{"allowedServices", "regions", "resources"} {
		if policy[key] != nil && array(policy[key]) == nil {
			return nil, denied
		}
	}
	c.services = asStrings(policy["allowedServices"])
	c.regions = asStrings(policy["regions"])
	c.resources = asStrings(policy["resources"])
	if slices.Contains(c.services, "\x00within-default") {
		c.services = slices.DeleteFunc(c.services, func(v string) bool { return v == "\x00within-default" || cloudSensitive(v) })
		if len(c.services) == 0 {
			c.services = []string{"\x00nothing"}
		}
	}
	for i, svc := range c.services {
		c.services[i] = cloudService(svc)
	}
	c.maxDays = max(1, min(455, int(num(policy["maxRangeDays"], int64(c.maxDays)))))
	c.maxPoints = max(10, min(100000, int(num(policy["maxPoints"], int64(c.maxPoints)))))
	c.maxItems = max(1, min(100, int(num(policy["maxItems"], int64(c.maxItems)))))
	return c, nil
}
func cloudService(v string) string {
	v = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "//")
	host, _, _ := strings.Cut(v, "/")
	if host == "k8s.io" || strings.HasSuffix(host, ".k8s.io") || host == "kubernetes.io" {
		return "container"
	}
	id, _, _ := strings.Cut(host, ".")
	switch id {
	case "sqladmin":
		return "cloudsql"
	case "gke", "kubernetes", "k8s":
		return "container"
	case "functions":
		return "cloudfunctions"
	case "gcs":
		return "storage"
	case "iamcredentials":
		return "iam"
	case "kms":
		return "cloudkms"
	}
	return id
}
func cloudSensitive(v string) bool {
	switch cloudService(v) {
	case "secretmanager", "iam", "cloudkms":
		return true
	}
	return false
}
func (c *cloud) allows(service string) bool {
	if len(c.services) == 0 {
		return !cloudSensitive(service)
	}
	return slices.Contains(c.services, cloudService(service))
}
func (c *cloud) region(location string) bool {
	if len(c.regions) == 0 {
		return true
	}
	location = strings.ToLower(location)
	if location == "" {
		return false
	}
	for _, allowed := range c.regions {
		allowed = strings.ToLower(allowed)
		if location == allowed || cloudRegion.MatchString(allowed) && strings.HasPrefix(location, allowed+"-") || strings.Contains(allowed, "*") && fsGlob(allowed, location) {
			return true
		}
	}
	return false
}
func (c *cloud) resource(name string) bool {
	if len(c.resources) == 0 {
		return true
	}
	for _, allowed := range c.resources {
		if fsGlob(allowed, name) {
			return true
		}
	}
	return false
}
func (c *cloud) quota(r *request, kind string) error {
	project := c.consumer
	n := 300
	if kind == "asset" {
		n = 100
	}
	if kind == "monitoring" {
		project = c.metric.project
	}
	if r.s.Acquire == nil {
		return denied
	}
	ok, e := r.s.Acquire(r.ctx, "gcp:"+project+":"+kind, n)
	if e != nil || !ok {
		return worker.PublicError("Google API quota exhausted. Try again in a minute.")
	}
	return nil
}
func (c *cloud) logConfig(r *request) (gpp.ConnectionConfig, gpp.Limits) {
	cfg := r.conn
	cfg.Type = "logs"
	cfg.Config = raw(obj{"backend": "gcp-logging", "resourceNames": c.scopes, "credentials": r.cfg["credentials"]})
	limits := r.limits
	if limits.MaxLines <= 0 || limits.MaxLines > c.maxItems {
		limits.MaxLines = c.maxItems
	}
	return cfg, limits
}
func (c *cloud) validate(r *request) error {
	switch r.op {
	case "logs_search", "logs_tail":
		if len(c.services)+len(c.regions)+len(c.resources) > 0 {
			return denied
		}
		cfg, limits := c.logConfig(r)
		cls := logs.Drivers()["logs"].Classify(gpp.ClassifyParams{Call: gpp.ToolCall{Tool: r.tool, Arguments: raw(r.args)}, Connection: cfg, Policy: gpp.PolicyView{Section: raw(obj{"defaultLimit": c.maxItems}), Limits: &limits}})
		if cls.Kind != gpp.ClassificationRead {
			return worker.PublicError(cls.Reason)
		}
	case "storage_read", "storage_change":
		return c.storagePlan(r)
	case "invoke":
		return c.invocationPlan(r)
	case "api_change", "api_read":
		return c.methodPlan(r)
	case "describe":
		return c.assetPlan(r)
	case "metrics":
		return c.metricPlan(r)
	default:
		return invalid
	}
	return nil
}
func (c *cloud) prepare(r *request) error {
	var pinned obj
	var e error
	switch r.op {
	case "storage_change":
		return c.requireBucket(r, c.bucket)
	case "invoke":
		pinned, e = c.resolve(r)
		if e == nil {
			r.preview.Fields = append(r.preview.Fields, gpp.ActionField{Label: "POST destination", Value: str(pinned["endpoint"])}, gpp.ActionField{Label: "Revision", Value: str(pinned["revision"])})
		}
	case "api_change":
		pinned, e = c.resolveMethod(r)
		if e == nil {
			r.preview.Text = str(pinned["method"]) + " " + str(pinned["url"])
			if r.args["body"] != nil {
				r.preview.Text += "\n" + string(raw(r.args["body"]))
			}
		}
	}
	if e != nil {
		return e
	}
	if pinned != nil {
		var p obj
		if decode(r.preview.Payload, &p) != nil {
			return invalid
		}
		p["prepared"] = pinned
		r.preview.Payload = raw(p)
	}
	return nil
}
func (c *cloud) run(r *request) (gpp.ToolResult, error) {
	var out obj
	var e error
	switch r.op {
	case "logs_search", "logs_tail":
		cfg, limits := c.logConfig(r)
		return logs.Drivers()["logs"].Execute(r.ctx, r.s, gpp.ExecuteParams{Connection: cfg, Tool: r.tool, Arguments: raw(r.args), Limits: limits, Policy: gpp.PolicyView{Section: raw(obj{"defaultLimit": c.maxItems}), Limits: &limits}})
	case "storage_read", "storage_change":
		out, e = c.storage(r)
	case "invoke":
		out, e = c.invoke(r)
	case "api_change", "api_read":
		out, e = c.callMethod(r)
	case "describe":
		out, e = c.assets(r)
	case "metrics":
		out, e = c.metrics(r)
	default:
		e = invalid
	}
	if e != nil {
		return gpp.ToolResult{}, e
	}
	if len(raw(out)) > r.budget() {
		return gpp.ToolResult{}, worker.PublicError("The answer exceeds the response limit. Narrow the request.")
	}
	summary := r.tool + " · " + r.conn.Name
	if v := str(out["text"]); v != "" {
		summary += "\n" + v
	}
	res := result(out, summary)
	if out["truncated"] == true {
		res.Truncated = true
		res.TruncatedReason = str(out["truncatedReason"])
		if res.TruncatedReason == "" {
			res.TruncatedReason = "limit"
		}
	}
	return res, nil
}
func (c *cloud) test(r *request, health bool) (gpp.TestResult, error) {
	var t gpp.TestResult
	if len(c.scopes) == 0 {
		return t, invalid
	}
	t.Identity = r.auth.Identity
	if e := c.quota(r, "asset"); e != nil {
		return t, e
	}
	_, e := r.api("GET", assetBase+c.scopes[0]+":searchAllResources?pageSize=1&readMask=name", nil)
	if e != nil || health {
		return t, e
	}
	t.Checks = append(t.Checks, gpp.TestCheck{OK: true, Name: "Cloud Asset"})
	t.ServerVersion = "GCP · " + c.scopes[0]
	numbers := map[string]string{}
	var details []obj
	t.Permissions = &gpp.TestPermissions{Level: "UNKNOWN", Read: "Cloud Asset", Write: "No write permissions detected by the checks."}
	for _, scope := range c.scopes {
		endpoint := crmBase + "/v3/" + scope
		info, e := r.api("GET", endpoint, nil)
		if e == nil {
			id := str(info["projectId"])
			n := strings.TrimPrefix(str(info["name"]), "projects/")
			if cloudProject.MatchString(id) && cloudNumber.MatchString(n) && (scope == "projects/"+id || scope == "projects/"+n) {
				numbers[id] = n
			}
			details = append(details, obj{"scope": scope, "name": info["name"], "projectId": id, "displayName": info["displayName"], "state": info["state"]})
		}
		t.Checks = append(t.Checks, gpp.TestCheck{Name: scope, OK: e == nil})
		perms, e := r.api("POST", endpoint+":testIamPermissions", obj{"permissions": cloudPermissions})
		if e == nil {
			for _, p := range asStrings(perms["permissions"]) {
				if slices.Contains(cloudPermissions[7:], p) {
					t.Permissions.Admin = append(t.Permissions.Admin, p)
				}
			}
			t.Checks = append(t.Checks, gpp.TestCheck{Name: "permissions · " + scope, OK: true, Detail: fmt.Sprintf("%d permissions granted", len(array(perms["permissions"])))})
		}
	}
	if len(t.Permissions.Admin) > 0 {
		t.Permissions.Write = "This account can change resources."
	}
	if len(c.projects) > 0 {
		c.metric.project = c.projects[0]
		if e = c.quota(r, "monitoring"); e == nil {
			_, e = r.api("GET", monitoringBase+c.projects[0]+"/metricDescriptors?pageSize=1", nil)
		}
		t.Checks = append(t.Checks, gpp.TestCheck{Name: "Cloud Monitoring", OK: e == nil})
	}
	t.MetadataUpdate = raw(obj{"serverVersion": t.ServerVersion, "projects": numbers})
	t.Details = raw(obj{"scopes": details})
	return t, nil
}

var cloudPermissions = []string{"cloudasset.assets.searchAllResources", "monitoring.timeSeries.list", "resourcemanager.projects.get", "run.services.get", "compute.instances.get", "cloudsql.instances.get", "container.clusters.get", "compute.instances.stop", "compute.instances.delete", "run.services.update", "cloudsql.instances.update", "container.clusters.update", "pubsub.topics.delete", "storage.buckets.update", "resourcemanager.projects.setIamPolicy", "iam.serviceAccounts.actAs", "iam.serviceAccountKeys.create"}

func (c *cloud) suggest(r *request, scope gpp.SuggestScope) gpp.Suggestions {
	out := r.projectSuggestions(scope)
	projects := out.Fields["/project"]
	delete(out.Fields, "/project")
	if len(projects.Options) > 0 {
		out.Fields["/metricsProjects"] = projects
		var scopes []string
		for _, p := range projects.Options {
			scopes = append(scopes, "projects/"+p.Value)
		}
		out.Fields["/scopes"] = options(scopes, "Google Cloud")
	}
	return out
}
func (c *cloud) describe(r *request, name string) obj {
	return obj{"provider": "gcp", "scopes": c.scopes, "metricsProjects": c.projects, "liveGet": c.live,
		"logging":   obj{"tools": []string{"logs_search", "logs_tail"}, "resourceNames": c.scopes},
		"inventory": "gcp_describe searches Cloud Asset. Use the returned full name for a live read when supported.",
		"api":       "Use Discovery method names with gcp_api_read or gcp_api_change. Invocation and conditional object changes have dedicated tools."}
}

// cloudTools specializes only the endpoint's public GCP definitions. The two
// log tools must stay identical across providers sharing the same endpoint.
func cloudTools(p gpp.ToolsParams, tools []gpp.ToolDefinition) ([]gpp.ToolDefinition, error) {
	connections := slices.Clone(p.Endpoint.Connections)
	sort.SliceStable(connections, func(i, j int) bool { return connections[i].Name < connections[j].Name })
	var scopeLines, projectLines, scopes, projects []string
	for _, conn := range connections {
		if conn.Type != "" && conn.Type != "gcp" {
			continue
		}
		var cfg obj
		if decode(conn.Config, &cfg) != nil {
			continue
		}
		auth, e := gcpauth.Parse(raw(cfg["credentials"]), "/credentials")
		if e != nil {
			continue
		}
		v, e := openCloud(&request{conn: conn, cfg: cfg, auth: auth, op: "describe"})
		if e != nil {
			continue
		}
		c := v.(*cloud)
		scopes = append(scopes, c.scopes...)
		projects = append(projects, c.projects...)
		line := conn.Name + ": " + strings.Join(c.scopes, ", ")
		if !c.live {
			line += " (no live reads)"
		}
		scopeLines = append(scopeLines, line)
		if len(c.projects) > 0 {
			projectLines = append(projectLines, conn.Name+": "+strings.Join(c.projects, ", "))
		}
	}
	if len(scopeLines) == 0 {
		return tools, nil
	}
	slices.Sort(scopes)
	slices.Sort(projects)
	scopes = slices.Compact(scopes)
	projects = slices.Compact(projects)
	scopeSuffix := " Scopes: " + strings.Join(scopeLines, "; ") + "."
	projectSuffix := ""
	if len(projectLines) > 0 {
		projectSuffix = " Projects: " + strings.Join(projectLines, "; ") + "."
	}
	out := slices.Clone(tools)
	for i := range out {
		t := &out[i]
		switch t.Name {
		case "gcp_describe":
			endpointEnum(t, "scope", scopes)
			t.Description += scopeSuffix + " Live reads: compute, run, cloudsql, container, pubsub, storage, cloudfunctions, redis."
		case "gcp_api_read", "gcp_api_change", "gcp_storage_read", "gcp_storage_change":
			t.Description += scopeSuffix
		case "gcp_metrics", "gcp_invoke":
			endpointEnum(t, "project", projects)
			t.Description += projectSuffix
		}
	}
	return out, nil
}

func endpointEnum(t *gpp.ToolDefinition, key string, values []string) {
	if len(values) == 0 {
		return
	}
	var schema obj
	if decode(t.InputSchema, &schema) != nil {
		return
	}
	if property := object(at(schema, "properties", key)); property != nil {
		property["enum"] = values
		t.InputSchema = raw(schema)
	}
}
