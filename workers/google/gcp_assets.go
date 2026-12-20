package google

import (
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
)

const assetMask = "name,assetType,project,displayName,location,labels,state,createTime,updateTime,parentFullResourceName"

var (
	assetName       = regexp.MustCompile("^//[a-z0-9-]+[.]googleapis[.]com/[A-Za-z0-9._~@:/-]+$")
	assetAction     = regexp.MustCompile(":[A-Za-z]+$")
	assetType       = regexp.MustCompile("^[a-z0-9-]+[.]googleapis[.]com/[A-Za-z]+$")
	assetOrder      = regexp.MustCompile("^(name|assetType|location|createTime|updateTime|state)( DESC)?$")
	assetSegment    = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._~-]{0,254}$")
	computeResource = regexp.MustCompile("^(instances|disks|instanceGroups|instanceGroupManagers|autoscalers|instanceTemplates|networks|subnetworks|firewalls|routers|routes|addresses|forwardingRules|backendServices|backendBuckets|healthChecks|urlMaps|targetHttpProxies|targetHttpsProxies|targetPools|sslCertificates|sslPolicies|images|snapshots|machineImages|networkEndpointGroups|securityPolicies|vpnGateways|vpnTunnels|targetVpnGateways|interconnectAttachments|reservations|resourcePolicies|nodeGroups|nodeTemplates)$")
	secretField     = regexp.MustCompile("(?i)(password|passwd|secret|token|private[._-]?key|client[._-]?key|credential|connection[._-]?string|user[._-]?data|auth[._-]?string|api[._-]?key|authorization|cookie|access[._-]?key)")
	safeSuffix      = regexp.MustCompile("(?i)(count|ttl|seconds|enabled|type|policy|version|expir[a-z]*|time|duration|rotation[a-z]*|name|id|uri|url|ref|source|lifetime|pagetoken|nexttoken|continuationtoken|synctoken|resumetoken)$")
)

func cloudRedact(tree any, parent string) int {
	const mask = "‹masked›"
	n := 0
	for _, item := range array(tree) {
		n += cloudRedact(item, parent)
	}
	m := object(tree)
	for k, v := range m {
		env := cloudEnv(k)
		// Batch keeps variables in taskSpec.environment and in taskGroups[].taskEnvironments[].
		vars := k == "variables" && strings.Contains(strings.ToLower(parent), "environment")
		metadata := k == "metadata" || k == "commonInstanceMetadata"
		if env || vars || m["kind"] == "Secret" && (k == "data" || k == "stringData") || k == "metadata" && strings.HasSuffix(strings.ToLower(parent), "config") {
			for field, x := range object(v) {
				if x != nil && x != mask {
					object(v)[field] = mask
					n++
				}
			}
		}
		if env || metadata {
			rows := array(v)
			if metadata {
				rows = array(at(v, "items"))
			}
			for i, row := range rows {
				if x := at(row, "value"); x != nil && x != mask {
					object(row)["value"] = mask
					n++
				}
				// Cloud Build writes environment entries as "NAME=VALUE": the name stays.
				if name, value, ok := strings.Cut(str(row), "="); env && ok && value != "" && value != mask {
					rows[i] = name + "=" + mask
					n++
				}
			}
		}
		if str(v) != "" && str(v) != mask && secretField.MatchString(k) && !safeSuffix.MatchString(k) {
			m[k] = mask
			n++
			continue
		}
		n += cloudRedact(v, k)
	}
	return n
}

// cloudEnv reports whether k holds environment variables: env, envs and names that end in
// EnvVars, EnvVariables or EnvironmentVariables, in any case (App Engine's buildEnvVariables,
// Composer's envVariables, Cloud Functions' buildEnvironmentVariables).
func cloudEnv(k string) bool {
	k = strings.ToLower(k)
	return k == "env" || k == "envs" || strings.HasSuffix(k, "envvars") || strings.HasSuffix(k, "envvariables") || strings.HasSuffix(k, "environmentvariables")
}
func cloudLocation(name string) string {
	parts := strings.Split(name, "/")
	for i, v := range parts {
		switch v {
		case "locations", "zones", "regions":
			if i+1 < len(parts) {
				return parts[i+1]
			}
		case "global":
			return "global"
		}
	}
	return ""
}
func cloudLive(name string) string {
	host, path, ok := strings.Cut(strings.TrimPrefix(name, "//"), "/")
	if !ok || strings.Contains(name, "..") {
		return ""
	}
	parts := strings.Split(path, "/")
	for _, v := range parts {
		if !assetSegment.MatchString(v) {
			return ""
		}
	}
	if host == "storage.googleapis.com" && bucketName.MatchString(path) {
		return storageBase + "/storage/v1/b/" + path
	}
	if len(parts) < 4 || parts[0] != "projects" || !cloudProject.MatchString(parts[1]) {
		return ""
	}
	prefix := "/v1/"
	switch host {
	case "compute.googleapis.com":
		if !(len(parts) == 6 && (parts[2] == "zones" || parts[2] == "regions") || len(parts) == 5 && parts[2] == "global") || !computeResource.MatchString(parts[len(parts)-2]) {
			return ""
		}
		prefix = "/compute/v1/"
	case "run.googleapis.com", "cloudfunctions.googleapis.com":
		if len(parts) != 6 || parts[2] != "locations" {
			return ""
		}
		if host == "run.googleapis.com" && parts[4] != "services" && parts[4] != "jobs" || host == "cloudfunctions.googleapis.com" && parts[4] != "functions" {
			return ""
		}
		prefix = "/v2/"
	case "cloudsql.googleapis.com":
		if len(parts) != 4 || parts[2] != "instances" {
			return ""
		}
		host = "sqladmin.googleapis.com"
	case "container.googleapis.com":
		if len(parts) != 6 || parts[2] != "zones" && parts[2] != "locations" || parts[4] != "clusters" {
			return ""
		}
		parts[2] = "locations"
		path = strings.Join(parts, "/")
	case "pubsub.googleapis.com":
		if len(parts) != 4 || parts[2] != "topics" && parts[2] != "subscriptions" {
			return ""
		}
	case "redis.googleapis.com":
		if len(parts) != 6 || parts[2] != "locations" || parts[4] != "instances" {
			return ""
		}
	default:
		return ""
	}
	return "https://" + host + prefix + path
}
func (c *cloud) assetPlan(r *request) error {
	name, scope := str(r.args["name"]), str(r.args["scope"])
	if scope != "" && !slices.Contains(c.scopes, scope) {
		return denied
	}
	limit := num(r.args["limit"], 25)
	order := str(r.args["orderBy"])
	if len(array(r.args["assetTypes"])) > 10 || len(str(r.args["query"])) > 2000 || order != "" && !assetOrder.MatchString(order) || limit < 1 || limit > 100 {
		return invalid
	}
	if name != "" {
		if len(name) > 1024 || !assetName.MatchString(name) || strings.Contains(name, "..") || strings.Contains(name[2:], "//") || assetAction.MatchString(name) {
			return invalid
		}
		location := cloudLocation(name)
		if !c.allows(name) || !c.resource(name) || location != "" && !c.region(location) {
			return denied
		}
		return nil
	}
	for _, v := range array(r.args["assetTypes"]) {
		if !assetType.MatchString(str(v)) {
			return invalid
		}
		if !c.allows(str(v)) {
			return denied
		}
	}
	if len(c.services) > 0 && len(c.assetTypes(r)) == 0 {
		return denied
	}
	return nil
}
func (c *cloud) assetTypes(r *request) []string {
	types := asStrings(r.args["assetTypes"])
	if len(types) > 0 {
		return types
	}
	for _, id := range c.services {
		switch id {
		case "cloudsql":
			id = "sqladmin"
		case "container":
			types = append(types, ".*k8s.io/.*")
		}
		if cloudAPIID.MatchString(id) {
			types = unique(types, id+".googleapis.com.*")
		}
	}
	return types
}
func cloudFields(v any, keys ...string) obj {
	o := obj{}
	for _, k := range keys {
		if val := at(v, k); val != nil {
			o[k] = val
		}
	}
	return o
}
func (c *cloud) asset(item any) (obj, bool) {
	o := cloudFields(item, "name", "assetType", "project", "displayName", "location", "labels", "state", "createTime", "updateTime")
	if parent := text(item, "parentFullResourceName"); parent != "" {
		o["parent"] = parent
	}
	name, typ := str(o["name"]), str(o["assetType"])
	return o, name != "" && typ != "" && c.allows(name) && c.allows(typ) && c.resource(name) && c.region(str(o["location"]))
}
func (c *cloud) assets(r *request) (obj, error) {
	scope := str(r.args["scope"])
	if name := str(r.args["name"]); name != "" {
		return c.assetGet(r, name, scope)
	}
	if scope == "" {
		scope = c.scopes[0]
	}
	pos, e := r.open()
	if e != nil {
		return nil, e
	}
	def := 25
	if r.conn.Env == gpp.EnvProd {
		def = 10
	}
	limit := r.limit(def, c.maxItems)
	token := str(pos["token"])
	items := []obj{}
	hidden, masked := 0, 0
	q := url.Values{"readMask": {assetMask}}
	for _, typ := range c.assetTypes(r) {
		q.Add("assetTypes", typ)
	}
	for _, k := range []string{"query", "orderBy"} {
		if v := str(r.args[k]); v != "" {
			q.Set(k, v)
		}
	}
	for i := 0; i < 3 && len(items) < limit; i++ {
		q.Set("pageSize", strconv.Itoa(limit-len(items)))
		if token != "" {
			q.Set("pageToken", token)
		}
		if e := c.quota(r, "asset"); e != nil {
			return nil, e
		}
		page, e := r.api("GET", assetBase+scope+":searchAllResources?"+q.Encode(), nil)
		if e != nil {
			return nil, e
		}
		for _, v := range array(page["results"]) {
			o, ok := c.asset(v)
			if !ok {
				if !(cloudSensitive(str(o["name"])) && !c.allows(str(o["name"])) || cloudSensitive(str(o["assetType"])) && !c.allows(str(o["assetType"]))) {
					hidden++
				}
				continue
			}
			if len(items) == limit {
				return nil, malformed
			}
			masked += cloudRedact(o, "")
			items = append(items, o)
		}
		token = str(page["nextPageToken"])
		if token == "" {
			break
		}
	}
	out := obj{"provider": "gcp", "scope": scope, "mode": "search", "resources": items, "count": len(items), "hiddenByPolicy": hidden, "masked": masked, "truncated": token != "", "notes": []string{"Inventory can be minutes behind the live resource."}}
	if token != "" {
		out["nextCursor"], e = r.seal(obj{"token": token})
	}
	for len(items) > 0 && len(raw(out)) > r.budget() {
		items = items[:len(items)-1]
		out["resources"] = items
		out["count"] = len(items)
		out["truncated"] = true
		out["truncatedReason"] = "size_limit"
		delete(out, "nextCursor")
	}
	return out, e
}
func (c *cloud) assetGet(r *request, name, requested string) (obj, error) {
	scopes := c.scopes
	if requested != "" {
		scopes = []string{requested}
	}
	for _, scope := range scopes {
		q := url.Values{"pageSize": {"100"}, "readMask": {assetMask + ",versionedResources"}, "query": {"name:" + strconv.Quote(fsLast(name))}}
		for page := 0; page < 3; page++ {
			if e := c.quota(r, "asset"); e != nil {
				return nil, e
			}
			v, e := r.api("GET", assetBase+scope+":searchAllResources?"+q.Encode(), nil)
			if e != nil {
				return nil, e
			}
			for _, row := range array(v["results"]) {
				if text(row, "name") != name {
					continue
				}
				resource, ok := c.asset(row)
				if !ok {
					return nil, denied
				}
				if resource["updateTime"] != nil {
					resource["inventoryUpdateTime"] = resource["updateTime"]
				}
				source := "inventory"
				var data obj
				notes := []string{}
				if addr := cloudLive(name); addr != "" && c.live && r.args["live"] != false {
					b, status, e := r.send("GET", addr, nil)
					if e == nil {
						if decode(b, &data) != nil || data == nil {
							return nil, malformed
						}
						source = "live"
					} else if status != 403 && status != 404 {
						return nil, e
					}
				}
				if data == nil {
					notes = append(notes, "Showing the inventory snapshot.")
					if versions := array(at(row, "versionedResources")); len(versions) > 0 {
						data = object(at(versions[0], "resource"))
						if version := text(versions[0], "version"); version != "" {
							resource["version"] = version
						}
					}
				}
				resource["source"] = source
				if data != nil {
					resource["data"] = data
				}
				masked := cloudRedact(resource, "")
				out := obj{"provider": "gcp", "scope": scope, "mode": "get", "resource": resource, "count": 1, "hiddenByPolicy": 0, "truncated": false, "masked": masked, "notes": notes}
				for len(raw(out)) > r.budget() {
					out["truncated"] = true
					out["truncatedReason"] = "size_limit"
					if !cloudShrink(data) {
						delete(resource, "data")
						break
					}
				}
				return out, nil
			}
			if token := str(v["nextPageToken"]); token != "" {
				q.Set("pageToken", token)
			} else {
				break
			}
		}
	}
	return nil, denied
}
