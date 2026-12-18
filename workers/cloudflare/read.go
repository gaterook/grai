package cloudflare

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
)

const (
	dnsFields        = "id type name content data priority proxied proxiable ttl comment tags settings created_on modified_on"
	jobFields        = "id name dataset enabled kind frequency destination_conf filter output_options logpull_options last_complete last_error error_message max_upload_bytes max_upload_records max_upload_interval_seconds"
	tunnelFields     = "id name status tun_type created_at deleted_at conns_active_at conns_inactive_at remote_config config_src metadata"
	deploymentFields = "id short_id environment url aliases created_on modified_on latest_stage stages deployment_trigger is_skipped production_branch source"
)

var dnsLabel = regexp.MustCompile("^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")

func dnsName(name, zone string) (string, error) {
	n := norm(name)
	if n == "@" {
		return zone, nil
	}
	if zone != "" && n != zone && !strings.HasSuffix(n, "."+zone) {
		n += "." + zone
	}
	if len(n) > 253 {
		return "", invalid
	}
	for i, v := range strings.Split(n, ".") {
		if !(v == "*" && i == 0) && !dnsLabel.MatchString(v) {
			return "", invalid
		}
	}
	return n, nil
}
func (c *call) validateRead() error {
	if c.view == "" {
		c.view = map[string]string{"zones": "zones", "dns_records": "records", "workers": "scripts", "workers_logs": "events", "pages": "projects", "tunnels": "tunnels", "kv": "namespaces", "d1": "databases", "zone_security": "setting", "logpush_jobs": "jobs", "durable_objects": "namespaces", "queues": "cloudflare_queues", "hyperdrive": "cloudflare_hyperdrive"}[c.op]
	}
	paged := c.has("page", "perPage")
	switch c.op {
	case "zones":
		if c.ref != "" {
			if c.has("status", "page") {
				return invalid
			}
			c.view = "zone"
		}
	case "dns_records":
		if c.has("record") {
			if c.has("type", "name", "nameContains", "content", "search", "proxied", "page", "perPage") {
				return invalid
			}
			c.view = "record"
		}
		if c.has("name") {
			_, e := dnsName(c.arg("name"), "")
			return e
		}
	case "workers":
		if (oneOf(c.view, "settings version versions deployments") && !c.has("script")) || c.view == "scripts" && c.has("script") || (c.view == "version") != c.has("version") || c.view == "routes" && c.ref == "" || c.ref != "" && !oneOf(c.view, "routes domains") || paged && !oneOf(c.view, "versions deployments") {
			return invalid
		}
	case "pages":
		if (c.view != "projects") != c.has("project") || oneOf(c.view, "deployment logs") != c.has("deployment") || paged && !oneOf(c.view, "projects deployments") || c.has("environment") && c.view != "deployments" {
			return invalid
		}
	case "tunnels":
		if (c.view != "tunnels") != c.has("tunnel") || c.view != "tunnels" && (paged || c.has("status", "name", "includeDeleted")) {
			return invalid
		}
	case "zone_security":
		if c.view == "waf" && c.has("setting") || c.view == "setting" && c.has("phase") {
			return invalid
		}
	case "durable_objects":
		if c.has("namespace") {
			c.view = "objects"
		}
	case "logpush_jobs":
		if c.has("job") {
			c.view = "job"
		}
	case "queues", "hyperdrive":
	case "kv":
		return c.validateKV()
	case "d1":
		return c.validateSQL()
	case "analytics", "workers_logs":
		return c.validateTelemetry()
	default:
		return invalid
	}
	return nil
}
func (c *call) queryArgs(q url.Values, fields map[string]string) {
	for k, to := range fields {
		if c.has(k) {
			q.Set(to, fmt.Sprint(c.args[k]))
		}
	}
}
func (c *call) read() (gpp.ToolResult, error) {
	switch c.op {
	case "zones":
		return c.readZones()
	case "dns_records":
		return c.readDNS()
	case "workers":
		return c.workers()
	case "pages":
		return c.pages()
	case "tunnels":
		return c.tunnels()
	case "kv":
		return c.readKV()
	case "d1":
		return c.d1Read()
	case "analytics":
		return c.analytics()
	case "workers_logs":
		return c.logs()
	default:
		return c.platform()
	}
}
func (c *call) readZones() (gpp.ToolResult, error) {
	const fields = "id name status paused type development_mode name_servers created_on modified_on activated_on"
	if c.zone != nil {
		full, e := c.get(c.zonePath(), nil)
		if e != nil {
			return gpp.ToolResult{}, e
		}
		if text(full.data, "account", "id") != c.account || text(full.data, "id") != str(c.zone["id"]) {
			return gpp.ToolResult{}, denied
		}
		item := pick(full.data, fields+" original_name_servers original_registrar original_dnshost vanity_name_servers account verification_key cname_suffix")
		if plan := text(full.data, "plan", "name"); plan != "" {
			item["plan"] = plan
		}
		sec, e := c.get(c.zonePath()+"/dnssec", nil)
		if e == nil {
			item["dnssec"] = pick(sec.data, "status algorithm digest_type key_tag ds modified_on dnssec_multi_signer dnssec_presigned")
		} else if sec.code != 403 {
			return gpp.ToolResult{}, e
		}
		return c.item(item)
	}
	q := c.page(50)
	q.Set("order", "name")
	q.Set("account.id", c.account)
	c.queryArgs(q, map[string]string{"status": "status"})
	res, e := c.get("/zones", q)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	items := []any{}
	hidden := 0
	for _, v := range array(res.data) {
		name := norm(text(v, "name"))
		if !domainName.MatchString(name) || !c.zoneAllowed(name) || text(v, "account", "id") != c.account {
			hidden++
			continue
		}
		item := pick(v, fields)
		if plan := text(v, "plan", "name"); plan != "" {
			item["plan"] = plan
		}
		items = append(items, item)
	}
	o := c.envelope()
	o["items"] = items
	paging(o, res.info)
	if hidden > 0 {
		o["hiddenByConnection"] = hidden
	}
	return c.answer(o)
}
func (c *call) readDNS() (gpp.ToolResult, error) {
	path := c.zonePath() + "/dns_records"
	if id := c.arg("record"); id != "" {
		res, e := c.get(path+"/"+id, nil)
		if e != nil {
			return gpp.ToolResult{}, e
		}
		if text(res.data, "id") != id {
			return gpp.ToolResult{}, denied
		}
		return c.item(pick(res.data, dnsFields))
	}
	q := c.page(100)
	c.queryArgs(q, map[string]string{"type": "type", "nameContains": "name.contains", "content": "content.exact", "search": "search", "proxied": "proxied"})
	if c.has("name") {
		name, e := dnsName(c.arg("name"), str(c.zone["name"]))
		if e != nil {
			return gpp.ToolResult{}, e
		}
		q.Set("name.exact", name)
	}
	res, e := c.get(path, q)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	return c.list(res, dnsFields)
}
func (c *call) workers() (gpp.ToolResult, error) {
	root := c.prefix() + "/workers"
	script := c.arg("script")
	path := root + "/scripts"
	q := url.Values{}
	switch c.view {
	case "settings":
		path += "/" + script + "/settings"
	case "versions", "deployments":
		path += "/" + script + "/" + c.view
		q = c.page(20)
	case "version":
		path += "/" + script + "/versions/" + c.arg("version")
	case "routes":
		path = c.zonePath() + "/workers/routes"
	case "domains":
		path = root + "/domains"
		if c.zone != nil {
			q.Set("zone_id", str(c.zone["id"]))
		}
		if script != "" {
			q.Set("service", script)
		}
	}
	res, e := c.get(path, q)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	switch c.view {
	case "scripts":
		return c.list(res, "id created_on modified_on compatibility_date compatibility_flags handlers usage_model logpush placement_mode has_assets has_modules tail_consumers observability tag")
	case "versions", "deployments":
		key := "items"
		if c.view == "deployments" {
			key = c.view
		}
		res.data = at(res.data, key)
		if res.data == nil {
			res.data = []any{}
		}
		return c.list(res, "")
	case "routes", "domains":
		items := []any{}
		hidden := 0
		for _, v := range array(res.data) {
			if c.view == "routes" {
				if script == "" || text(v, "script") == script {
					items = append(items, pick(v, "id pattern script"))
				}
			} else {
				if !c.zoneAllowed(norm(text(v, "zone_name"))) {
					hidden++
					continue
				}
				items = append(items, pick(v, "id hostname service environment zone_id zone_name enabled previews_enabled"))
			}
		}
		o := c.envelope()
		o["items"] = items
		if hidden > 0 {
			o["hiddenByConnection"] = hidden
		}
		return c.answer(o)
	default:
		return c.item(res.data)
	}
}
func (c *call) pages() (gpp.ToolResult, error) {
	path := c.prefix() + "/pages/projects"
	q := url.Values{}
	if name := c.arg("project"); name != "" {
		path += "/" + name
	}
	if oneOf(c.view, "deployment deployments logs") {
		path += "/deployments"
	}
	if id := c.arg("deployment"); id != "" {
		path += "/" + id
	}
	if c.view == "logs" {
		path += "/history/logs"
	}
	if c.view == "projects" || c.view == "deployments" {
		q = c.page(10)
		c.queryArgs(q, map[string]string{"environment": "env"})
	}
	res, e := c.get(path, q)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	switch c.view {
	case "projects":
		items := []any{}
		for _, v := range array(res.data) {
			item := pick(v, "id name subdomain domains production_branch created_on")
			if source := at(v, "source"); source != nil {
				item["source"] = obj{"type": at(source, "type"), "config": pick(at(source, "config"), "owner repo_name production_branch production_deployments_enabled")}
			}
			for _, key := range []string{"latest_deployment", "canonical_deployment"} {
				if x := at(v, key); x != nil {
					item[key] = pick(x, "id environment url created_on latest_stage")
				}
			}
			items = append(items, item)
		}
		res.data = items
		return c.list(res, "")
	case "deployments":
		return c.list(res, deploymentFields)
	case "logs":
		lines := array(at(res.data, "data"))
		n := len(lines)
		if c.limits.MaxLines > 0 {
			n = min(n, c.limits.MaxLines)
		}
		res.data = append([]any{}, lines[len(lines)-n:]...)
		res.info = obj{"total_count": len(lines)}
		return c.list(res, "ts line")
	default:
		return c.item(res.data)
	}
}
func tunnelConns(values any) []any {
	out := []any{}
	for _, v := range array(values) {
		out = append(out, pick(v, "id colo_name client_id client_version opened_at is_pending_reconnect"))
	}
	return out
}
func (c *call) tunnels() (gpp.ToolResult, error) {
	path := c.prefix() + "/cfd_tunnel"
	q := url.Values{}
	if c.view == "tunnels" {
		q = c.page(50)
		if c.args["includeDeleted"] != true {
			q.Set("is_deleted", "false")
		}
		c.queryArgs(q, map[string]string{"status": "status", "name": "name"})
	} else {
		path += "/" + c.arg("tunnel")
	}
	if c.view == "configuration" {
		path += "/configurations"
	}
	res, e := c.get(path, q)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	switch c.view {
	case "configuration":
		return c.item(res.data)
	case "tunnel":
		more, e := c.get(path+"/connections", nil)
		if e != nil {
			return gpp.ToolResult{}, e
		}
		item := pick(res.data, tunnelFields)
		connectors := []any{}
		for _, x := range array(more.data) {
			v := pick(x, "id version arch run_at config_version features")
			v["connections"] = tunnelConns(at(x, "conns"))
			connectors = append(connectors, v)
		}
		item["connectors"] = connectors
		return c.item(item)
	default:
		items := []any{}
		for _, x := range array(res.data) {
			v := pick(x, tunnelFields)
			v["connections"] = tunnelConns(at(x, "connections"))
			items = append(items, v)
		}
		res.data = items
		return c.list(res, "")
	}
}
func (c *call) platform() (gpp.ToolResult, error) {
	path := c.prefix()
	q := url.Values{}
	var fields, id string
	switch c.op {
	case "logpush_jobs":
		if c.zone != nil {
			path = c.zonePath()
		}
		path += "/logpush/jobs"
		if c.has("job") {
			path += "/" + fmt.Sprint(c.args["job"])
		}
		fields = jobFields
	case "queues", "hyperdrive":
		q = c.page(50)
		if !c.has("page") {
			q.Set("page", "1")
		}
		if c.op == "queues" {
			path += "/queues"
			fields = "queue_id queue_name created_on modified_on producers_total_count consumers_total_count"
		} else {
			path += "/hyperdrive/configs"
			fields = "id name created_on modified_on origin_connection_limit"
		}
	case "durable_objects":
		path += "/workers/durable_objects/namespaces"
		fields = "id name script class use_sqlite"
		if c.has("namespace") {
			path += "/" + c.arg("namespace") + "/objects"
			fields = "id hasStoredData"
		}
		c.queryArgs(q, map[string]string{"cursor": "cursor"})
	case "zone_security":
		if c.view == "setting" {
			id = c.arg("setting")
			if id == "" {
				id = "ssl"
			}
			path = c.zonePath() + "/settings/" + id
			fields = "id value modified_on editable"
		} else {
			id = c.arg("phase")
			if id == "" {
				id = "http_request_firewall_custom"
			}
			path = c.zonePath() + "/rulesets/phases/" + id + "/entrypoint"
			fields = "id ref action description enabled version last_updated"
		}
	default:
		return gpp.ToolResult{}, invalid
	}
	res, e := c.get(path, q)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	switch c.view {
	case "job":
		return c.item(pick(res.data, fields))
	case "setting":
		if text(res.data, "id") != id {
			return gpp.ToolResult{}, denied
		}
		return c.item(scalarFields(res.data, fields))
	case "waf":
		if text(res.data, "phase") != id {
			return gpp.ToolResult{}, denied
		}
		res.data = at(res.data, "rules")
	}
	if c.op == "logpush_jobs" {
		return c.list(res, fields)
	}
	rows := array(res.data)
	if rows == nil {
		return gpp.ToolResult{}, malformed
	}
	for i, row := range rows {
		rows[i] = scalarFields(row, fields)
	}
	res.data = rows[:min(1000, len(rows))]
	return c.list(res, "")
}
func scalarFields(v any, fields string) obj {
	o := pick(v, fields)
	for k, x := range o {
		if object(x) != nil || array(x) != nil {
			delete(o, k)
		}
	}
	return o
}
