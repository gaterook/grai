package cloudflare

import (
	"encoding/json"
	"math/big"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

type change struct {
	unchanged                        string
	method, path, target, kind, view string
	body                             obj
	form                             []byte
	state, extra                     obj
	warnings                         []string
	fields                           []gpp.ActionField
}

func (c *call) binding() string {
	return fingerprint([]any{c.cfg.ID, c.cfg.Version, c.account, c.op, c.args})
}
func (c *call) preview(m change) gpp.ActionPreview {
	path := base + m.path
	data := m.method + " " + path
	if m.body != nil {
		data += "\n" + string(raw(m.body))
	}
	if m.target == "" {
		m.target = c.account
	}
	// Include a digest of the bytes sent on the wire. The state digest binds
	// mutable resources without copying previous values into the approval.
	payload := obj{"tool": "cloudflare_" + c.op, "call": c.binding(), "method": m.method, "url": path, "body": m.body, "contentType": m.kind, "wire": fingerprint(m.form), "state": fingerprint(m.state)}
	v := gpp.ActionPreview{Kind: "CODE", Language: "http", Text: data, Target: m.target, Summary: m.view + " on " + c.cfg.Name, Warnings: m.warnings, Fields: m.fields, Payload: raw(payload), AuditFacets: map[string]string{"cloudflare.account": c.account, "cloudflare.action": m.view}}
	if note := c.arg("note"); note != "" {
		v.Fields = append(v.Fields, gpp.ActionField{Label: "Reason", Value: note})
	}
	return v
}
func (c *call) validateChange() error {
	switch c.op {
	case "queue_send":
		if strings.TrimSpace(c.arg("message")) == "" || len(raw(c.queueMessage())) > min(32768, c.maxRequest()) {
			return invalid
		}
	case "dns_change":
		return c.validateDNS(c.arg("type"))
	case "cache_purge":
		zone := c.ref
		if hex32.MatchString(zone) {
			zone = ""
		}
		_, e := c.purge(zone)
		return e
	case "workers_deploy":
		_, e := c.split()
		return e
	case "pages_deployment":
	case "kv_change":
		return c.validateKV()
	case "d1_execute":
		return c.validateSQL()
	default:
		return invalid
	}
	return nil
}
func (c *call) queueMessage() obj { return obj{"content_type": "text", "body": c.arg("message")} }
func (c *call) change() (change, error) {
	if e := c.resolve(); e != nil {
		return change{}, e
	}
	m := change{method: "POST", target: c.account, view: c.op}
	if c.zone != nil {
		m.target = str(c.zone["name"])
		m.state = obj{"zone": c.zone}
	}
	switch c.op {
	case "queue_send":
		m.path = c.prefix() + "/queues/" + c.arg("queue") + "/messages"
		m.target = c.arg("queue")
		m.body = c.queueMessage()
		m.warnings = []string{"A consumer may process the message immediately."}
	case "dns_change":
		return c.dnsChange(m)
	case "cache_purge":
		m.path = c.zonePath() + "/purge_cache"
		m.view = "cache.purge"
		body, e := c.purge(m.target)
		if e != nil {
			return m, e
		}
		m.body = body
		if c.has("everything") {
			m.warnings = []string{"This clears every cached object in the zone and may increase traffic to the origin."}
		}
	case "workers_deploy":
		return c.deployWorker(m)
	case "pages_deployment":
		return c.deployPages(m)
	case "kv_change":
		return c.kvChange(m)
	case "d1_execute":
		return c.d1Change(m)
	default:
		return m, invalid
	}
	return m, nil
}
func (c *call) apply(m change) (gpp.ToolResult, error) {
	var res response
	var e error
	if m.form != nil {
		var b []byte
		b, _, e = c.send(m.method, m.path, m.kind, m.form)
		if e == nil && len(b) > 0 {
			var v obj
			switch e = decode(b, &v); {
			case jsonbudget.Refused(e):
				// Kept, to be reported as unconfirmed below.
			case e != nil || v["success"] == false || len(array(v["errors"])) > 0:
				e = failed
			}
		}
	} else {
		res, e = c.api(m.method, m.path, m.body)
	}
	// Cloudflare accepted the request, but its answer cannot be read.
	if jsonbudget.Refused(e) {
		return gpp.ToolResult{}, unconfirmed
	}
	if e != nil {
		return gpp.ToolResult{}, e
	}
	c.view = m.view
	if c.op == "queue_send" {
		return gpp.ToolResult{StructuredContent: raw(obj{"queue": m.target, "accepted": true}), Content: []gpp.Content{gpp.TextContent("Cloudflare accepted the message.")}}, nil
	}
	if c.op == "d1_execute" {
		return c.d1Changed(res, m)
	}
	out := c.envelope()
	out["request"] = m.method + " " + m.path
	item := res.data
	if item == nil {
		item = obj{}
	}
	if c.op == "dns_change" {
		item = pick(item, dnsFields)
	}
	if c.op == "kv_change" {
		out["namespace"] = m.extra
		item = obj{"key": c.arg("key"), "deleted": m.method == "DELETE"}
		if m.method == "PUT" {
			item = pick(c.args, "key expirationTtl metadata")
			object(item)["bytes"] = len(c.arg("value"))
		}
	}
	out["item"] = item
	return c.answer(out)
}

var dnsDataFields = map[string]string{
	"CAA": "flags tag value", "CERT": "algorithm certificate key_tag type", "DNSKEY": "algorithm flags protocol public_key", "DS": "algorithm digest digest_type key_tag", "HTTPS": "priority target value", "LOC": "altitude lat_degrees lat_direction lat_minutes lat_seconds long_degrees long_direction long_minutes long_seconds precision_horz precision_vert size", "NAPTR": "flags order preference regex replacement service", "SMIMEA": "certificate matching_type selector usage", "SRV": "port priority target weight", "SSHFP": "algorithm fingerprint type", "SVCB": "priority target value", "TLSA": "certificate matching_type selector usage", "URI": "target weight",
}
var dnsDataKey = regexp.MustCompile("^[a-z_]{1,32}$")
var dnsTag = regexp.MustCompile("^[^:\\s]{1,100}(:\\S.{0,98})?$")

func (c *call) validateDNS(typ string) error {
	action := c.arg("action")
	anyField := c.has("type", "name", "content", "data", "ttl", "proxied", "priority", "comment", "tags")
	if action == "create" {
		if c.has("record") || typ == "" || !c.has("name") || !c.has("content", "data") {
			return invalid
		}
	} else if !c.has("record") || (action == "delete") == anyField {
		return invalid
	}
	if action == "delete" {
		return nil
	}
	if c.has("name") {
		if _, e := dnsName(c.arg("name"), ""); e != nil {
			return e
		}
	}
	if ttl := num(c.args["ttl"], 1); ttl != 1 && ttl < 30 {
		return invalid
	}
	if c.has("content") && c.has("data") {
		return invalid
	}
	if typ != "" {
		if c.has("data") && dnsDataFields[typ] == "" || c.has("content") && dnsDataFields[typ] != "" {
			return invalid
		}
		if c.args["proxied"] == true && !oneOf(typ, "A AAAA CNAME") || c.has("priority") && !oneOf(typ, "MX URI") {
			return invalid
		}
	}
	if c.has("data") {
		data := object(c.args["data"])
		if len(data) == 0 || len(data) > 12 {
			return invalid
		}
		for k, x := range data {
			if !dnsDataKey.MatchString(k) || typ != "" && !oneOf(k, dnsDataFields[typ]) {
				return invalid
			}
			switch v := x.(type) {
			case string:
				if len(v) > 4096 || strings.IndexFunc(v, unicode.IsControl) >= 0 {
					return invalid
				}
			case json.Number:
			default:
				return invalid
			}
		}
	}
	if c.has("content") {
		value := c.arg("content")
		switch typ {
		case "A", "AAAA":
			addr, e := netip.ParseAddr(value)
			if e != nil || addr.Zone() != "" || (typ == "A") != addr.Is4() {
				return invalid
			}
		case "MX", "PTR", "CNAME", "NS":
			for _, v := range strings.Split(norm(value), ".") {
				if !dnsLabel.MatchString(v) {
					return invalid
				}
			}
		}
	}
	for _, v := range array(c.args["tags"]) {
		if !dnsTag.MatchString(str(v)) {
			return invalid
		}
	}
	return nil
}
func (c *call) dnsChange(m change) (change, error) {
	action := c.arg("action")
	m.view = "dns." + action
	m.path = c.zonePath() + "/dns_records"
	if action != "delete" {
		m.body = pick(c.args, "type name content data ttl proxied priority comment tags")
		if c.has("name") {
			name, e := dnsName(c.arg("name"), m.target)
			if e != nil {
				return m, e
			}
			m.body["name"] = name
		}
	}
	if action == "create" {
		existing, e := c.get(m.path, url.Values{"name.exact": {str(m.body["name"])}, "per_page": {"20"}})
		if e != nil {
			return m, e
		}
		var before []obj
		for _, v := range array(existing.data) {
			before = append(before, pick(v, dnsFields))
			if c.arg("type") == "CNAME" || text(v, "type") == "CNAME" {
				m.warnings = []string{"A CNAME cannot share its name with another record."}
			}
		}
		m.state["before"] = before
		if len(before) > 0 {
			m.fields = append(m.fields, gpp.ActionField{Label: "Existing records", Value: string(raw(before))})
		}
		return m, nil
	}
	m.path += "/" + c.arg("record")
	before, e := c.get(m.path, nil)
	if e != nil {
		return m, e
	}
	if text(before.data, "id") != c.arg("record") {
		return m, denied
	}
	previous := pick(before.data, dnsFields)
	m.state["before"] = previous
	m.fields = append(m.fields, gpp.ActionField{Label: "Before", Value: string(raw(previous))})
	if action == "delete" {
		m.method = "DELETE"
		m.warnings = []string{"Resolvers may keep the previous answer for the old TTL."}
		return m, nil
	}
	m.method = "PATCH"
	if c.arg("type") == "" {
		if e := c.validateDNS(str(previous["type"])); e != nil {
			return m, e
		}
	}
	if previous["proxied"] == true && m.body["proxied"] == false {
		m.warnings = []string{"Disabling the proxy exposes the origin address."}
	}
	return m, nil
}
func (c *call) purge(zone string) (obj, error) {
	kind := ""
	for _, key := range []string{"everything", "hosts", "files", "prefixes", "tags"} {
		if c.has(key) {
			if kind != "" {
				return nil, invalid
			}
			kind = key
		}
	}
	if kind == "everything" {
		if c.args[kind] != true {
			return nil, invalid
		}
		return obj{"purge_everything": true}, nil
	}
	var values []string
	for _, v := range array(c.args[kind]) {
		s := str(v)
		if s == "" || len(s) > 2048 || strings.IndexFunc(s, unicode.IsControl) >= 0 {
			return nil, invalid
		}
		var host string
		switch kind {
		case "files":
			u, e := url.Parse(s)
			if e != nil || u.Scheme != "https" && u.Scheme != "http" || u.User != nil || u.Fragment != "" {
				return nil, invalid
			}
			host = u.Hostname()
		case "prefixes":
			if strings.Contains(s, "://") {
				return nil, invalid
			}
			host, _, _ = strings.Cut(s, "/")
		case "hosts":
			s = strings.ToLower(s)
			host = s
		case "tags":
			if strings.Contains(s, ",") {
				return nil, invalid
			}
		}
		if kind != "tags" {
			host = strings.ToLower(host)
			if len(host) > 253 || !domainName.MatchString(host) {
				return nil, invalid
			}
			if zone != "" && host != zone && !strings.HasSuffix(host, "."+zone) {
				return nil, denied
			}
		}
		values = append(values, s)
	}
	if len(values) < 1 || len(values) > 30 {
		return nil, invalid
	}
	return obj{kind: values}, nil
}
func (c *call) split() (obj, error) {
	var entries []obj
	seen := map[string]bool{}
	total := 0
	for _, v := range array(c.args["versions"]) {
		id := strings.ToLower(text(v, "version"))
		p, ok := at(v, "percentage").(json.Number)
		if !ok || len(p) > 24 || !uuid.MatchString(id) || seen[id] || len(object(v)) != 2 {
			return nil, invalid
		}
		pct, ok := new(big.Rat).SetString(p.String())
		if !ok {
			return nil, invalid
		}
		pct.Mul(pct, big.NewRat(100, 1))
		if !pct.IsInt() || pct.Sign() <= 0 || pct.Cmp(big.NewRat(10000, 1)) > 0 {
			return nil, invalid
		}
		total += int(pct.Num().Int64())
		seen[id] = true
		entries = append(entries, obj{"version_id": id, "percentage": p})
	}
	if total != 10000 {
		return nil, invalid
	}
	body := obj{"strategy": "percentage", "versions": entries}
	if c.has("message") {
		body["annotations"] = obj{"workers/message": c.arg("message")}
	}
	return body, nil
}
func (c *call) deployWorker(m change) (change, error) {
	root := c.prefix() + "/workers/scripts/" + c.arg("script")
	m.path = root + "/deployments"
	m.target = c.arg("script")
	m.view = "workers.deploy"
	list, e := c.get(m.path, url.Values{"per_page": {"1"}})
	if e != nil {
		return m, e
	}
	m.state = obj{}
	if items := array(at(list.data, "deployments")); len(items) > 0 {
		m.state["current"] = pick(items[0], "id versions")
		m.fields = append(m.fields, gpp.ActionField{Label: "Current deployment", Value: string(raw(m.state["current"]))})
	}
	for _, v := range array(c.args["versions"]) {
		id := strings.ToLower(text(v, "version"))
		version, e := c.get(root+"/versions/"+id, nil)
		if e != nil {
			return m, e
		}
		if actual := text(version.data, "id"); actual != "" && !strings.EqualFold(id, actual) {
			return m, denied
		}
	}
	m.body, e = c.split()
	m.warnings = []string{"Cloudflare will route live traffic to this deployment."}
	return m, e
}
func (c *call) deployPages(m change) (change, error) {
	project := c.arg("project")
	root := c.prefix() + "/pages/projects/" + project
	id, action := c.arg("deployment"), c.arg("action")
	path := root + "/deployments/" + id
	m.target = project
	m.path = path + "/" + action
	m.view = "pages." + action
	deploy, e := c.get(path, nil)
	if e != nil {
		return m, e
	}
	if text(deploy.data, "id") != id {
		return m, denied
	}
	m.state = pick(deploy.data, "id environment latest_stage deployment_trigger")
	m.fields = append(m.fields, gpp.ActionField{Label: "Deployment", Value: string(raw(m.state))})
	if action == "rollback" {
		if m.state["environment"] != "production" || text(m.state, "latest_stage", "status") != "success" {
			return m, worker.PublicError("Choose a successful production deployment for rollback.")
		}
		p, e := c.get(root, nil)
		if e != nil {
			return m, e
		}
		live := text(p.data, "canonical_deployment", "id")
		if live == id {
			return m, invalid
		}
		m.state["production"] = live
		m.fields = append(m.fields, gpp.ActionField{Label: "Current production", Value: live})
		m.warnings = []string{"Production will serve the selected deployment."}
	}
	return m, nil
}
