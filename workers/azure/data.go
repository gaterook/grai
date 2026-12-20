package azure

import (
	"bytes"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/azureauth"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

const (
	storageVersion = "2024-11-04"
	tableVersion   = "2019-02-02"
	storageAPI     = "2023-05-01"
	flagPrefix     = ".appconfig.featureflag/"
)

var (
	targetPatterns = map[string]*regexp.Regexp{
		"azure_queue_send":      regexp.MustCompile(`^microsoft\.storage/storageaccounts/[a-z0-9]{3,24}/queueservices/default/queues/[a-z0-9-]{3,63}$`),
		"azure_table_change":    regexp.MustCompile(`^microsoft\.storage/storageaccounts/[a-z0-9]{3,24}/tableservices/default/tables/[a-z][a-z0-9]{2,62}$`),
		"azure_servicebus_send": regexp.MustCompile(`^microsoft\.servicebus/namespaces/[a-z0-9-]{6,50}/(queues|topics)/[a-z0-9._-]{1,260}$`),
	}
	storePattern = regexp.MustCompile(`^microsoft\.appconfiguration/configurationstores/[a-z][a-z0-9-]{3,48}[a-z0-9]$`)
	etagPattern  = regexp.MustCompile(`^(W/)?"[^\s"*]{1,248}"$`)
	property     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,247}$`)
	controls     = regexp.MustCompile(`[\x00-\x1f\x7f-\x{9f}]`)
)

func (a *action) parseData() string {
	m := a.args
	if rule := a.address(field(m, "resource")); rule != "" {
		return rule
	}
	r := a.path
	if len(r.parts) < 8 || r.group == "" || len(r.ns) != 1 || !strings.EqualFold(r.parts[4], "providers") {
		return "bad_input"
	}
	pattern := targetPatterns[a.tool]
	if pattern == nil {
		pattern = storePattern
	}
	if !pattern.MatchString(strings.ToLower(strings.Join(r.parts[5:], "/"))) {
		return "bad_input"
	}
	a.owner = strings.ToLower(r.name)
	a.entity = r.parts[len(r.parts)-1]
	a.op = field(m, "operation")
	a.facts = obj{"azure.resource": r.path}
	if a.mutable && !oneOf(a.tool, "azure_queue_send", "azure_servicebus_send") {
		if !oneOf(a.op, "create", "replace", "delete") || a.op != "create" && !etagPattern.MatchString(str(m["ifMatch"])) {
			return "bad_input"
		}
	}
	switch a.tool {
	case "azure_queue_send", "azure_servicebus_send":
		body, ok := m["body"].(string)
		if !ok || len(body) > 256<<10 || a.tool == "azure_queue_send" && len(body) > 48<<10 {
			return "bad_input"
		}
	case "azure_table_change":
		for _, k := range []string{"partitionKey", "rowKey"} {
			v := str(m[k])
			if v == "" || len(v) > 1024 || controls.MatchString(v) || strings.ContainsAny(v, "/\\#?") {
				return "bad_input"
			}
		}
		if a.op != "delete" {
			props := object(m["properties"])
			if props == nil || len(props) > 249 {
				return "bad_input"
			}
			for k, v := range props {
				if !property.MatchString(k) || oneOf(strings.ToLower(k), "partitionkey", "rowkey", "timestamp") || v == nil || object(v) != nil || list(v) != nil {
					return "bad_input"
				}
			}
		}
	default:
		key := str(m["key"])
		if key == "" || len(key) > 512 || strings.ContainsAny(key, "%?#\\") || strings.HasPrefix(key, "$") || controls.MatchString(key) || oneOf(key, ".", "..") {
			return "bad_input"
		}
		if v, ok := m["label"]; ok {
			if label, yes := v.(string); !yes || len(label) > 256 {
				return "bad_input"
			}
		}
		if a.mutable && a.op != "delete" {
			if id, isFlag := strings.CutPrefix(key, flagPrefix); isFlag {
				flag := object(m["flag"])
				_, enabled := flag["enabled"].(bool)
				if id == "" || flag["id"] != id || !enabled || object(flag["conditions"]) == nil || m["value"] != nil {
					return "bad_input"
				}
			} else if v, ok := m["value"].(string); !ok || len(v) > 10<<10 || m["flag"] != nil {
				return "bad_input"
			}
		}
	}
	n := len(raw(m))
	if n > 512<<10 || a.limits.MaxRequestBytes > 0 && int64(n) > a.limits.MaxRequestBytes {
		return "request_too_large"
	}
	return ""
}

func endpoint(reported, expected string) bool {
	u, e := url.Parse(reported)
	return e == nil && u.Scheme == "https" && strings.EqualFold(u.Hostname(), expected) && oneOf(u.Port(), "", "443") && u.User == nil && u.RawQuery == "" && u.Fragment == "" && oneOf(u.Path, "", "/")
}

// Resolve the host from the standard cloud suffix, then compare the ARM
// identity, creation times and exact wire request at approval and execution.
func (a *action) resolve() (obj, error) {
	parentID := "/" + strings.Join(a.path.parts[:8], "/")
	api := "2024-05-01"
	switch a.tool {
	case "azure_queue_send", "azure_table_change":
		api = storageAPI
	case "azure_servicebus_send":
		api = "2024-01-01"
	}
	parent, e := a.resource(parentID, api)
	if e != nil {
		return nil, e
	}
	if !a.region(field(parent, "location")) {
		return nil, errAccess
	}
	child := parent
	if !strings.EqualFold(parentID, a.path.path) {
		child, e = a.resource(a.path.path, api)
		if e != nil {
			return nil, e
		}
	}
	headers := obj{}
	target := obj{"headers": headers}
	props := object(parent["properties"])
	created := choose(field(props, "creationTime"), choose(field(props, "createdAt"), str(at(parent, "systemData", "createdAt"))))
	if created != "" {
		target["parentCreatedAt"] = created
	}
	if created := str(at(child, "properties", "createdAt")); created != "" {
		target["resourceCreatedAt"] = created
	}
	m := a.args
	host, path, method, reported := "", "", "POST", ""
	switch a.tool {
	case "azure_queue_send", "azure_table_change":
		queue := a.tool == "azure_queue_send"
		svc := "table"
		if queue {
			svc = "queue"
		}
		host = a.owner + "." + svc + "." + a.storage
		reported = str(at(props, "primaryEndpoints", svc))
		path = "/" + a.entity
		if queue {
			msg := str(m["body"])
			for _, r := range msg {
				if r < 32 && r != '\r' && r != '\n' && r != '\t' || r == 0xfffe || r == 0xffff {
					return nil, errInput
				}
			}
			text := "<QueueMessage><MessageText>" + strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\r", "&#13;").Replace(msg) + "</MessageText></QueueMessage>"
			if len(text) > 65536 {
				return nil, errLimit
			}
			path += "/messages"
			target["body"] = text
			headers["Content-Type"] = "application/xml; charset=utf-8"
			headers["x-ms-version"] = storageVersion
		} else {
			headers["x-ms-version"] = tableVersion
			headers["Accept"] = "application/json;odata=nometadata"
			if a.op != "create" {
				method = "PUT"
				if a.op == "delete" {
					method = "DELETE"
				}
				key := func(k string) string { return encode(strings.ReplaceAll(str(m[k]), "'", "''")) }
				path += "(PartitionKey='" + key("partitionKey") + "',RowKey='" + key("rowKey") + "')"
				headers["If-Match"] = m["ifMatch"]
			}
			if method != "DELETE" {
				item := object(decode(raw(m["properties"])))
				item["PartitionKey"], item["RowKey"] = m["partitionKey"], m["rowKey"]
				target["body"] = string(raw(item))
				headers["Content-Type"] = "application/json"
				headers["Prefer"] = "return-no-content"
			}
		}
	case "azure_servicebus_send":
		host = a.owner + "." + a.bus
		reported = field(props, "serviceBusEndpoint")
		path = "/" + url.PathEscape(a.entity) + "/messages"
		headers["Content-Type"] = "text/plain; charset=utf-8"
		target["body"] = m["body"]
	default:
		host = a.owner + "." + a.config
		reported = field(props, "endpoint")
		path = "/kv/" + encode(str(m["key"])) + "?api-version=1.0"
		if v, ok := m["label"].(string); ok {
			path += "&label=" + encode(v)
		}
		method = "GET"
		if a.mutable {
			if a.op == "create" {
				headers["If-None-Match"] = "*"
			} else {
				headers["If-Match"] = m["ifMatch"]
			}
			method = "DELETE"
			if a.op != "delete" {
				method = "PUT"
				headers["Content-Type"] = "application/vnd.microsoft.appconfig.kv+json"
				item := obj{"value": m["value"], "content_type": "text/plain"}
				if flag := object(m["flag"]); flag != nil {
					item["content_type"] = "application/vnd.microsoft.appconfig.ff+json;charset=utf-8"
					item["value"] = string(raw(flag))
				}
				target["body"] = string(raw(item))
			}
		}
	}
	if !endpoint(reported, host) {
		return nil, errTarget
	}
	target["method"], target["host"], target["path"] = method, host, path
	return target, nil
}

func (a *action) transfer(reviewed obj) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	target, e := a.resolve()
	if e != nil {
		return empty, e
	}
	if a.mutable && !bytes.Equal(raw(target), raw(reviewed)) {
		return empty, errApproval
	}
	if e := a.quota(a.sub, "Azure data plane", 300); e != nil {
		return empty, e
	}
	aud := azureauth.AppConfig
	switch a.tool {
	case "azure_queue_send", "azure_table_change":
		aud = azureauth.Storage
	case "azure_servicebus_send":
		aud = azureauth.ServiceBus
	}
	headers := map[string]string{}
	for k, v := range object(target["headers"]) {
		headers[k] = str(v)
	}
	var body []byte
	if text, ok := target["body"].(string); ok {
		body = []byte(text)
	}
	r, e := a.http(aud, str(target["method"]), "https://"+str(target["host"])+str(target["path"]), headers, body, 64<<10)
	if e != nil {
		return empty, e
	}
	if !r.ok() {
		return empty, errAPI
	}
	out := obj{"resource": a.path.path, "httpStatus": r.status}
	if !a.mutable {
		item, e := r.json()
		if e != nil {
			return empty, e
		}
		key := str(a.args["key"])
		if item["key"] != key || item["label"] != a.args["label"] {
			return empty, errTarget
		}
		value := str(item["value"])
		typ := choose(field(item, "content_type"), "text/plain")
		out["key"], out["contentType"] = key, typ
		if tag := r.headers.Get("ETag"); tag != "" {
			out["etag"] = tag
		}
		if isSecret(key) || secretText.MatchString(value) || strings.Contains(strings.ToLower(typ), "keyvaultref") {
			out["value"] = masked
		} else if id, ok := strings.CutPrefix(key, flagPrefix); ok {
			flag := object(decode([]byte(value)))
			if flag["id"] != id {
				return empty, errAPI
			}
			redact(a.ctx, flag, "")
			out["flag"] = flag
		} else {
			out["value"], _ = maskText(a.ctx, value, false)
		}
	}
	return a.result(out, ""), nil
}

func (a *action) ownerID(key, typ string, pattern *regexp.Regexp, child string) string {
	value := field(a.args, key)
	if rule := a.serviceRule(strings.Split(typ, "/")[0]); rule != "" {
		return rule
	}
	if strings.HasPrefix(value, "/") {
		r := parseID(value)
		if len(r.parts) != 8 || r.typ != strings.ToLower(typ) || r.group == "" {
			return "azure_path"
		}
		if !slices.Contains(a.subs, r.sub) {
			return "subscription"
		}
		if rule := a.check(parseID(value + child)); rule != "" {
			return rule
		}
		a.path = r
		a.owner = strings.ToLower(r.name)
		a.sub = r.sub
	} else {
		a.owner = strings.ToLower(value)
		if a.sub == "" {
			return "subscription"
		}
		if len(a.Resources) > 0 {
			return "resource_not_allowed"
		}
	}
	if !pattern.MatchString(a.owner) {
		return "bad_input"
	}
	return ""
}

func (a *action) lookup(typ, api, child string) (obj, error) {
	var resource obj
	var err error
	if a.path.path != "" {
		resource, err = a.resource(a.path.path, api)
	} else {
		if e := a.quota(a.sub, "Resource Manager", 300); e != nil {
			return nil, e
		}
		var reply obj
		reply, err = a.readARM("/subscriptions/"+a.sub+"/providers/"+typ, api)
		for _, item := range list(reply["value"]) {
			if strings.EqualFold(field(object(item), "name"), a.owner) {
				resource = object(item)
				break
			}
		}
	}
	if err != nil {
		return nil, err
	}
	id := parseID(field(resource, "id"))
	if id.sub != a.sub || !strings.EqualFold(id.name, a.owner) || !strings.EqualFold(id.typ, typ) || len(id.parts) != 8 {
		return nil, errTarget
	}
	if !a.region(field(resource, "location")) || a.check(parseID(id.path+child)) != "" {
		return nil, errAccess
	}
	a.location = field(resource, "location")
	a.path = id
	return resource, nil
}
