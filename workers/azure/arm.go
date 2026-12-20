package azure

import (
	"fmt"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

var apiVersion = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}(-(preview|beta|alpha|privatepreview))?$`)
var parameter = regexp.MustCompile(`^\$?[A-Za-z][A-Za-z0-9_.-]{0,40}$`)
var credentials = regexp.MustCompile(`^(list|generate|get|fetch|issue|create|acquire|exchange|retrieve).*(key|secret|credential|connectionstring|password|token|sas|callbackurl|callbackconfig|kubeconfig|publishingprofile|dataplaneaccess|appsetting|fullurl|deliveryattribute)|^(regenerate|rotatekey)|^(publishxml|readonlykeys|token)$|withsecrets`)

// secretResource names child resources and actions that exist to hand out a
// secret although no verb starts their name: VPN pre-shared keys
// (connections/{c}/sharedkey, vpnLinkConnections/{l}/sharedKeys, Log
// Analytics workspaces/{w}/sharedKeys) and the device script that embeds
// one, API Management named values (listValue), Container Registry task
// details with secret arguments (listDetails), Automation agent
// registration keys and webhook URLs (webhooks/generateUri), Notification
// Hubs push credentials and the AKS access profiles of old API versions.
var secretResource = regexp.MustCompile(`^(sharedkeys?|vpndeviceconfigurationscript|list_?value|listdetails|agentregistrationinformation|generateuri|pnscredentials|accessprofiles)$`)

// secretWord ends the name of a resource type or action whose items carry
// secret values in value or key fields: functions/{f}/keys/{k},
// host/default/functionKeys/{k}, vaults/{v}/secrets, registries/{r}/tokens.
var secretWord = regexp.MustCompile(`(keys?|secrets?|passwords?|credentials?|tokens?)$`)
var authorizationTable = regexp.MustCompile(`(?i)\bauthorizationresources\b`)

// hostRuntimeSecret reports a Functions host admin route that answers with
// secrets. sites/{app}/hostruntime forwards the host's admin API: its keys,
// systemkeys and functionkeys routes return key values, admin/host/token a
// token for the host's admin API, and its file routes (admin/vfs, admin/zip)
// reach the host's secrets folder and settings files, so only the app's own
// folder, site/wwwroot, stays readable. Every hostruntime segment counts,
// because a site may be named hostruntime.
func hostRuntimeSecret(parts []string) bool {
	for h, p := range parts {
		if p != "hostruntime" {
			continue
		}
		rest := parts[h+1:]
		if slices.ContainsFunc(rest, hostSecretWord) {
			return true
		}
		if len(rest) > 1 && rest[0] == "admin" && oneOf(rest[1], "vfs", "zip") && !siteFolder(rest[2:]) {
			return true
		}
	}
	return false
}

// kuduRoute reports a call that ARM forwards to the site's Kudu service:
// sites/{app}/extensions/..., also under a slot or an instance. Kudu answers
// with the app's settings, the environment of its processes and any file of
// the site, and runs commands. It serves most routes both under api/ and
// without it, and ARM passes on any name after extensions, so only the
// routes siteExtension lists stay open. An api/ route counts after any type,
// as it always did.
//
// Like a resource type, extensions counts only in the places of types, every
// second one after the provider's namespace: a name between them may be
// anything, such as a slot named extensions. Everything after the first such
// route is Kudu's, which siteExtension judges whole, so a file path inside an
// open route, such as site/wwwroot/sites/default/extensions/x.php, never
// counts.
func kuduRoute(parts []string) bool {
	// The provider is found as parseID finds it.
	i := 2
	if len(parts) > 3 && parts[2] == "resourcegroups" {
		i = 4
	}
	for i < len(parts) && parts[i] != "providers" {
		i++
	}
	for i += 2; i < len(parts); i += 2 {
		if parts[i] != "extensions" {
			continue
		}
		if rest := parts[i+1:]; oneOf(parts[i-2], "sites", "slots", "instances") || len(rest) > 0 && rest[0] == "api" {
			return !siteExtension(rest)
		}
	}
	return false
}

// siteExtension reports the rest of a site's extensions path that stays
// open: the deployment resources ARM documents (MSDeploy and its log,
// onedeploy, ZipDeploy), and Kudu's file routes, vfs and zip, with or without
// api/, inside the app's own folder, site/wwwroot, as through the Functions
// host.
func siteExtension(rest []string) bool {
	if len(rest) == 1 && oneOf(rest[0], "msdeploy", "onedeploy", "zipdeploy") || len(rest) == 2 && rest[0] == "msdeploy" && rest[1] == "log" {
		return true
	}
	if len(rest) > 0 && rest[0] == "api" {
		rest = rest[1:]
	}
	return len(rest) > 0 && oneOf(rest[0], "vfs", "zip") && siteFolder(rest[1:]) && !slices.ContainsFunc(rest, hostSecretWord)
}

// hostSecretWord is a path segment of a host or Kudu route that names keys,
// secrets or a token.
func hostSecretWord(s string) bool {
	return oneOf(s, "keys", "systemkeys", "functionkeys", "secrets", "token")
}

// siteFolder reports a file path inside the app's own folder, site/wwwroot.
func siteFolder(path []string) bool {
	return len(path) >= 2 && path[0] == "site" && path[1] == "wwwroot"
}

// apiConnection reports a call through a Logic Apps API connection to the
// service behind it. connections/{c}/extensions/proxy and dynamicInvoke run
// the connector with the credentials stored in the connection, which reach
// Key Vault secrets, database rows and files outside this connection's scope.
// Only the proxy's own testconnection check stays readable.
func apiConnection(parts []string) bool {
	for i := 0; i+3 < len(parts); i++ {
		if parts[i] != "microsoft.web" || parts[i+1] != "connections" {
			continue
		}
		rest := parts[i+3:]
		if rest[0] == "dynamicinvoke" || rest[0] == "extensions" && len(rest) > 1 && rest[1] == "proxy" && !(len(rest) == 3 && rest[2] == "testconnection") {
			return true
		}
	}
	return false
}

func (a *action) parseARM() string {
	m := a.args
	a.method = strings.ToUpper(field(m, "method"))
	if !a.mutable && a.method == "" {
		a.method = "GET"
	}
	if a.mutable && !oneOf(a.method, "POST", "PUT", "PATCH", "DELETE") || !a.mutable && !oneOf(a.method, "GET", "POST") {
		return "bad_input"
	}
	if r := a.address(field(m, "path")); r != "" {
		return r
	}
	if !apiVersion.MatchString(field(m, "apiVersion")) {
		return "bad_input"
	}
	a.query = version(field(m, "apiVersion"))
	total := 0
	if m["query"] != nil && object(m["query"]) == nil {
		return "bad_input"
	}
	for k, v := range object(m["query"]) {
		if !parameter.MatchString(k) || strings.EqualFold(k, "api-version") || v == nil || object(v) != nil || list(v) != nil {
			return "bad_input"
		}
		value := fmt.Sprint(v)
		total += len(k) + len(value)
		if len(value) > 4096 || total > 8192 {
			return "bad_input"
		}
		a.query.Set(k, value)
	}
	if body := m["body"]; body != nil {
		if oneOf(a.method, "GET", "DELETE") || object(body) == nil && list(body) == nil {
			return "bad_input"
		}
		if a.limits.MaxRequestBytes > 0 && int64(len(raw(body))) > a.limits.MaxRequestBytes {
			return "request_too_large"
		}
	}
	parts := strings.Split(fold(a.path.path[1:]), "/")
	n := len(parts)
	last := parts[n-1]
	// Resource types and actions take the even places; names, which the
	// caller chooses, never count.
	for i := 2; i < n; i += 2 {
		if credentials.MatchString(parts[i]) || secretResource.MatchString(parts[i]) || i >= 4 && parts[i] == "list" && parts[i-2] == "config" {
			return "azure_secret_action"
		}
		a.secretPath = a.secretPath || secretWord.MatchString(parts[i])
	}
	// ARM routes a POST only to an action, so its last segment is one even
	// where a child without a name moves it to an odd place
	// (automationAccounts/{a}/webhooks/generateUri).
	if a.method == "POST" && (credentials.MatchString(last) || secretResource.MatchString(last)) {
		return "azure_secret_action"
	}
	if slices.Contains(a.path.ns, "microsoft.web") && (hostRuntimeSecret(parts) || apiConnection(parts) || kuduRoute(parts)) {
		return "azure_secret_action"
	}
	if a.method == "GET" && (slices.Contains(a.path.ns, "microsoft.appconfiguration") && slices.Contains(parts, "keyvalues") || slices.Contains(a.path.ns, "microsoft.web") && parts[n-2] == "config" && oneOf(parts[n-1], "appsettings", "connectionstrings", "azurestorageaccounts", "metadata", "publishingcredentials", "authsettings")) {
		return "azure_secret_action"
	}
	provider := ""
	if len(a.path.ns) > 0 {
		provider = a.path.ns[len(a.path.ns)-1]
	}
	// A resource name alone must not turn a POST into a read-only provider operation.
	cost := provider == "microsoft.costmanagement" && parts[n-2] == provider && oneOf(last, "query", "forecast")
	metrics := provider == "microsoft.insights" && n == 5 && a.path.group == "" && last == "metrics"
	read := a.method == "GET" || a.method == "POST" && (last == "checknameavailability" || cost || metrics)
	if read && a.mutable {
		return "is_a_read"
	}
	if !read && !a.mutable {
		return "not_a_read"
	}
	a.facts = obj{"azure.method": a.method, "azure.path": a.path.path, "azure.subscription": a.sub}
	return ""
}

func (a *action) visible(row obj, graph bool) (bool, error) {
	id, typ, loc := field(row, "id"), field(row, "type"), field(row, "location")
	if graph && a.restricted() && (typ == "" || parseID(id).sub == "" || len(a.Regions) > 0 && loc == "") {
		return false, worker.PublicError("Project id, type and location in every Resource Graph row so the policy can be checked.")
	}
	if namespace, _, ok := strings.Cut(typ, "/"); ok && a.serviceRule(namespace) != "" {
		return false, nil
	}
	if id != "" {
		r := parseID(id)
		if r.sub != "" && (!slices.Contains(a.subs, r.sub) || a.check(r) != "") || r.sub == "" && len(a.Resources) > 0 {
			return false, nil
		}
	}
	return loc == "" || a.region(loc), nil
}

func (a *action) callARM() (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	if e := a.quota(a.sub, "Resource Manager", 300); e != nil {
		return empty, e
	}
	r, e := a.arm(a.method, a.path.path, a.query, a.args["body"])
	if e != nil {
		return empty, e
	}
	body, e := decodeJSON(r.body)
	if jsonbudget.Refused(e) {
		// A change was sent; an answer that cannot be read leaves its outcome
		// unknown.
		if a.mutable {
			return empty, errUnknown
		}
		return empty, e
	}
	// Only text that is not JSON is shown raw. A cut answer is JSON that lost
	// its end, and raw JSON would pass the name rules below.
	clipped := false
	if e != nil && len(r.body) > 0 && !r.cut {
		text := string(r.body)
		body = text
		if short := clip(text, 1024); short != text {
			// A secret element that the cut ends in runs to the cut, so the
			// text is masked without the mark of the cut.
			body, clipped = strings.TrimSuffix(short, "…"), true
		}
	}
	o := object(body)
	hidden := 0
	notes := []string{}
	if r.ok() && !a.mutable {
		if rows := list(o["value"]); rows != nil {
			kept := []any{}
			for _, v := range rows {
				if ok, _ := a.visible(object(v), false); ok {
					kept = append(kept, v)
				} else {
					hidden++
				}
			}
			o["value"] = kept
		} else if ok, _ := a.visible(o, false); o["id"] != nil && !ok {
			hidden++
			body = obj{"hiddenByPolicy": true}
		}
	}
	if hidden > 0 {
		notes = append(notes, fmt.Sprintf("Cloud policy hid %d resources.", hidden))
	}
	body, count := redactBody(a.ctx, body, a.secretPath, clipped)
	if text, ok := body.(string); ok && clipped && text != masked {
		body = text + "…"
	}
	out := obj{"provider": "azure", "method": a.method, "path": a.path.path, "apiVersion": a.query.Get("api-version"), "status": r.status, "ok": r.ok(), "body": body, "hiddenByPolicy": hidden, "masked": count, "truncated": false}
	if maskingStopped(a.ctx) {
		// A read whose masking stopped reports the end of the call instead
		// (see execute), so this reaches only a change, which was sent: its
		// answer stays, with what masking had not read masked.
		notes = append(notes, "Masking stopped when the call ended: the rest of the answer is masked.")
		out["truncated"] = true
	}
	if next := field(o, "nextLink"); next != "" && next != masked {
		if u, err := url.Parse(next); err == nil && strings.EqualFold(u.Path, a.path.path) {
			q := obj{}
			for k := range u.Query() {
				if !strings.EqualFold(k, "api-version") && parameter.MatchString(k) && !isSecret(k) {
					q[k] = u.Query().Get(k)
				} else if strings.EqualFold(k, "$skipToken") {
					q[k] = u.Query().Get(k)
				}
			}
			if len(q) > 0 {
				out["next"] = obj{"query": q}
			}
		}
	}
	for _, key := range []string{"Azure-AsyncOperation", "Location"} {
		u, e := url.Parse(r.headers.Get(key))
		if e != nil {
			continue
		}
		id := parseID(u.Path)
		if slices.Contains(a.subs, id.sub) && apiVersion.MatchString(u.Query().Get("api-version")) {
			out["operation"] = obj{"path": id.path, "apiVersion": u.Query().Get("api-version")}
			break
		}
	}
	for k, h := range map[string]string{"requestId": "x-ms-request-id", "retryAfterSeconds": "Retry-After"} {
		if v := r.headers.Get(h); v != "" {
			out[k] = v
		}
	}
	reason := ""
	if r.cut || len(raw(body)) > a.budget()-2048 {
		reason = "size_limit"
		out["truncated"] = true
		for keep := 64; keep > 0 && len(raw(body)) > a.budget()-2048; keep /= 2 {
			body = shrink(body, keep)
		}
		if len(raw(body)) > a.budget()-2048 {
			body = nil
		}
		out["body"] = body
		notes = append(notes, "The response exceeded the size limit. Narrow the requested fields.")
	}
	out["notes"] = notes
	return a.result(out, reason), nil
}
func shrink(value any, keep int) any {
	switch x := value.(type) {
	case []any:
		items := x[:min(len(x), keep)]
		for i, v := range items {
			items[i] = shrink(v, keep)
		}
		return items
	case obj:
		for k, v := range x {
			x[k] = shrink(v, keep)
		}
	case string:
		return clip(x, keep*64)
	}
	return value
}

const graphAPI = "2024-04-01"
const graphPath = "/providers/Microsoft.ResourceGraph/resources"

func (a *action) parseGraph() string {
	query, id := field(a.args, "query"), field(a.args, "id")
	if query != "" && id != "" {
		return "bad_input"
	}
	if id != "" {
		if r := a.address(id); r != "" {
			return r
		}
		a.limit = 1
	} else {
		if len(query) > 8000 {
			return "query_too_long"
		}
		if strings.HasPrefix(query, ".") {
			return "kql_command"
		}
		if authorizationTable.MatchString(query) && a.serviceRule("authorization") != "" {
			return "sensitive_service"
		}
	}
	return ""
}
func (a *action) graph() (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	query := choose(field(a.args, "query"), "resources | project id, name, type, location, resourceGroup, tags")
	mode := "query"
	subs := a.subs
	if a.sub != "" {
		subs = []string{a.sub}
	}
	if a.path.path != "" {
		mode = "get"
		table := "resources"
		if a.path.name == "" {
			table = "resourcecontainers"
		}
		query = table + " | where id =~ '" + strings.ReplaceAll(a.path.path, "'", `\'`) + "' | limit 1"
	}
	options := obj{"$top": a.limit, "resultFormat": "objectArray"}
	if token, e := a.open("azure.describe"); e != nil {
		return empty, e
	} else if token != "" {
		options["$skipToken"] = token
	}
	if e := a.quota(subs[0], "Resource Graph", 45); e != nil {
		return empty, e
	}
	r, e := a.arm("POST", graphPath, version(graphAPI), obj{"subscriptions": subs, "query": query, "options": options})
	if e != nil {
		return empty, e
	}
	reply, e := r.json()
	if e != nil {
		return empty, e
	}
	hidden, count := 0, 0
	items := []any{}
	for _, v := range list(reply["data"]) {
		row := object(v)
		if row == nil {
			continue
		}
		show, e := a.visible(row, true)
		if e != nil {
			return empty, e
		}
		if !show {
			hidden++
			continue
		}
		count += redact(a.ctx, row, "")
		items = append(items, row)
	}
	var next any
	if mode == "query" {
		next, e = a.seal("azure.describe", choose(field(reply, "$skipToken"), field(reply, "skipToken")))
		if e != nil {
			return empty, e
		}
	}
	out := obj{"provider": "azure", "mode": mode, "subscriptions": subs, "count": len(items), "totalRecords": number(reply["totalRecords"], len(items)+hidden), "hiddenByPolicy": hidden, "masked": count, "notes": []string{}, "truncated": false}
	return a.page(out, "rows", items, next, ""), nil
}
