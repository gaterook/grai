// Package azure implements Azure Resource Manager, Resource Graph, Monitor
// and the resource-specific data APIs for standalone Go workers.
package azure

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/azureauth"
)

type obj = map[string]any

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
func decode(b []byte) any {
	if !json.Valid(b) {
		return nil
	}
	var v any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if d.Decode(&v) != nil {
		return nil
	}
	return v
}
func object(v any) obj             { o, _ := v.(obj); return o }
func list(v any) []any             { a, _ := v.([]any); return a }
func str(v any) string             { s, _ := v.(string); return s }
func field(m obj, k string) string { return strings.TrimSpace(str(m[k])) }
func at(m obj, path ...string) any {
	var v any = m
	for _, key := range path {
		v = object(v)[key]
	}
	return v
}
func number(v any, fallback int) int {
	if n, e := strconv.Atoi(fmt.Sprint(v)); e == nil {
		return n
	}
	return fallback
}
func boolean(v any) bool                 { b, _ := v.(bool); return b }
func oneOf(s string, set ...string) bool { return slices.Contains(set, s) }
func choose(s, def string) string {
	if s != "" {
		return s
	}
	return def
}
func stringsOf(v any) []string {
	var out []string
	for _, x := range list(v) {
		s := str(x)
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}
func clip(s string, n int) string {
	v := []rune(s)
	if len(v) > n {
		return string(v[:n]) + "…"
	}
	return s
}

var guid = regexp.MustCompile(`(?i)^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$`)
var segment = regexp.MustCompile(`^[\p{L}\p{N}._~()!,:@$'*+;= -]{1,260}$`)
var errConfig = worker.PublicError("Check the Azure credentials, tenant, subscriptions and log sources.")
var errAccess = worker.PublicError("The Azure target is outside this connection or policy.")
var errTarget = worker.PublicError("Azure did not confirm the requested resource and its standard service endpoint.")
var errAuth = worker.PublicError("Test the Azure connection and verify the tenant and credentials.")
var errApproval = worker.PublicError("A current approval for this exact request and target is required.")
var errAPI = worker.PublicError("The Azure service could not complete the request.")
var errInput = worker.PublicError("Check the Azure operation, arguments and resource ID.")
var errLimit = worker.PublicError("The request exceeds the endpoint limit.")
var errCursor = worker.PublicError("This continuation cursor has expired or belongs to another request.")

type environment struct{ storage, bus, vault, config string }

var envs = map[string]environment{
	"AzureCloud":        {"core.windows.net", "servicebus.windows.net", "vault.azure.net", "azconfig.io"},
	"AzureUSGovernment": {"core.usgovcloudapi.net", "servicebus.usgovcloudapi.net", "vault.usgovcloudapi.net", "azconfig.azure.us"},
	"AzureChinaCloud":   {"core.chinacloudapi.cn", "servicebus.chinacloudapi.cn", "vault.azure.cn", "azconfig.azure.cn"},
}

type settings struct {
	cfg     gpp.ConnectionConfig
	account *azureauth.Account
	environment
	tenant                       string
	subs, workspaces, components []string
}

func config(c gpp.ConnectionConfig) (settings, error) {
	m := object(decode(c.Config))
	a, err := azureauth.New(c, field(m, "cloud"), "/credentials")
	if err != nil {
		return settings{}, errConfig
	}
	s := settings{cfg: c, account: a, environment: envs[a.Cloud]}
	for _, key := range []string{"subscriptions", "logAnalyticsWorkspaces"} {
		var values []string
		for _, v := range stringsOf(m[key]) {
			id := strings.ToLower(strings.TrimSpace(v))
			if !guid.MatchString(id) {
				return s, errConfig
			}
			if !slices.Contains(values, id) {
				values = append(values, id)
			}
		}
		if key == "subscriptions" {
			s.subs = values
		} else {
			s.workspaces = values
		}
	}
	if len(s.subs) < 1 || len(s.subs) > 20 {
		return s, errConfig
	}
	for _, id := range stringsOf(m["applicationInsights"]) {
		r := parseID(id)
		if r.typ != "microsoft.insights/components" || r.name == "" || !slices.Contains(s.subs, r.sub) {
			return s, errConfig
		}
		s.components = append(s.components, id)
	}
	if len(s.components)+len(s.workspaces) > 20 {
		return s, errConfig
	}
	s.tenant = a.Tenant
	if !guid.MatchString(s.tenant) {
		s.tenant = field(object(decode(c.Metadata)), "tenant")
		if !guid.MatchString(s.tenant) {
			s.tenant = ""
		}
	}
	return s, nil
}
func (s settings) hasLogs() bool { return len(s.workspaces)+len(s.components) > 0 }
func (s settings) logs() gpp.ConnectionConfig {
	c := s.cfg
	m := object(decode(c.Config))
	m["backend"] = "azure-monitor"
	m["workspaces"] = s.workspaces
	c.Type = "azure-monitor"
	c.Config = raw(m)
	return c
}

type resource struct {
	path, sub, group, typ, name string
	parts, ns                   []string
}

func parseID(id string) resource {
	if len(id) > 2048 || !strings.HasPrefix(id, "/") {
		return resource{}
	}
	parts := strings.Split(id[1:], "/")
	if len(parts) < 2 || !strings.EqualFold(parts[0], "subscriptions") || !guid.MatchString(parts[1]) {
		return resource{}
	}
	for _, v := range parts {
		if !segment.MatchString(v) || v == "." || v == ".." || strings.TrimSpace(v) != v {
			return resource{}
		}
	}
	r := resource{path: id, sub: strings.ToLower(parts[1]), parts: parts}
	i := 2
	if len(parts) > 3 && strings.EqualFold(parts[i], "resourceGroups") {
		r.group = parts[3]
		i += 2
	}
	for ; i+1 < len(parts); i++ {
		if !strings.EqualFold(parts[i], "providers") {
			continue
		}
		ns := strings.ToLower(parts[i+1])
		r.ns = append(r.ns, ns)
		if r.typ == "" && i+2 < len(parts) {
			r.typ = ns + "/" + strings.ToLower(parts[i+2])
			if i+3 < len(parts) {
				r.name = parts[i+3]
			}
		}
		i++
	}
	return r
}

type policy struct {
	AllowedServices, Regions, Resources []string
	MaxRangeDays, MaxPoints, MaxItems   int
}

func cloudPolicy(cfg gpp.ConnectionConfig, view gpp.PolicyView) policy {
	p := policy{MaxRangeDays: 14, MaxPoints: 2000, MaxItems: 100}
	if cfg.Env == gpp.EnvProd {
		p.MaxRangeDays, p.MaxPoints, p.MaxItems = 7, 1000, 50
	}
	if len(view.Section) > 0 && json.Unmarshal(view.Section, &p) != nil {
		p.AllowedServices = []string{"\x00none"}
	}
	p.MaxRangeDays = max(1, min(455, p.MaxRangeDays))
	p.MaxPoints = max(10, min(100000, p.MaxPoints))
	p.MaxItems = max(1, min(100, p.MaxItems))
	return p
}
func (p policy) restricted() bool { return len(p.AllowedServices)+len(p.Regions)+len(p.Resources) > 0 }
func service(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if strings.HasPrefix(name, "microsoft.") {
		name = strings.TrimPrefix(name, "microsoft.")
	} else {
		name = strings.ReplaceAll(name, ".", "-")
	}
	for _, set := range []string{"containerservice aks kubernetes", "web appservice functions", "documentdb cosmosdb cosmos", "dbforpostgresql postgresql postgres", "dbformysql mysql", "insights monitor", "operationalinsights loganalytics", "app containerapps", "containerregistry acr", "cache redis", "cognitiveservices openai aiservices", "keyvault kv", "authorization rbac", "resources resourcegroups"} {
		aliases := strings.Fields(set)
		if slices.Contains(aliases, name) {
			return aliases[0]
		}
	}
	return name
}
func (p policy) serviceRule(name string) string {
	id := service(name)
	sensitive := oneOf(id, "keyvault", "authorization")
	if len(p.AllowedServices) == 0 {
		if sensitive {
			return "sensitive_service"
		}
		return ""
	}
	if sensitive && slices.Contains(p.AllowedServices, "\x00within-default") {
		return "service_not_allowed"
	}
	for _, s := range p.AllowedServices {
		if service(s) == id {
			return ""
		}
	}
	return "service_not_allowed"
}
func matches(mask, text string) bool {
	if strings.HasPrefix(mask, "\x00") || mask == "" {
		return false
	}
	expr := strings.NewReplacer(`\*`, ".*", `\?`, ".").Replace(regexp.QuoteMeta(strings.ToLower(mask)))
	ok, _ := regexp.MatchString("^"+expr+"$", strings.ToLower(text))
	return ok
}
func (p policy) region(location string) bool {
	if len(p.Regions) == 0 {
		return true
	}
	if location == "" {
		return false
	}
	for _, m := range p.Regions {
		region, pattern := strings.ReplaceAll(location, " ", ""), strings.ReplaceAll(m, " ", "")
		if strings.HasPrefix(pattern, "\x00") {
			continue
		}
		if strings.EqualFold(pattern, region) || strings.Contains(pattern, "*") && matches(pattern, region) {
			return true
		}
	}
	return false
}
func (p policy) check(r resource) string {
	if r.sub == "" {
		return "azure_path"
	}
	names := r.ns
	if len(names) == 0 {
		names = []string{"resources"}
	}
	for _, ns := range names {
		if rule := p.serviceRule(ns); rule != "" {
			return rule
		}
	}
	if len(p.Resources) == 0 {
		return ""
	}
	prefix := ""
	for _, part := range r.parts {
		prefix += "/" + part
		for _, mask := range p.Resources {
			if matches(mask, prefix) {
				return ""
			}
		}
	}
	return "resource_not_allowed"
}

var sensitive = regexp.MustCompile(`(?i)(password|passwd|pwd|secret|token|private_?key|client_?key|credential|connection_?string|sas|account_?key|access_?key|shared_?key|primary_?key|secondary_?key|master_?key|admin_?key|api_?key|auth(orization)?_?key|custom_?data|user_?data|pfx|^authorization$)`)
var metadata = regexp.MustCompile(`(?i)(count|ttl|seconds|enabled|type|policy|version|expir\w*|time|duration|rotation\w*|name|names|id|ids|ref|source|lifetime|state|status|mode|kind|profile|settings|configuration|length|format|scope|audience|issuer|thumbprint|keyvaulturl|uri|url|endpoint|identity)$`)
var secretText = regexp.MustCompile(`(?i)(?:^|;)\s*(?:AccountKey|SharedAccessKey|SharedAccessSignature|Password|Pwd)\s*=|[?&]sig=|-----BEGIN [A-Z ]*PRIVATE KEY-----`)

const masked = "‹masked›"

func isSecret(k string) bool { return sensitive.MatchString(k) && !metadata.MatchString(k) }
func redact(value any, key string) int {
	n := 0
	switch x := value.(type) {
	case obj:
		for k, v := range x {
			lower := strings.ToLower(k)
			if text, ok := v.(string); ok && (isSecret(k) || secretText.MatchString(text) || oneOf(key, "appsettings", "connectionstrings", "environmentvariables", "env", "envvars") || oneOf(lower, "value", "key", "key1", "key2") && (isSecret(key) || oneOf(key, "keys", "settings", "secrets"))) {
				x[k] = masked
				n++
				continue
			}
			n += redact(v, lower)
		}
	case []any:
		for i, v := range x {
			if secretText.MatchString(str(v)) {
				x[i] = masked
				n++
			} else {
				n += redact(v, key)
			}
		}
	}
	return n
}
