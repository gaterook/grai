// Package azure implements Azure Resource Manager, Resource Graph, Monitor
// and the resource-specific data APIs for standalone Go workers.
package azure

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/azureauth"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

type obj = map[string]any

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

// decode returns nil for a body that is not JSON and for one that the JSON
// budget refuses.
func decode(b []byte) any { v, _ := decodeJSON(b); return v }

var errNotJSON = errors.New("not JSON")

// decodeJSON is decode that says why it returned nothing: errNotJSON, or the
// budget's refusal. Files saved by Windows tools may start with a UTF-8 byte
// order mark, which the decoder rejects.
//
// Only a valid document is priced. A body that is not JSON, such as a log
// whose entries open with a bracketed time or a file of one JSON document per
// line, builds no values, and a caller may show it as text however many
// brackets it holds. encoding/json also calls a document invalid when it
// nests deeper than 10000 levels: such a body is refused as nesting too
// deeply, as the budget refuses any document nested deeper than its limit.
func decodeJSON(b []byte) (any, error) {
	b = bytes.TrimPrefix(b, []byte("\ufeff"))
	if !json.Valid(b) {
		if nestsTooDeep(b) {
			return nil, jsonbudget.ErrTooDeep
		}
		return nil, errNotJSON
	}
	if e := jsonbudget.Check(b); e != nil {
		return nil, e
	}
	var v any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if d.Decode(&v) != nil {
		return nil, errNotJSON
	}
	return v, nil
}

// jsonDepth is the deepest nesting encoding/json reads.
const jsonDepth = 10000

// nestsTooDeep reports whether b, which is not valid JSON, starts as JSON that
// nests jsonDepth levels deep. Outside strings, the brackets of valid JSON
// close in the order they opened, so counting them finds where its nesting
// reaches jsonDepth. The text up to there is valid JSON only if closing the
// open brackets there makes a valid document, at the deepest nesting
// encoding/json reads.
func nestsTooDeep(b []byte) bool {
	var closers []byte
	for i := 0; i < len(b); i++ {
		switch c := b[i]; c {
		case '"':
			for i++; i < len(b) && b[i] != '"'; i++ {
				if b[i] == '\\' {
					i++
				}
			}
		case '[', '{':
			// ']' and '}' follow '[' and '{' by two.
			if closers = append(closers, c+2); len(closers) == jsonDepth {
				doc := make([]byte, 0, i+1+len(closers))
				doc = append(doc, b[:i+1]...)
				for j := len(closers) - 1; j >= 0; j-- {
					doc = append(doc, closers[j])
				}
				return json.Valid(doc)
			}
		case ']', '}':
			if len(closers) == 0 || closers[len(closers)-1] != c {
				return false
			}
			closers = closers[:len(closers)-1]
		}
	}
	return false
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

// clip keeps the first n runes of s and marks that it cut the rest. It reads
// no further than those runes, so a long string costs no more than a short
// one. An invalid byte counts as one rune and becomes U+FFFD in a cut string.
func clip(s string, n int) string {
	i := 0
	for range n {
		if i >= len(s) {
			return s
		}
		_, w := utf8.DecodeRuneInString(s[i:])
		i += w
	}
	if i >= len(s) {
		return s
	}
	if utf8.ValidString(s[:i]) {
		return s[:i] + "…"
	}
	return string([]rune(s[:i])) + "…"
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
var errUnknown = worker.PublicError("The change was sent, but its answer holds too many values to read. The outcome is unknown. Check the resource before retrying.")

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

// fold lowers a path segment the way a case-insensitive comparison that
// upper-cases first sees it: strings.ToLower keeps the long s (ſ) and the
// dotless i (ı), which upper-case to S and I. Paths sent to Azure keep their
// letters.
func fold(s string) string { return strings.ToLower(strings.ToUpper(s)) }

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
		if fold(parts[i]) != "providers" {
			continue
		}
		ns := fold(parts[i+1])
		r.ns = append(r.ns, ns)
		if r.typ == "" && i+2 < len(parts) {
			r.typ = ns + "/" + fold(parts[i+2])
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
	name = fold(strings.TrimSpace(name))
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

var sensitive = regexp.MustCompile(`(?i)(password|passwd|passphrase|pwd|secret|token|private[._-]?key|client[._-]?key|credential|connection[._-]?string|sas|account[._-]?key|access[._-]?key|shared[._-]?key|primary[._-]?key|secondary[._-]?key|master[._-]?key|admin[._-]?key|api[._-]?key|auth(orization)?[._-]?key|storage[._-]?key|system[._-]?key|(validation|decryption|encryption|integrity|subscription|functions?|certificate|signing)[._-]?key|send[._-]?key[._-]?value|value[._-]?in[._-]?(current|target)[._-]?slot|psk|^bsl$|custom[._-]?data|user[._-]?data|pfx|^authorization$|^proxy-authorization$|^(set-)?cookie$)`)

// metadata ends names that describe a secret rather than hold it: Key Vault
// references (passwordSecretIdentifier), key algorithms and key file paths
// stay visible.
var metadata = regexp.MustCompile(`(?i)(count|ttl|seconds|enabled|type|policy|version|expir\w*|time|duration|rotation\w*|name|names|id|ids|ref|source|lifetime|state|status|mode|kind|profile|settings|configuration|length|format|scope|audience|issuer|thumbprint|keyvaulturl|uri|url|endpoint|identity|identifier|algorithm|path|file)$`)

// secretText marks a string that is a secret as a whole: a connection string
// with a key or password, or a private key.
var secretText = regexp.MustCompile(`(?i)(?:^|;)\s*(?:AccountKey|SharedAccessKey|SharedAccessSignature|Password|Pwd)\s*=|-----BEGIN [A-Z ]*PRIVATE KEY-----`)

// querySecret finds a query parameter whose value is a secret: a SAS
// signature, a Functions key (code), a token or an API key. Only the value is
// replaced, so the rest of the URL stays readable. XML escapes & as &amp;.
var querySecret = regexp.MustCompile(`(?i)((?:\?|&(?:amp;)?)(?:sig|code|token|access_token|subscription-key|api[-_]?key|client_secret)=)[^&#\s"'<>]+`)

const masked = "‹masked›"

func isSecret(k string) bool { return sensitive.MatchString(k) && !metadata.MatchString(k) }

// secretParam reports a header or query parameter whose value is a secret: a
// secret name (API Management subscription keys included), a Functions key
// (code) or a SAS signature (sig).
func secretParam(name string) bool {
	return isSecret(name) || oneOf(strings.ToLower(name), "code", "sig")
}

// envContainer names objects whose values are settings that may hold
// secrets. App Service process details call theirs environment_variables.
func envContainer(key string) bool {
	return oneOf(strings.ReplaceAll(key, "_", ""), "appsettings", "connectionstrings", "environmentvariables", "env", "envvars")
}

// declaredSecret reports whether an object says its value is secret: by a
// flag, as API Management named values ("secret": true), Container Registry
// task arguments and Event Grid delivery attributes ("isSecret": true) do; by
// a secure type, as template and workflow parameters ("type": "secureString")
// do; or by a secret name beside the value, as web test headers ({"key":
// "Authorization", "value": ...}), Batch environment settings ({"name":
// "DB_PASSWORD", "value": ...}) and Front Door or Application Gateway header
// actions ({"headerName": "X-Origin-Secret", "headerValue": ...}) do.
func declaredSecret(o obj) bool {
	for k, v := range o {
		switch strings.ToLower(k) {
		case "secret", "issecret", "isencrypted", "sensitive", "issensitive":
			if boolean(v) || strings.EqualFold(str(v), "true") {
				return true
			}
		case "type":
			if oneOf(strings.ToLower(str(v)), "securestring", "secureobject") {
				return true
			}
		case "name", "key", "headername":
			if isSecret(str(v)) {
				return true
			}
		}
	}
	return false
}

// maskLeaves masks every string under value and returns how many it masked.
func maskLeaves(value any) int {
	n := 0
	switch x := value.(type) {
	case obj:
		for k, v := range x {
			if _, ok := v.(string); ok {
				x[k] = masked
				n++
			} else {
				n += maskLeaves(v)
			}
		}
	case []any:
		for i, v := range x {
			if _, ok := v.(string); ok {
				x[i] = masked
				n++
			} else {
				n += maskLeaves(v)
			}
		}
	}
	return n
}

// maskWatch records whether masking for a call stopped when the call ended,
// so that the call can tell an answer masked in full from one whose unread
// rest was masked (see execute).
type maskWatch struct{ stopped atomic.Bool }

type maskWatchKey struct{}

// watchMasking returns ctx carrying a fresh maskWatch.
func watchMasking(ctx context.Context) context.Context {
	return context.WithValue(ctx, maskWatchKey{}, &maskWatch{})
}

// noteMaskingStopped records, in the maskWatch that ctx carries, that masking
// stopped when the call ended and masked what it had not read.
func noteMaskingStopped(ctx context.Context) {
	if w, ok := ctx.Value(maskWatchKey{}).(*maskWatch); ok {
		w.stopped.Store(true)
	}
}

// maskingStopped reports whether masking for the call of ctx stopped early.
func maskingStopped(ctx context.Context) bool {
	w, ok := ctx.Value(maskWatchKey{}).(*maskWatch)
	return ok && w.stopped.Load()
}

// maskText masks the secrets a string carries and returns how many: the whole
// string when it holds a connection string key or a private key, otherwise
// the values of secret policy elements (see maskPolicy) and query parameters.
// clipped says that the string was cut short. When ctx ends, what the scan
// of the policy elements has not read is masked, and the stop is noted (see
// maskingStopped).
func maskText(ctx context.Context, text string, clipped bool) (string, int) {
	if secretText.MatchString(text) {
		return masked, 1
	}
	text, n := maskPolicy(ctx, text, clipped)
	if found := len(querySecret.FindAllStringIndex(text, -1)); found > 0 {
		text = querySecret.ReplaceAllString(text, "${1}"+masked)
		n += found
	}
	return text, n
}

func redact(ctx context.Context, value any, key string) int {
	return redactIn(ctx, value, key, false)
}

// redactBody masks an ARM answer. A string answer from a secret path is
// masked whole. clipped says that a string answer was cut short.
func redactBody(ctx context.Context, body any, secretPath, clipped bool) (any, int) {
	text, ok := body.(string)
	if !ok {
		return body, redactIn(ctx, body, "", secretPath)
	}
	if secretPath && text != "" && text != masked {
		return masked, 1
	}
	return maskText(ctx, text, clipped)
}

// redactIn masks secrets in place and returns how many it masked. key is the
// lower-case name of the field that holds value. On a secret path (see
// secretWord) every value, defaultValue, key, key1 and key2 string is a
// secret.
func redactIn(ctx context.Context, value any, key string, secretPath bool) int {
	n := 0
	switch x := value.(type) {
	case obj:
		n = redactObject(ctx, x, key, secretPath, declaredSecret(x))
	case []any:
		for i, v := range x {
			if text, ok := v.(string); ok {
				var m int
				x[i], m = maskText(ctx, text, false)
				n += m
			} else if item := object(v); item != nil && envContainer(key) {
				// An env list names each variable beside its value: the names
				// stay visible and the values count as declared secrets.
				n += redactObject(ctx, item, "", secretPath, true)
			} else {
				n += redactIn(ctx, v, key, secretPath)
			}
		}
	}
	return n
}

// redactObject masks the fields of o. declared says that o marks its own
// value as secret (see declaredSecret).
func redactObject(ctx context.Context, o obj, key string, secretPath, declared bool) int {
	n := 0
	for k, v := range o {
		lower := strings.ToLower(k)
		text, isText := v.(string)
		switch {
		case key == "credentials" && oneOf(lower, "header", "query"):
			// API Management backend credentials map header and query names
			// to the values sent to the backend.
			n += maskLeaves(v)
		case declared && oneOf(lower, "value", "defaultvalue", "headervalue", "securevalue") && v != nil && v != masked:
			o[k] = masked
			n++
		case !isText:
			n += redactIn(ctx, v, lower, secretPath)
		case isSecret(k) || envContainer(key) || key == "queries" && secretParam(k) || key == "authorization" && lower == "parameter" ||
			oneOf(lower, "value", "defaultvalue", "key", "key1", "key2") && (secretPath || isSecret(key) || oneOf(key, "keys", "settings", "secrets", "authentication")):
			o[k] = masked
			n++
		default:
			var m int
			o[k], m = maskText(ctx, text, false)
			n += m
		}
	}
	return n
}
