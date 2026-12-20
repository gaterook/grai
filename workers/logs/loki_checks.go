package logs

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func supports(service string, tools []string) func(gpp.SupportsToolParams) gpp.SupportsToolResult {
	return func(x gpp.SupportsToolParams) gpp.SupportsToolResult {
		out := gpp.SupportsToolResult{Supported: []string{}}
		m := object(decode(x.Connection.Config))
		if x.Connection.Type != service || m == nil || m["backend"] != nil && m["backend"] != service || service != "loki" && m["apiAccess"] != nil && m["apiAccess"] != "full" {
			return out
		}
		for _, name := range x.Tools {
			if slices.Contains(tools, name) {
				out.Supported = append(out.Supported, name)
			}
		}
		return out
	}
}
func health(start time.Time, err error) gpp.HealthResult {
	if err != nil {
		return gpp.HealthResult{State: "UNREACHABLE", Message: err.Error()}
	}
	ms := time.Since(start).Milliseconds()
	state := "HEALTHY"
	if ms > 1000 {
		state = "DEGRADED"
	}
	return gpp.HealthResult{State: state, LatencyMs: ms}
}
func healthLoki(ctx context.Context, s worker.Session, x gpp.TestParams) gpp.HealthResult {
	start := time.Now()
	cfg, e := settings("loki", x.Connection)
	if e != nil {
		return health(start, e)
	}
	r, e := (client{cfg, s}).request(ctx, "GET", "/ready", "", nil)
	if e == nil && !r.ok() {
		e = worker.PublicError("Loki is not ready.")
	}
	return health(start, e)
}
func testFailure(out gpp.TestResult, code string, e error) gpp.TestResult {
	out.Error = &gpp.TestError{Code: code, Message: e.Error()}
	out.OK = false
	return out
}
func addCheck(out *gpp.TestResult, start time.Time, name, detail string, e error) {
	if e != nil {
		detail = e.Error()
	}
	out.Checks = append(out.Checks, gpp.TestCheck{Name: name, Detail: detail, OK: e == nil, Ms: time.Since(start).Milliseconds()})
}
func transportHints(out *gpp.TestResult, c config) {
	severity := "INFO"
	if c.cfg.Env == gpp.EnvProd {
		severity = "WARNING"
	}
	if c.auth == "none" {
		out.Hints = append(out.Hints, gpp.TestHint{Severity: severity, Field: "/auth/mode", Code: "logs.no-auth", Text: "The server accepts requests without credentials. Restrict access to the service."})
	}
	if strings.HasPrefix(c.base, "http://") {
		out.Hints = append(out.Hints, gpp.TestHint{Severity: severity, Field: "/url", Code: "logs.plain-http", Text: "The connection uses plain HTTP. Prefer HTTPS outside your computer."})
	}
}
func testLoki(ctx context.Context, s worker.Session, x gpp.TestParams) gpp.TestResult {
	var out gpp.TestResult
	cfg, e := settings("loki", x.Connection)
	if e != nil {
		return testFailure(out, "config", e)
	}
	c := client{cfg, s}
	start := time.Now()
	r, e := c.request(ctx, "GET", "/ready", "", nil)
	if e == nil && !r.ok() {
		e = worker.PublicError("Loki is not ready.")
	}
	addCheck(&out, start, "ready", "ready", e)
	if e != nil {
		return testFailure(out, "logs.unreachable", e)
	}
	start = time.Now()
	r, e = c.request(ctx, "GET", lokiBase+"status/buildinfo", "", nil)
	version := "unknown"
	if r.ok() {
		if v := field(object(decode(r.body)), "version"); v != "" {
			version = cut(clean(v), 128)
		}
	}
	addCheck(&out, start, "version", "Loki "+version, e)
	if e != nil {
		return testFailure(out, "logs.unreachable", e)
	}
	start = time.Now()
	labels, e := c.get(ctx, lokiBase+"labels?since=1h")
	n := len(array(labels["data"]))
	out.LatencyMs = time.Since(start).Milliseconds()
	addCheck(&out, start, "read", fmt.Sprintf("%d labels in the last hour", n), e)
	if e != nil {
		return testFailure(out, "logs.refused", e)
	}
	if n == 0 {
		out.Hints = append(out.Hints, gpp.TestHint{Severity: "INFO", Code: "logs.empty", Text: "No logs in the last hour. Check the tenant and log shippers."})
	}
	start = time.Now()
	r, e = c.request(ctx, "POST", lokiBase+"push", "application/json", []byte(`{"streams":[]}`))
	level, write := "UNKNOWN", "Unknown"
	switch r.status {
	case 401, 403:
		level, write = "READ", "None"
	case 204, 400, 422:
		level, write = "WRITE", "Can push logs"
		severity := "INFO"
		if cfg.cfg.Env == gpp.EnvProd {
			severity = "WARNING"
		}
		out.Hints = append(out.Hints, gpp.TestHint{Severity: severity, Field: "/auth/secret", Code: "logs.can-write", Text: "This token can push logs. Use a read-only token for production."})
	}
	addCheck(&out, start, "write probe", write, e)
	if e != nil {
		return testFailure(out, "logs.unreachable", e)
	}
	transportHints(&out, cfg)
	out.OK = true
	out.Identity = "no tenant"
	if cfg.tenant != "" {
		out.Identity = "tenant " + cfg.tenant
	}
	out.ServerVersion = "Loki " + version
	out.MetadataUpdate = raw(obj{"serverVersion": out.ServerVersion})
	out.Permissions = &gpp.TestPermissions{Level: level, Read: "Reads its tenant's logs", Write: write}
	return out
}

// maxListed caps the label names a description lists. An answer within the JSON
// budget can hold millions of names, and a description is returned whole.
const maxListed = 10000

// lokiStrings keeps the first n strings of a Loki list and reports whether the
// list holds more. Loki lists label names and values as strings; other values
// are left out.
func lokiStrings(list []any, n int) ([]string, bool) {
	out := []string{}
	for _, v := range list {
		if s, ok := v.(string); ok {
			if len(out) == n {
				return out, true
			}
			out = append(out, s)
		}
	}
	return out, false
}

func describeLoki(ctx context.Context, s worker.Session, x gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
	cfg, e := settings("loki", x.Connection)
	if e != nil {
		return gpp.DescribeConnectionResult{}, e
	}
	key := strings.TrimSpace(x.Object)
	if key != "" && !label.MatchString(key) {
		return gpp.DescribeConnectionResult{}, worker.PublicError("Invalid Loki label name.")
	}
	path := lokiBase + "labels"
	if key != "" {
		path = lokiBase + "label/" + key + "/values"
	}
	m, e := (client{cfg, s}).get(ctx, path+"?since=1h")
	if e != nil {
		return gpp.DescribeConnectionResult{}, e
	}
	out := obj{"backend": "loki", "title": "Loki", "language": "LogQL", "example": `{app="api"} |= "ERROR"`, "tailWaitsUpToSeconds": min(8, max(0, x.Limits.ToolTimeoutMs/1000-2)), "discovery": "loki_labels lists the names a query can use; loki_label_values lists the values of one."}
	data := array(m["data"])
	if key == "" {
		labels, more := lokiStrings(data, maxListed)
		out["labels"], out["labelsSince"], out["labelsTruncated"] = labels, "1h", more
		if more {
			out["labelsNote"] = fmt.Sprintf("Loki reported more than %d labels in the last hour; only the first %d are listed.", maxListed, maxListed)
		}
	} else {
		values, more := lokiStrings(data, 100)
		out["label"], out["values"], out["valuesTruncated"] = key, values, more
	}
	return gpp.DescribeConnectionResult{Value: raw(out)}, nil
}
func localOffer(ctx context.Context, x gpp.SuggestParams, ports ...int) gpp.Suggestions {
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	m := object(decode(x.Connection.Config))
	if field(m, "url") != "" || field(object(m["sshTunnel"]), "host") != "" {
		return out
	}
	d := net.Dialer{Timeout: 150 * time.Millisecond}
	var choices []gpp.SuggestedOption
	for _, port := range ports {
		if slices.Contains(x.Egress.CorePorts, port) {
			continue
		}
		conn, e := d.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if e == nil {
			conn.Close()
			choices = append(choices, gpp.SuggestedOption{Value: fmt.Sprintf("http://localhost:%d", port), Detail: "A local server is listening."})
		}
	}
	if len(choices) > 0 {
		out.Fields["/url"] = gpp.SuggestedField{Source: "this computer", Options: choices, Complete: true}
	}
	return out
}
func offer(value, source string) gpp.SuggestedField {
	return gpp.SuggestedField{Value: value, Options: []gpp.SuggestedOption{{Value: value}}, Source: source, Complete: true}
}
func suggestLoki(ctx context.Context, s worker.Session, x gpp.SuggestParams) gpp.Suggestions {
	out := localOffer(ctx, x, 3100)
	cfg, e := settings("loki", x.Connection)
	if e != nil {
		if x.Scope == gpp.SuggestScopeService {
			out.Notes = []string{e.Error()}
		}
		return out
	}
	u, _ := url.Parse(cfg.base)
	if strings.HasSuffix(u.Hostname(), ".grafana.net") {
		out.Fields["/auth/mode"] = offer("basic", "the URL")
		out.Notes = []string{"Use the Grafana Cloud numeric user ID and a token with logs:read. Leave Tenant empty."}
	}
	if x.Scope != gpp.SuggestScopeService {
		if field(object(cfg.settings["sshTunnel"]), "host") != "" || u.Hostname() != "localhost" && !net.ParseIP(u.Hostname()).IsLoopback() {
			return out
		}
		cfg.auth = "none"
	}
	c := client{cfg, s}
	m, e := c.get(ctx, lokiBase+"labels?since=1h")
	if e != nil {
		out.Notes = append(out.Notes, e.Error())
		return out
	}
	if array(m["data"]) == nil {
		out.Notes = append(out.Notes, "The server did not return Loki labels.")
		return out
	}
	version := ""
	if x.Scope != gpp.SuggestScopeService {
		out.Fields["/auth/mode"] = offer("none", "Loki on "+cfg.host)
	} else if info, e := c.get(ctx, lokiBase+"status/buildinfo"); e == nil {
		version = " " + cut(clean(str(info["version"])), 64)
	}
	values := array(m["data"])
	names := []string{}
	for _, v := range values[:min(6, len(values))] {
		names = append(names, cut(clean(str(v)), 128))
	}
	out.Notes = append(out.Notes, fmt.Sprintf("Loki%s at %s reported %d labels in the last hour (%s).", version, cfg.host, len(values), strings.Join(names, ", ")))
	return out
}

// The shared JVM logs module advertises project discovery for all backends,
// but only the Google Cloud backend can actually enumerate projects.
func noProjects(context.Context, worker.Session, gpp.TestParams) gpp.TestResult {
	return gpp.TestResult{Error: &gpp.TestError{Code: "discovery-unavailable", Message: "This connector can't list projects."}}
}
