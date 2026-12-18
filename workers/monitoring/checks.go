package monitoring

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

const buildPath = "/api/v1/status/buildinfo"

func probe(q string) string {
	return "/api/v1/query?query=" + formEncode(q) + "&time=" + formEncode(iso(time.Now())) + "&limit=11"
}
func serverName(data obj) string {
	name := str(data["application"])
	if name == "" {
		name = "Prometheus"
	}
	if version := str(data["version"]); version != "" {
		name += " " + version
	}
	return cell(name, 80)
}
func (c client) get(ctx context.Context, path string, evaluates bool) (reply, error) {
	a, e := c.fetch(ctx, "GET", path, nil, evaluates)
	if e == nil && !a.ok() {
		e = a.failure()
	}
	return a, e
}

func (c client) probeData(ctx context.Context, q string) ([]any, error) {
	a, err := c.get(ctx, probe(q), true)
	if err != nil {
		return nil, err
	}
	doc, e := readJSON(a, 11, true)
	if e != nil {
		return nil, e
	}
	m := object(doc.root)
	if m["status"] != "success" {
		return nil, errors.New("The server's answer isn't Prometheus JSON. Check the server URL.")
	}
	return array(object(m["data"])["result"]), nil
}
func failed(code string, err error, checks []gpp.TestCheck) gpp.TestResult {
	return gpp.TestResult{Error: &gpp.TestError{Code: code, Message: err.Error()}, Checks: checks}
}
func testProm(ctx context.Context, session worker.Session, x gpp.TestParams) gpp.TestResult {
	s, err := readSettings(x.Connection, false)
	if err != nil {
		return failed("prometheus.settings", err, nil)
	}
	c := client{s, session}
	var out gpp.TestResult
	start := time.Now()
	a, err := c.get(ctx, buildPath, false)
	server := "Prometheus-compatible server"
	detail := "Version not reported (404)"
	if a.status == 404 {
		err = nil
	} else if err == nil {
		var doc document
		doc, err = readJSON(a, 50, false)
		if err == nil {
			server = serverName(object(object(doc.root)["data"]))
			detail = server
		}
	}
	if err != nil {
		detail = err.Error()
	}
	out.Checks = append(out.Checks, gpp.TestCheck{Name: "server", OK: err == nil, Ms: time.Since(start).Milliseconds(), Detail: detail})
	if err != nil {
		return failed("prometheus.refused", err, out.Checks)
	}
	start = time.Now()
	rows, err := c.probeData(ctx, "vector(1)")
	out.LatencyMs = time.Since(start).Milliseconds()
	detail = fmt.Sprintf("PromQL evaluates: vector(1) gave %d series", len(rows))
	if err != nil {
		detail = err.Error()
	}
	out.Checks = append(out.Checks, gpp.TestCheck{Name: "query", OK: err == nil, Ms: out.LatencyMs, Detail: detail})
	if err != nil {
		return failed("prometheus.refused", err, out.Checks)
	}
	start = time.Now()
	rows, err = c.probeData(ctx, "count(up)")
	switch {
	case err != nil:
		detail = err.Error()
	case len(rows) == 0:
		detail = "No up series"
		out.Hints = append(out.Hints, gpp.TestHint{Severity: "INFO", Code: "prometheus.no-up", Text: "The server has no up series. Check the scrape targets and tenant."})
	default:
		count := "Some"
		if a := array(object(rows[0])["value"]); len(a) > 1 {
			count = cell(a[1], 64)
		}
		detail = count + " up series (scrape targets)"
	}
	out.Checks = append(out.Checks, gpp.TestCheck{Name: "targets", OK: err == nil, Ms: time.Since(start).Milliseconds(), Detail: detail})
	if s.auth == "none" && !s.local {
		severity := "WARNING"
		if x.Connection.Env == gpp.EnvDev {
			severity = "INFO"
		}
		out.Hints = append(out.Hints, gpp.TestHint{Severity: severity, Code: "prometheus.no-auth", Field: "/auth/mode", Text: s.host + " answers without credentials. Outside dev, require a read-only account or token."})
	}
	out.Hints = append(out.Hints, gpp.TestHint{Severity: "INFO", Code: "prometheus.read-api", Text: "GateRook calls only the read API. It never calls admin, write or lifecycle endpoints."}, gpp.TestHint{Severity: "INFO", Code: "prometheus.metric-scope", Text: "Agents can query every metric these credentials read. Scope access on the server with a tenant or token."})
	out.OK = true
	out.ServerVersion = server
	out.Identity = s.identity()
	out.Permissions = &gpp.TestPermissions{Level: "READ", Read: "PromQL queries, series, labels, metadata, targets, rules and alerts", Write: "None through GateRook: it calls no write, admin or lifecycle endpoint"}
	out.MetadataUpdate = encode(obj{"serverVersion": server})
	return out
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
func healthProm(ctx context.Context, session worker.Session, x gpp.TestParams) gpp.HealthResult {
	start := time.Now()
	s, e := readSettings(x.Connection, false)
	if e != nil {
		return health(start, e)
	}
	c := client{s, session}
	a, e := c.get(ctx, buildPath, false)
	if a.status == 404 {
		start = time.Now()
		_, e = c.get(ctx, probe("vector(1)"), true)
	}
	return health(start, e)
}

func describeProm(_ context.Context, _ worker.Session, x gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
	out := obj{"language": "PromQL", "reads": "prometheus_query at one time, prometheus_query_range over start, end and step; find series, label names and values first with prometheus_series, prometheus_labels and prometheus_label_values", "times": "ISO 8601 with an offset or relative (-1h, now); answers give ISO 8601 in UTC and values as the server wrote them", "metrics": "Every metric the credentials read: GateRook keeps no per-metric list"}
	if s, e := readSettings(x.Connection, false); e != nil {
		out["settings"] = e.Error()
	} else {
		out["server"] = s.target
		if s.tenant != "" {
			out["tenant"] = s.tenant
		}
		out["seriesPerAnswer"] = s.maxRows
		out["pointsPerSeries"] = s.maxPoints
	}
	if strings.TrimSpace(x.Object) != "" {
		metric := cell(x.Object, 256)
		out["metric"] = metric
		out["next"] = "Call prometheus_metadata with metric " + metric + ", or prometheus_series with match " + metric + "."
	}
	return gpp.DescribeConnectionResult{Value: encode(out)}, nil
}
func localSuggestion(ctx context.Context, x gpp.SuggestParams, port int, name string) gpp.Suggestions {
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	cfg := decode(x.Connection.Config)
	if text(cfg, "url") != "" || text(object(cfg["sshTunnel"]), "host") != "" || slices.Contains(x.Egress.CorePorts, port) {
		return out
	}
	// Only the fixed loopback port, without sending a request or credentials.
	d := net.Dialer{Timeout: 150 * time.Millisecond}
	conn, err := d.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err == nil {
		conn.Close()
		out.Fields["/url"] = gpp.SuggestedField{Complete: true, Source: "this computer", Options: []gpp.SuggestedOption{{Value: fmt.Sprintf("http://localhost:%d", port), Detail: fmt.Sprintf("A %s server answers on port %d", name, port)}}}
	}
	return out
}
func authSuggestion(out *gpp.Suggestions, s settings, a reply, err error) gpp.Suggestions {
	if a.status == 401 && s.auth == "none" && !strings.Contains(strings.ToLower(string(a.body)), "no org id") {
		for _, mode := range []string{"basic", "bearer"} {
			if strings.HasPrefix(a.scheme, mode) {
				out.Fields["/auth/mode"] = gpp.SuggestedField{Complete: true, Source: "the server", Value: mode, Options: []gpp.SuggestedOption{{Value: mode}}}
				out.Notes = []string{"The server requires " + mode + " authentication. Enter it under Credentials."}
				return *out
			}
		}
	}
	out.Notes = []string{err.Error()}
	return *out
}
func suggestProm(ctx context.Context, session worker.Session, x gpp.SuggestParams) gpp.Suggestions {
	out := localSuggestion(ctx, x, 9090, "Prometheus")
	if x.Scope != gpp.SuggestScopeService {
		return out
	}
	s, e := readSettings(x.Connection, false)
	if e != nil {
		out.Notes = []string{e.Error()}
		return out
	}
	c := client{s, session}
	a, e := c.get(ctx, buildPath, false)
	if a.status == 404 && !strings.Contains(s.target, "/") {
		for _, prefix := range []string{"/prometheus", "/api/prom", "/select/0/prometheus"} {
			alt, err := c.get(ctx, prefix+buildPath, false)
			if err != nil {
				continue
			}
			doc, err := readJSON(alt, 50, false)
			m := object(doc.root)
			if err == nil && m["status"] == "success" {
				name := serverName(object(m["data"]))
				out.Fields["/url"] = gpp.SuggestedField{Complete: true, Source: "the server", Options: []gpp.SuggestedOption{{Value: s.base + prefix, Label: name}}}
				out.Notes = []string{name + " answers under " + prefix + ". Use " + s.base + prefix + "."}
				return out
			}
		}
	}
	if e != nil {
		return authSuggestion(&out, s, a, e)
	}
	doc, e := readJSON(a, 50, false)
	if e != nil {
		out.Notes = []string{e.Error()}
		return out
	}
	server := serverName(object(object(doc.root)["data"]))
	if _, e = c.get(ctx, probe("vector(1)"), true); e != nil {
		out.Notes = []string{e.Error()}
		return out
	}
	prefix := "Connected to "
	if s.auth != "none" {
		prefix = "Signed in to "
	}
	out.Notes = []string{prefix + server + " at " + s.target + ": PromQL answers."}
	return out
}
