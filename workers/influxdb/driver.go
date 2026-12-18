// Package influxdb implements the InfluxDB 1.x, 2.x and 3 GPP tools.
package influxdb

import (
	"context"
	"fmt"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"net/url"
	"slices"
	"strings"
	"time"
)

func Drivers() map[string]worker.Driver {
	return map[string]worker.Driver{"influxdb": {Tools: tools, Classify: classify, Preview: preview, Prepare: prepare, Execute: execute, Test: test, Health: health, Suggest: suggest, Describe: describe}}
}
func result(v any) gpp.ToolResult {
	b := raw(v)
	return gpp.ToolResult{Content: []gpp.Content{gpp.TextContent(string(b))}, StructuredContent: b}
}
func classify(p gpp.ClassifyParams) gpp.Classification {
	x, e := build(p.Connection, p.Call.Tool, p.Call.Arguments, gpp.Limits{})
	if e != nil {
		id := map[error]string{configError: "config-invalid", invalid: "bad-argument", scopeError: "database-not-allowed", unsafe: "forbidden"}[e]
		return gpp.Classification{Kind: gpp.ClassificationDeny, RuleID: "influxdb." + id, Reason: e.Error()}
	}
	if x.mutate {
		facts := obj{"database": x.db}
		if x.tool == write {
			facts["points"] = x.points
			facts["measurements"] = x.measurements
		}
		return gpp.Classification{Kind: gpp.ClassificationMutation, Reason: x.tool + " changes InfluxDB.", Facts: raw(facts)}
	}
	return gpp.Classification{Kind: gpp.ClassificationRead}
}
func preview(p gpp.DescribeActionParams) gpp.ActionPreview {
	x, e := build(p.Connection, p.Call.Tool, p.Call.Arguments, gpp.Limits{})
	if e != nil {
		return gpp.ActionPreview{Kind: "JSON", Language: "json", Text: string(p.Call.Arguments), Target: p.Connection.Name}
	}
	return x.action(nil)
}
func prepare(ctx context.Context, s worker.Session, p gpp.PrepareParams) (gpp.PreparedAction, error) {
	x, e := build(p.Connection, p.Call.Tool, p.Call.Arguments, p.Limits)
	if e != nil {
		return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: e.Error()}, nil
	}
	c := client{x, ctx, s}
	target, e := c.target()
	if e != nil {
		return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: e.Error()}, nil
	}
	v := x.action(target)
	if x.tool == write && x.Version == "3" {
		if dbs, e := c.databases(); e == nil && !slices.Contains(dbs, c.db) {
			v.Warnings = append(v.Warnings, "InfluxDB 3 may create the database with this write.")
		}
	}
	return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &v}, nil
}
func execute(ctx context.Context, s worker.Session, p gpp.ExecuteParams) (gpp.ToolResult, error) {
	x, e := build(p.Connection, p.Tool, p.Arguments, p.Limits)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	c := client{x, ctx, s}
	if c.mutate {
		return c.change(p)
	}
	return c.readTool()
}
func connect(ctx context.Context, s worker.Session, c gpp.ConnectionConfig) (client, error) {
	cfg, e := settings(c)
	return client{plan: plan{config: cfg, conn: c, budget: 1 << 20}, ctx: ctx, session: s}, e
}
func (c client) ping() (string, string, error) {
	h, e := c.send(get("/ping", nil))
	if e != nil {
		return "", "", e
	}
	h.Body.Close()
	if h.StatusCode != 404 && (h.StatusCode < 200 || h.StatusCode >= 300) {
		return "", "", failure
	}
	version := strings.TrimPrefix(strings.TrimSpace(h.Header.Get("X-Influxdb-Version")), "v")
	build := strings.TrimSpace(h.Header.Get("X-Influxdb-Build"))
	fam := ""
	if len(version) > 1 && version[1] == '.' && strings.Contains("123", version[:1]) {
		fam = version[:1]
	} else if strings.EqualFold(build, "Core") || strings.EqualFold(build, "Enterprise") {
		fam = "3"
	}
	if fam != "" && fam != c.Version {
		return "", "", configError
	}
	return version, build, nil
}
func test(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.TestResult {
	start := time.Now()
	fail := func(e error) gpp.TestResult {
		return gpp.TestResult{Error: &gpp.TestError{Code: "influxdb.connection", Message: e.Error()}}
	}
	c, e := connect(ctx, s, p.Connection)
	if e != nil {
		return fail(e)
	}
	v, b, e := c.ping()
	if e != nil {
		return fail(e)
	}
	dbs, e := c.databases()
	if e != nil {
		return fail(e)
	}
	label := strings.TrimSpace("InfluxDB " + v + " " + b)
	if v == "" {
		label = "InfluxDB (version not reported)"
	}
	return gpp.TestResult{OK: true, LatencyMs: time.Since(start).Milliseconds(), ServerVersion: label, Details: raw(obj{"databases": dbs}), MetadataUpdate: raw(obj{"serverVersion": label, "version": v, "family": c.Version, "build": b})}
}
func health(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.HealthResult {
	start := time.Now()
	c, e := connect(ctx, s, p.Connection)
	if e == nil {
		path := "/health"
		if c.Version == "1" {
			path = "/ping"
		}
		_, _, e = c.read(get(path, nil), 65536)
	}
	if e != nil {
		return gpp.HealthResult{State: "UNREACHABLE", Message: e.Error()}
	}
	return gpp.HealthResult{State: "HEALTHY", LatencyMs: time.Since(start).Milliseconds()}
}
func suggest(ctx context.Context, s worker.Session, p gpp.SuggestParams) gpp.Suggestions {
	if p.Scope != gpp.SuggestScopeService {
		return gpp.Suggestions{}
	}
	c, e := connect(ctx, s, p.Connection)
	if e != nil {
		return gpp.Suggestions{}
	}
	fields := map[string]gpp.SuggestedField{}
	if dbs, e := c.databases(); e == nil {
		v := gpp.SuggestedField{Source: "InfluxDB", Complete: len(dbs) < 1000}
		for _, db := range dbs {
			v.Options = append(v.Options, gpp.SuggestedOption{Value: db})
		}
		fields["/databases"] = v
	}
	if c.Version == "2" {
		b, _, e := c.read(get("/api/v2/orgs", url.Values{"limit": {"100"}}), 1<<20)
		var m obj
		if e == nil && decode(b, &m) == nil {
			orgs := arr(m["orgs"])
			v := gpp.SuggestedField{Source: "InfluxDB", Complete: len(orgs) < 100}
			for _, o := range orgs {
				if a, ok := o.(obj); ok && name.MatchString(str(a["name"])) {
					v.Options = append(v.Options, gpp.SuggestedOption{Value: str(a["name"])})
				}
			}
			fields["/organization"] = v
		}
	}
	return gpp.Suggestions{Fields: fields}
}
func describe(_ context.Context, _ worker.Session, p gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
	s, e := settings(p.Connection)
	if e != nil {
		return gpp.DescribeConnectionResult{}, e
	}
	v := obj{"server": fmt.Sprintf("InfluxDB %s", s.Version), "databases": s.Databases, "reads": "InfluxQL", "changes": "Line protocol points to one database per influxdb_write, after approval"}
	if s.Version == "3" {
		v["reads"] = "SQL or InfluxQL"
	} else {
		v["server"] = fmt.Sprintf("InfluxDB %s.x", s.Version)
	}
	if len(s.Databases) == 0 {
		v["databases"] = "Every database the credentials may read"
	}
	if p.Object != "" {
		v["measurement"] = "Call influxdb_describe with measurement " + p.Object + "."
	}
	return gpp.DescribeConnectionResult{Value: raw(v)}, nil
}
