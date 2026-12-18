package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
)

const (
	account     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	zone        = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	record      = "cccccccccccccccccccccccccccccccc"
	ns          = "dddddddddddddddddddddddddddddddd"
	id          = "567827ce-2345-4fbd-a688-cf0198229614"
	accountPath = "/accounts/" + account
	zonePath    = "/zones/" + zone
	scriptPath  = accountPath + "/workers/scripts/app"
	pagesPath   = accountPath + "/pages/projects/site"
	kvRoot      = accountPath + "/storage/kv/namespaces"
	tunnelRoot  = accountPath + "/cfd_tunnel"
)

type fixture struct {
	t      *testing.T
	d      worker.Driver
	s      worker.Session
	cfg    gpp.ConnectionConfig
	limits gpp.Limits
	calls  int
}

func reply(status int, v any) *http.Response {
	data := raw(v)
	if b, ok := v.([]byte); ok {
		data = b
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(data))}
}
func success(v any) *http.Response { return reply(200, obj{"success": true, "result": v}) }
func body(t *testing.T, r *http.Request) obj {
	t.Helper()
	var o obj
	if json.NewDecoder(r.Body).Decode(&o) != nil {
		t.Fatalf("missing body at %s", r.URL)
	}
	return o
}
func setup(t *testing.T, do func(string, *http.Request) *http.Response) *fixture {
	f := &fixture{t: t, d: workertest.Track(Drivers())["cloudflare"], cfg: gpp.ConnectionConfig{Type: "cloudflare", ID: "id", Name: "test", Version: 1, Config: raw(obj{"accountId": account, "zones": []string{"example.com"}})}, limits: gpp.Limits{MaxRows: 100, MaxLines: 100, MaxRequestBytes: 1 << 20, MaxResponseBytes: 1 << 20, MaxCellChars: 2000}}
	f.s.Secret = func(_ context.Context, key string) (string, error) {
		if key != "/credentials/token" {
			t.Fatal(key)
		}
		return "test-token", nil
	}
	f.s.Acquire = func(_ context.Context, k string, n int) (bool, error) {
		if !(k == "cloudflare:"+account && n == 180 || k == "cloudflare:"+account+":graphql" && n == 40) {
			t.Fatalf("quota %s %d", k, n)
		}
		return true, nil
	}
	f.s.Do = func(req *http.Request) (*http.Response, error) {
		f.calls++
		if !strings.HasPrefix(req.URL.String(), base+"/") || req.Header.Get("Authorization") != "Bearer test-token" {
			t.Fatalf("unexpected destination %s", req.URL)
		}
		path := strings.TrimPrefix(req.URL.Path, "/client/v4")
		z := obj{"id": zone, "name": "example.com", "account": obj{"id": account}}
		switch path {
		case "/zones":
			return success([]obj{z, {"name": "private.example.com", "account": obj{"id": account}}}), nil
		case zonePath:
			return success(z), nil
		}
		if do == nil {
			t.Fatal("unexpected API request", req.URL)
		}
		return do(path, req), nil
	}
	return f
}
func (f *fixture) params(op string, args obj) gpp.ExecuteParams {
	if args == nil {
		args = obj{}
	}
	return gpp.ExecuteParams{Tool: "cloudflare_" + op, Arguments: raw(args), Connection: f.cfg, Limits: f.limits}
}
func (f *fixture) approval(p gpp.ExecuteParams) gpp.ExecuteParams {
	f.t.Helper()
	v, e := f.d.Prepare(f.t.Context(), f.s, gpp.PrepareParams{Connection: f.cfg, Limits: f.limits, Call: gpp.ToolCall{Tool: p.Tool, Arguments: p.Arguments}})
	if e != nil || v.Outcome != gpp.PreparedApproval || v.Preview == nil || v.Preview.Text == "" || len(v.Preview.Payload) == 0 {
		f.t.Fatalf("prepare %s: %+v %v", p.Tool, v, e)
	}
	p.Approved = true
	p.ApprovedPayload = v.Preview.Payload
	p.ApprovalID = "test"
	p.PreparedState = v.PreparedState
	return p
}
func (f *fixture) run(op string, args obj) gpp.ToolResult {
	f.t.Helper()
	p := f.params(op, args)
	cls := f.d.Classify(gpp.ClassifyParams{Connection: f.cfg, Call: gpp.ToolCall{Tool: p.Tool, Arguments: p.Arguments}, Policy: gpp.PolicyView{Limits: &f.limits}})
	if cls.Kind == gpp.ClassificationDeny {
		f.t.Fatalf("%s %v denied: %s", op, args, cls.Reason)
	}
	if cls.Kind == gpp.ClassificationMutation {
		p = f.approval(p)
	}
	result, e := f.d.Execute(f.t.Context(), f.s, p)
	if e != nil || result.IsError || !json.Valid(result.StructuredContent) {
		f.t.Fatalf("%s %v failed: %v %+v", op, args, e, result)
	}
	var out obj
	if json.Unmarshal(result.StructuredContent, &out) != nil || out == nil {
		f.t.Fatalf("%s: expected structured result", op)
	}
	if op == "queue_send" {
		if out["accepted"] != true || out["queue"] != record {
			f.t.Fatalf("unexpected queue result: %v", out)
		}
	} else {
		if out["account"] != account || out["provider"] != "cloudflare" {
			f.t.Fatalf("%s missing provider or account: %v", op, out)
		}
		switch {
		case out["items"] != nil:
			items := array(out["items"])
			if len(items) == 0 || out["count"] != float64(len(items)) {
				f.t.Fatalf("%s list: %v", op, out)
			}
		case out["item"] != nil:
			if item, ok := out["item"].(obj); !ok || len(item) == 0 {
				f.t.Fatalf("%s item: %v", op, out)
			}
		case op == "d1" && result.Table != nil:
			if len(result.Table.Rows) == 0 || out["returned"] != float64(len(result.Table.Rows)) {
				f.t.Fatalf("%s table: %v", op, out)
			}
		default:
			f.t.Fatalf("%s returned no data: %v", op, out)
		}
	}
	if strings.Contains(string(result.StructuredContent), "private-value") || strings.Contains(string(raw(result.Content)), "private-value") {
		f.t.Fatalf("%s returned unmasked value", op)
	}
	return result
}
func (f *fixture) json(op string, args obj) obj {
	f.t.Helper()
	var out obj
	if e := json.Unmarshal(f.run(op, args).StructuredContent, &out); e != nil {
		f.t.Fatal(e)
	}
	return out
}
func (f *fixture) reject(op string, args obj) {
	f.t.Helper()
	p := f.params(op, args)
	cls := f.d.Classify(gpp.ClassifyParams{Connection: f.cfg, Call: gpp.ToolCall{Tool: p.Tool, Arguments: p.Arguments}})
	if cls.Kind != gpp.ClassificationDeny {
		f.t.Fatalf("classified as %s: %s %v", cls.Kind, op, args)
	}
	if _, e := f.d.Execute(f.t.Context(), f.s, p); e == nil {
		f.t.Fatalf("accepted %s %v", op, args)
	}
}
func TestCloudflareSetup(t *testing.T) {
	f := setup(t, func(path string, r *http.Request) *http.Response {
		switch path {
		case "/user/tokens/verify":
			return reply(403, obj{})
		case accountPath + "/tokens/verify":
			return success(obj{"id": id, "status": "active"})
		case "/accounts":
			return success([]obj{{"id": account, "name": "Example"}})
		default:
			return success([]obj{})
		}
	})
	if len(f.d.Tools) != 21 || !f.d.Quota {
		t.Fatal(f.d.Tools)
	}
	p := gpp.TestParams{Connection: f.cfg, Limits: f.limits}
	test := f.d.Test(t.Context(), f.s, p)
	if !test.OK || len(test.Checks) < 8 || !strings.Contains(string(test.MetadataUpdate), "example.com") {
		t.Fatal(test)
	}
	if h := f.d.Health(t.Context(), f.s, p); h.State != "healthy" {
		t.Fatal(h)
	}
	opts := f.d.Suggest(t.Context(), f.s, gpp.SuggestParams{Connection: f.cfg, Scope: gpp.SuggestScopeService})
	if len(opts.Fields["/accountId"].Options) != 1 || len(opts.Fields["/zones"].Options) == 0 {
		t.Fatal(opts)
	}
	if _, e := f.d.Describe(t.Context(), f.s, gpp.DescribeConnectionParams{Connection: f.cfg}); e != nil {
		t.Fatal(e)
	}
	defs, e := f.d.EndpointTools(gpp.ToolsParams{Endpoint: gpp.EndpointView{Connections: []gpp.ConnectionConfig{f.cfg}}}, []gpp.ToolDefinition{{Name: "cloudflare_zones", InputSchema: raw(obj{"zone": obj{}})}})
	if e != nil || !strings.Contains(defs[0].Description, "example.com") {
		t.Fatal(defs, e)
	}
}
func TestZoneAndPlatform(t *testing.T) {
	f := setup(t, func(path string, r *http.Request) *http.Response {
		switch path {
		case zonePath + "/dnssec":
			return success(obj{"status": "active"})
		case zonePath + "/dns_records":
			if r.URL.Query().Get("name.exact") != "www.example.com" {
				t.Fatal(r.URL)
			}
			return success([]obj{{"type": "A", "name": "www.example.com"}})
		case zonePath + "/dns_records/" + record:
			return success(obj{"id": record, "name": "www.example.com"})
		case accountPath + "/queues":
			return success([]obj{{"queue_id": record, "queue_name": "queue"}})
		case accountPath + "/hyperdrive/configs":
			return success([]obj{{"id": record, "origin": "private-value"}})
		case accountPath + "/workers/durable_objects/namespaces":
			return success([]obj{{"id": ns, "name": "cache"}})
		case accountPath + "/workers/durable_objects/namespaces/" + ns + "/objects":
			return reply(200, obj{"result": []obj{{"id": "item"}}, "result_info": obj{"cursor": "next"}})
		case zonePath + "/settings/ssl":
			return success(obj{"id": "ssl", "value": "full"})
		case zonePath + "/rulesets/phases/http_request_firewall_custom/entrypoint":
			return success(obj{"phase": "http_request_firewall_custom", "rules": []obj{{"id": "a", "expression": "private-value"}}})
		case zonePath + "/logpush/jobs":
			return success([]obj{{"id": 1, "destination_conf": "https://username:password@logs.test/a?token=private-value"}})
		case accountPath + "/logpush/jobs/1":
			return success(obj{"id": 1, "destination_conf": "s3://bucket?access_key=private-value"})
		case tunnelRoot:
			return success([]obj{{"id": id, "connections": []obj{{"client_id": "x"}}}})
		case tunnelRoot + "/" + id:
			return success(obj{"id": id, "name": "app"})
		case tunnelRoot + "/" + id + "/connections":
			return success([]obj{{"id": "a"}})
		case tunnelRoot + "/" + id + "/configurations":
			return success(obj{"config": obj{"token": "private-value"}})
		default:
			t.Fatal(path)
		}
		return nil
	})
	zones := f.json("zones", nil)
	if zones["count"] != 1.0 || zones["hiddenByConnection"] != 1.0 {
		t.Fatal(zones)
	}
	f.run("zones", obj{"zone": zone})
	f.run("dns_records", obj{"zone": "example.com", "name": "www"})
	f.run("dns_records", obj{"zone": zone, "record": record})
	f.run("queues", nil)
	f.run("hyperdrive", nil)
	f.run("durable_objects", nil)
	if out := f.json("durable_objects", obj{"namespace": ns}); out["nextCursor"] != "next" {
		t.Fatal(out)
	}
	f.run("zone_security", obj{"zone": zone})
	f.run("zone_security", obj{"zone": zone, "view": "waf"})
	f.run("logpush_jobs", obj{"zone": zone})
	f.run("logpush_jobs", obj{"job": 1})
	f.run("tunnels", nil)
	f.run("tunnels", obj{"view": "tunnel", "tunnel": id})
	f.run("tunnels", obj{"view": "configuration", "tunnel": id})
}
func TestWorkersAndPages(t *testing.T) {
	f := setup(t, func(path string, r *http.Request) *http.Response {
		switch path {
		case accountPath + "/workers/scripts":
			return success([]obj{{"id": "app"}})
		case scriptPath + "/settings":
			return success(obj{"bindings": []obj{{"type": "secret_text", "text": "private-value"}, {"type": "json", "name": "DB_PASSWORD", "json": obj{"x": "private-value"}}}})
		case scriptPath + "/versions":
			return success(obj{"items": []obj{{"id": id}}})
		case scriptPath + "/versions/" + id:
			return success(obj{"id": id})
		case scriptPath + "/deployments":
			return success(obj{"deployments": []obj{{"id": id}}})
		case zonePath + "/workers/routes":
			return success([]obj{{"script": "app"}, {"script": "other"}})
		case accountPath + "/workers/domains":
			return success([]obj{{"zone_name": "example.com"}, {"zone_name": "other.com"}})
		case accountPath + "/pages/projects":
			return success([]obj{{"name": "site"}})
		case pagesPath:
			return success(obj{"env_vars": obj{"API_TOKEN": obj{"type": "plain_text", "value": "private-value"}}})
		case pagesPath + "/deployments":
			return success([]obj{{"id": id}})
		case pagesPath + "/deployments/" + id:
			return success(obj{"id": id})
		case pagesPath + "/deployments/" + id + "/history/logs":
			return success(obj{"data": []obj{{"line": "hello"}}})
		default:
			t.Fatal(path)
		}
		return nil
	})
	f.run("workers", nil)
	for _, view := range []string{"settings", "versions", "deployments", "version", "routes", "domains"} {
		args := obj{"view": view, "script": "app"}
		if view == "version" {
			args["version"] = id
		}
		if view == "routes" {
			args["zone"] = zone
		}
		data := f.json("workers", args)
		if oneOf(view, "routes domains") && data["count"] != 1.0 {
			t.Fatal(data)
		}
	}
	f.run("pages", nil)
	for _, view := range []string{"project", "deployments", "deployment", "logs"} {
		args := obj{"view": view, "project": "site"}
		if oneOf(view, "deployment logs") {
			args["deployment"] = id
		}
		f.run("pages", args)
	}
}
func TestTelemetry(t *testing.T) {
	f := setup(t, func(path string, r *http.Request) *http.Response {
		data := body(t, r)
		switch path {
		case "/graphql":
			q := text(data, "query")
			if !strings.Contains(q, zone) || !strings.Contains(q, "datetime_geq") {
				t.Fatal(q)
			}
			return reply(200, obj{"data": obj{"viewer": obj{"zones": []obj{{"events": []obj{{"clientRequestQuery": "?token=private-value"}}, "groups": []obj{{"count": 1}}, "totals": []obj{{"count": 2}}}}}}})
		case accountPath + "/workers/observability/telemetry/query":
			if data["dry"] != true || len(array(at(data, "parameters", "filters"))) != 2 {
				t.Fatal(data)
			}
			if data["view"] == "events" {
				return success(obj{"events": obj{"events": []obj{{"$metadata": obj{"id": "next", "message": "event", "url": "https://example.com/?token=private-value"}}}}})
			}
			return success(obj{"calculations": []obj{{"aggregates": []obj{{"groups": []obj{{"key": "level", "value": "INFO"}}, "count": 5}}}}})
		default:
			t.Fatal(path)
		}
		return nil
	})
	for _, dataset := range []string{"security_events", "security_summary", "http_requests"} {
		v := f.json("analytics", obj{"zone": "example.com", "dataset": dataset, "filter": obj{"status": 500, "host": "example.com"}})
		if v["count"] != 1.0 {
			t.Fatal(v)
		}
	}
	args := obj{"limit": 1, "script": "app", "filters": []obj{{"key": "$metadata.statusCode", "operation": "gte", "value": 400}}}
	if v := f.json("workers_logs", args); v["nextCursor"] != "next" {
		t.Fatal(v)
	}
	args["view"] = "count"
	args["groupBy"] = []string{"level"}
	if v := f.json("workers_logs", args); at(array(v["items"])[0], "count") != 5.0 {
		t.Fatal(v)
	}
}

func TestKVUnchanged(t *testing.T) {
	f := setup(t, func(path string, r *http.Request) *http.Response {
		switch path {
		case kvRoot + "/" + ns:
			return success(obj{"id": ns})
		case kvRoot + "/" + ns + "/keys":
			return success([]obj{{"name": "old"}})
		case kvRoot + "/" + ns + "/values/item":
			return reply(404, obj{})
		case kvRoot + "/" + ns + "/values/old":
			return reply(200, []byte("existing"))
		}
		t.Fatal(r.Method, path)
		return nil
	})
	for _, args := range []obj{
		{"namespace": ns, "key": "item", "action": "delete"},
		{"namespace": ns, "key": "old", "action": "put", "value": "existing"},
	} {
		p := f.params("kv_change", args)
		v, e := f.d.Prepare(t.Context(), f.s, gpp.PrepareParams{Connection: f.cfg, Limits: f.limits, Call: gpp.ToolCall{Tool: p.Tool, Arguments: p.Arguments}})
		if e != nil || v.Outcome != gpp.PreparedNoChange || v.Message == "" || v.Preview != nil {
			t.Fatalf("unchanged value: %+v %v", v, e)
		}
	}
}

func TestEndpointZoneDescriptions(t *testing.T) {
	f := setup(t, nil)
	var defs []gpp.ToolDefinition
	for _, tool := range f.d.Tools {
		defs = append(defs, gpp.ToolDefinition{Name: tool, Description: "Read.", InputSchema: raw(obj{"zone": obj{}})})
	}
	cfgs := []gpp.ConnectionConfig{
		{Name: "prod", Config: raw(obj{"accountId": account, "zones": []string{"Z.example.", "a.example", "z.EXAMPLE"}})},
		{Name: "bad", Config: raw(obj{"accountId": account, "zones": []string{"example.com", "invalid"}})},
		{Name: "empty", Config: raw(obj{"zones": []string{"example.com"}})},
		{Name: "dev", Config: raw(obj{"accountId": zone})},
	}
	out, e := f.d.EndpointTools(gpp.ToolsParams{Endpoint: gpp.EndpointView{Connections: cfgs}}, defs)
	if e != nil || len(out) != 21 || cfgs[0].Name != "prod" {
		t.Fatal(e, out)
	}
	suffix := " Zones: dev: every zone of account " + zone + " that the token can see; prod: z.example, a.example."
	for i, def := range out {
		want := "Read."
		switch def.Name {
		case "cloudflare_zones", "cloudflare_dns_records", "cloudflare_dns_change", "cloudflare_cache_purge", "cloudflare_analytics", "cloudflare_logpush_jobs", "cloudflare_zone_security":
			want += suffix
		}
		if def.Description != want || defs[i].Description != "Read." {
			t.Fatalf("%s description: %q", def.Name, def.Description)
		}
	}
}
