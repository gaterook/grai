package google

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/workertest"
)

const runPath = "projects/sample-project/locations/us-east1/services/app"
const runResource = "//run.googleapis.com/" + runPath
const runMetric = "run.googleapis.com/request_count"

func cloudFixture(t *testing.T, reply func(*http.Request) *http.Response) *fixture {
	t.Helper()
	f := setup(t, "gcp", obj{"scopes": []string{"projects/sample-project"}, "credentials": obj{"source": "adc"}}, reply)
	f.c.Metadata = raw(obj{"projects": obj{"sample-project": "123"}})
	f.s.Mask = identityMask
	f.s.Acquire = func(_ context.Context, key string, n int) (bool, error) {
		expected := map[string]int{"gcp:sample-project:asset": 100, "gcp:sample-project:api": 300, "gcp:sample-project:monitoring": 300, "gcp:projects/sample-project": 30}
		if expected[key] != n {
			t.Fatalf("unexpected quota %s %d", key, n)
		}
		return true, nil
	}
	auth := f.s.Do
	f.s.Do = func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "www.googleapis.com" || req.URL.Path == "/$discovery/rest" || strings.HasSuffix(req.URL.Host, ".run.app") || strings.HasSuffix(req.URL.Host, ".cloudfunctions.net") {
			if req.Header.Get("Authorization") != "" || req.Header.Get("X-Goog-User-Project") != "" {
				t.Fatalf("credential leak to %s", req.URL)
			}
			return reply(req), nil
		}
		return auth(req)
	}
	return f
}

func TestCloudInventoryAndSetup(t *testing.T) {
	f := cloudFixture(t, func(req *http.Request) *http.Response {
		switch req.URL.Path {
		case "/v1/projects/sample-project:searchAllResources":
			q := req.URL.Query()
			if q.Get("readMask") == "name" {
				return response(200, obj{})
			}
			if q.Get("pageToken") == "next" {
				return response(200, obj{})
			}
			row := obj{"assetType": "run.googleapis.com/Service", "name": runResource, "location": "us-east1", "labels": obj{"secret": "s"}, "versionedResources": []obj{{"version": "v2", "resource": obj{"snapshot": true}}}}
			if q.Get("query") != "" {
				if q.Get("query") != "name:\"app\"" {
					t.Fatal(q)
				}
				return response(200, obj{"results": []obj{row}})
			}
			return response(200, obj{"results": []obj{row, {"assetType": "iam.googleapis.com/ServiceAccount", "name": "//iam.googleapis.com/users/secret"}, {"assetType": "run.googleapis.com/Service", "location": "eu", "name": runResource + "/test"}}, "nextPageToken": "next"})
		case "/v2/" + runPath:
			return response(200, obj{"env": []obj{{"name": "K", "value": "abc"}}, "etag": "ok"})
		case "/v3/projects/sample-project":
			return response(200, obj{"name": "projects/123", "projectId": "sample-project"})
		case "/v3/projects/sample-project:testIamPermissions":
			return response(200, obj{"permissions": []string{"run.services.get"}})
		case "/v3/projects/sample-project/metricDescriptors":
			return response(200, obj{})
		default:
			t.Fatal(req.URL)
		}
		return nil
	})
	if len(f.d.Tools) != 9 || f.d.EndpointTools == nil || f.d.DiscoverProjects == nil || !f.d.Quota {
		t.Fatal(f.d.Tools)
	}
	f.check()
	opts := f.d.Suggest(f.ctx, f.s, gpp.SuggestParams{Connection: f.c, Scope: gpp.SuggestScopeService})
	if len(opts.Fields["/scopes"].Options) != 1 {
		t.Fatal(opts)
	}
	defs, e := f.d.EndpointTools(gpp.ToolsParams{Endpoint: gpp.EndpointView{Connections: []gpp.ConnectionConfig{f.c}}}, []gpp.ToolDefinition{{Name: "gcp_describe", InputSchema: raw(obj{"properties": obj{"scope": obj{}}})}})
	if e != nil || !strings.Contains(string(defs[0].InputSchema), "projects/sample-project") {
		t.Fatal(e, defs)
	}
	f.policy.Section = raw(obj{"allowedServices": []string{"run"}, "regions": []string{"us-east1"}, "resources": []string{runResource}})
	data := f.json("describe", nil)
	if data["count"] != 1.0 || data["hiddenByPolicy"] != 1.0 || text(array(data["resources"])[0], "labels", "secret") != "‹masked›" {
		t.Fatal(data)
	}
	data = f.json("describe", obj{"name": runResource})
	if text(data, "resource", "source") != "live" || text(array(at(data, "resource", "data", "env"))[0], "value") != "‹masked›" {
		t.Fatal(data)
	}
	data = f.json("describe", obj{"name": runResource, "live": false})
	if at(data, "resource", "data", "snapshot") != true {
		t.Fatal(data)
	}
	f.reject("describe", obj{"name": runResource + "/other"})
	f.reject("describe", obj{"assetTypes": []string{"iam.googleapis.com/User"}})
	f.policy.Section = raw(obj{"allowedServices": []string{"iam", "\x00within-default"}})
	f.reject("describe", nil)
}

func TestCloudMonitoring(t *testing.T) {
	var firstStart string
	f := cloudFixture(t, func(req *http.Request) *http.Response {
		path := strings.TrimPrefix(req.URL.Path, "/v3/projects/sample-project/")
		switch path {
		case "metricDescriptors/" + runMetric:
			return response(200, obj{"metricKind": "DELTA", "valueType": "INT64", "unit": "1"})
		case "metricDescriptors":
			if req.URL.Query().Get("activeOnly") != "true" {
				t.Fatal(req.URL)
			}
			return response(200, obj{"metricDescriptors": []obj{{"type": runMetric, "metricKind": "DELTA"}, {"type": "cloudkms.googleapis.com/encrypted"}}})
		case "alerts":
			return response(200, obj{"alerts": []obj{{"state": "OPEN", "name": "a", "metric": obj{"type": runMetric}}, {"state": "CLOSED", "name": "b"}}})
		case "timeSeries":
			q := req.URL.Query()
			if q.Get("aggregation.perSeriesAligner") != "ALIGN_RATE" || q.Get("aggregation.alignmentPeriod") != "60s" || q.Get("aggregation.crossSeriesReducer") != "REDUCE_SUM" || q.Get("pageSize") != "15" {
				t.Fatal(q)
			}
			if q.Get("pageToken") == "next" {
				if q.Get("interval.startTime") != firstStart {
					t.Fatal("cursor window moved")
				}
				return response(200, obj{})
			}
			firstStart = q.Get("interval.startTime")
			return response(200, obj{"nextPageToken": "next", "timeSeries": []obj{
				{"resource": obj{"labels": obj{"project_id": "other-project"}}},
				{"metric": obj{"type": runMetric}, "resource": obj{"labels": obj{"project_id": "sample-project"}}, "points": []obj{{"value": obj{"int64Value": "11"}}, {"value": obj{"int64Value": "7"}}}},
			}})
		default:
			t.Fatal(req.URL)
		}
		return nil
	})
	f.policy.Section = raw(obj{"maxPoints": 15})
	args := obj{"metric": runMetric, "filter": "resource.labels.region = \"us-east1\"", "groupBy": []string{"resource.labels.region"}, "reducer": "REDUCE_SUM"}
	data := f.json("metrics", args)
	if len(array(data["series"])) != 1 || at(array(data["series"])[0], "summary", "avg") != 9.0 || str(data["nextCursor"]) == "" {
		t.Fatal(data)
	}
	args["cursor"] = data["nextCursor"]
	f.run("metrics", args)
	if data = f.json("metrics", obj{"action": "list_metrics"}); len(array(data["metrics"])) != 1 {
		t.Fatal(data)
	}
	if data = f.json("metrics", obj{"action": "alerts"}); len(array(data["alerts"])) != 1 {
		t.Fatal(data)
	}
	for _, args := range []obj{{"metric": runMetric, "project": "other-project"}, {"metric": runMetric, "filter": "project = \"other\""}, {"metric": runMetric, "filter": "true) OR (true"}, {"metric": runMetric, "from": "-15d"}, {"metric": "run.googleapis.com/../abc"}} {
		f.reject("metrics", args)
	}
}

func TestCloudStorage(t *testing.T) {
	var puts, deletes int
	f := cloudFixture(t, func(r *http.Request) *http.Response {
		q := r.URL.Query()
		switch r.Method + " " + r.URL.EscapedPath() {
		case "GET /storage/v1/b/sample-bucket":
			return response(200, obj{"projectNumber": "123", "location": "US-EAST1"})
		case "GET /storage/v1/b/sample-bucket/o/folder%2Fdata.txt":
			if q.Get("alt") != "media" {
				return response(200, obj{"name": "folder/data.txt", "contentType": "text/plain", "size": "8", "generation": "44"})
			}
			if q.Get("generation") != "44" || r.Header.Get("Range") != "bytes=0-3" {
				t.Fatal(q, r.Header)
			}
			return &http.Response{StatusCode: 206, Body: io.NopCloser(strings.NewReader("abcéabc"))}
		case "POST /upload/storage/v1/b/sample-bucket/o":
			b, _ := io.ReadAll(r.Body)
			if q.Get("ifGenerationMatch") != "0" || q.Get("name") != "folder/data.txt" || string(b) != "example" {
				t.Fatal(q, string(b))
			}
			puts++
			return response(200, obj{"generation": "45"})
		case "DELETE /storage/v1/b/sample-bucket/o/folder%2Fdata.txt":
			if q.Get("ifGenerationMatch") != "45" {
				t.Fatal(q)
			}
			deletes++
			return response(204, obj{})
		default:
			t.Fatal(r.Method, r.URL)
		}
		return nil
	})
	f.policy.Section = raw(obj{"regions": []string{"us-east1"}})
	args := obj{"bucket": "sample-bucket", "object": "folder/data.txt", "maxBytes": 4}
	if data := f.json("storage_read", args); data["text"] != "abc" || data["nextOffset"] != 3.0 {
		t.Fatal(data)
	}
	args = obj{"bucket": "sample-bucket", "object": "folder/data.txt", "operation": "put", "text": "example"}
	f.reject("storage_change", args)
	f.run("storage_change", args)
	args["operation"] = "delete"
	delete(args, "text")
	f.reject("storage_change", args)
	args["ifGenerationMatch"] = "45"
	f.run("storage_change", args)
	if puts != 1 || deletes != 1 {
		t.Fatal(puts, deletes)
	}
	for _, name := range []string{"key.pem", "a/.env", "credentials.json", "data.tfstate"} {
		f.reject("storage_read", obj{"bucket": "sample-bucket", "object": name})
	}
	f.policy.Section = raw(obj{"regions": []string{"us-west1"}})
	f.reject("storage_read", obj{"bucket": "sample-bucket", "object": "folder/data.txt"})
}

func TestCloudInvocation(t *testing.T) {
	revision := "v1"
	endpoint := "https://sample.run.app"
	calls := 0
	f := cloudFixture(t, func(r *http.Request) *http.Response {
		switch r.URL.Host {
		case "run.googleapis.com":
			return response(200, obj{"name": runPath, "uri": endpoint, "etag": revision})
		case "cloudfunctions.googleapis.com":
			return response(200, obj{"name": "projects/sample-project/locations/us-east1/functions/demo", "url": "https://us-east1-sample-project.cloudfunctions.net/demo", "updateTime": "2025-01-01T00:00:00Z"})
		case "sample.run.app", "us-east1-sample-project.cloudfunctions.net":
			data, _ := io.ReadAll(r.Body)
			if string(data) != "body" || r.Method != "POST" {
				t.Fatal(r.URL)
			}
			calls++
			return response(202, obj{})
		default:
			t.Fatal(r.URL)
		}
		return nil
	})
	args := obj{"resource": runResource, "body": "body"}
	p := f.approve(f.params("invoke", args))
	revision = "v2"
	if _, e := f.d.Execute(f.ctx, f.s, p); e == nil || calls != 0 {
		t.Fatal("deployment drift accepted")
	}
	if data := f.json("invoke", args); data["httpStatus"] != 202.0 {
		t.Fatal(data)
	}
	f.run("invoke", obj{"resource": "//cloudfunctions.googleapis.com/projects/sample-project/locations/us-east1/functions/demo", "body": "body"})
	for _, endpoint = range []string{"https://attacker.invalid", "https://sample.run.app:443", "https://sample.run.app?next=a", "https://user@sample.run.app", "https://sample.run.app/path"} {
		prepared, e := f.d.Prepare(f.ctx, f.s, gpp.PrepareParams{Connection: f.c, Call: gpp.ToolCall{Tool: p.Tool, Arguments: p.Arguments}})
		if e != nil || prepared.Outcome != gpp.PreparedReject {
			t.Fatal(endpoint, prepared, e)
		}
	}
	if calls != 2 {
		t.Fatal(calls)
	}
}
func TestCloudLogging(t *testing.T) {
	f := cloudFixture(t, func(r *http.Request) *http.Response {
		if r.URL.Path != "/v2/entries:list" {
			t.Fatal(r.URL)
		}
		var body obj
		if json.NewDecoder(r.Body).Decode(&body) != nil || str(array(body["resourceNames"])[0]) != "projects/sample-project" || !strings.Contains(str(body["filter"]), "severity") {
			t.Fatal(body)
		}
		return response(200, obj{"entries": []obj{{"timestamp": "2024-01-01T00:00:00Z", "severity": "ERROR", "textPayload": "example"}}})
	})
	for _, tool := range []string{"logs_search", "logs_tail"} {
		args := obj{"query": "severity>=ERROR"}
		if tool == "logs_tail" {
			args["since"] = "-1m"
			args["wait"] = 0
		} else {
			args["from"] = "-1h"
		}
		p := f.params("", args)
		p.Tool = tool
		p.Limits.MaxLines = 100
		p.Limits.MaxRangeMs = 3600000
		res, e := f.d.Execute(f.ctx, f.s, p)
		if e != nil || res.IsError || !strings.Contains(string(res.StructuredContent), "entries") {
			t.Fatalf("%s: %v %+v", tool, e, res)
		}
		p.Policy.Section = raw(obj{"regions": []string{"us-east1"}})
		if _, e = f.d.Execute(f.ctx, f.s, p); e == nil {
			t.Fatal("restricted logs accepted")
		}
	}
}

func TestCloudEndpointDefinitions(t *testing.T) {
	driver := workertest.Track(Drivers())["gcp"]
	schema := raw(obj{"properties": obj{"scope": obj{"type": "string"}, "project": obj{"type": "string"}}})
	var defs []gpp.ToolDefinition
	for _, name := range driver.Tools {
		defs = append(defs, gpp.ToolDefinition{Name: name, Description: "Fixture.", InputSchema: schema})
	}
	connection := func(name string, cfg obj) gpp.ConnectionConfig {
		return gpp.ConnectionConfig{Name: name, Type: "gcp", Config: raw(cfg)}
	}
	adc := obj{"source": "adc"}
	connections := []gpp.ConnectionConfig{
		connection("zeta", obj{"scopes": []string{"projects/sample-project", "folders/123", "projects/sample-project"}, "liveGet": false, "credentials": adc}),
		connection("alpha", obj{"scopes": []string{"organizations/456", "folders/123"}, "metricsProjects": []string{"metrics-project", "sample-project"}, "credentials": adc}),
		connection("no-auth", obj{"scopes": []string{"folders/789"}}),
		connection("empty", obj{"scopes": []string{}, "credentials": adc}),
		connection("invalid", obj{"scopes": []string{"folders/invalid"}, "credentials": adc}),
	}
	fetch := func(conns []gpp.ConnectionConfig) []gpp.ToolDefinition {
		t.Helper()
		got, e := driver.EndpointTools(gpp.ToolsParams{Type: "gcp", Endpoint: gpp.EndpointView{Connections: conns}}, defs)
		if e != nil || len(got) != len(defs) {
			t.Fatal(e, len(got))
		}
		return got
	}
	original := string(raw(defs))
	got := fetch(connections)
	if original != string(raw(defs)) || connections[0].Name != "zeta" {
		t.Fatal("endpoint specialization mutated shared inputs")
	}
	const scope = " Scopes: alpha: organizations/456, folders/123; zeta: projects/sample-project, folders/123 (no live reads)."
	const project = " Projects: alpha: metrics-project, sample-project; zeta: sample-project."
	for i, d := range got {
		want := defs[i].Description
		var input obj
		if decode(d.InputSchema, &input) != nil {
			t.Fatal(d.Name, "invalid schema")
		}
		var scopeValues, projectValues any
		switch d.Name {
		case "gcp_describe":
			want += scope + " Live reads: compute, run, cloudsql, container, pubsub, storage, cloudfunctions, redis."
			scopeValues = []string{"folders/123", "organizations/456", "projects/sample-project"}
		case "gcp_metrics", "gcp_invoke":
			want += project
			projectValues = []string{"metrics-project", "sample-project"}
		case "gcp_api_read", "gcp_api_change", "gcp_storage_read", "gcp_storage_change":
			want += scope
		case "logs_search", "logs_tail":
			if string(raw(d)) != string(raw(defs[i])) {
				t.Fatal("modified shared log tool", d.Name)
			}
		default:
			t.Fatal("unexpected GCP tool", d.Name)
		}
		if d.Description != want || string(raw(at(input, "properties", "scope", "enum"))) != string(raw(scopeValues)) || string(raw(at(input, "properties", "project", "enum"))) != string(raw(projectValues)) {
			t.Fatal(d.Name, d.Description, string(d.InputSchema))
		}
	}
	for _, cs := range [][]gpp.ConnectionConfig{nil, connections[2:]} {
		if string(raw(fetch(cs))) != original {
			t.Fatal("changed tool definitions without a valid connection")
		}
	}
	folders := fetch([]gpp.ConnectionConfig{connection("folder", obj{"scopes": []string{"folders/123"}, "credentials": adc})})
	for _, d := range folders {
		if (d.Name == "gcp_metrics" || d.Name == "gcp_invoke") && (d.Description != "Fixture." || string(d.InputSchema) != string(schema)) {
			t.Fatal("invented a metrics project for a folder", d.Name)
		}
	}
}
