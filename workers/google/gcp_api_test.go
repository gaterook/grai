package google

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestCloudDiscovery(t *testing.T) {
	root := "https://run.googleapis.com/"
	calls := 0
	f := cloudFixture(t, func(r *http.Request) *http.Response {
		switch r.URL.Path {
		case "/discovery/v1/apis":
			if r.URL.Query().Get("name") != "run" {
				t.Fatal(r.URL)
			}
			return response(200, obj{"items": []obj{{"name": "run", "version": "v2", "preferred": true, "discoveryRestUrl": "https://run.googleapis.com/$discovery/rest?version=v2"}}})
		case "/$discovery/rest":
			path := obj{"location": "path", "required": true, "pattern": "^projects/[^/]+/locations/[^/]+"}
			methods := obj{
				"list":  obj{"id": "run.projects.locations.services.list", "httpMethod": "GET", "path": "v2/{+parent}/services", "parameters": obj{"parent": path, "pageSize": obj{"location": "query"}}},
				"patch": obj{"id": "run.projects.locations.services.patch", "httpMethod": "PATCH", "path": "v2/{+name}", "request": obj{"$ref": "Service"}, "parameters": obj{"name": path, "updateMask": obj{"location": "query"}}},
			}
			return response(200, obj{"name": "run", "version": "v2", "rootUrl": root, "resources": obj{"projects": obj{"methods": methods}}})
		case "/v2/projects/sample-project/locations/us-east1/services":
			if r.Method != "GET" || r.URL.Query().Get("pageSize") != "5" {
				t.Fatal(r.Method, r.URL)
			}
			return response(200, obj{"services": []obj{{"name": runPath, "privateKey": "secret"}, {"name": strings.Replace(runPath, "us-east1", "us-west1", 1)}}})
		case "/v2/" + runPath:
			if r.Method != "PATCH" || r.URL.Query().Get("updateMask") != "labels" {
				t.Fatal(r.Method, r.URL)
			}
			var v obj
			if json.NewDecoder(r.Body).Decode(&v) != nil || text(v, "labels", "test") != "changed" {
				t.Fatal(v)
			}
			calls++
			return response(200, obj{"name": "projects/sample-project/locations/us-east1/operations/id"})
		default:
			t.Fatal(r.URL)
		}
		return nil
	})
	args := obj{"service": "run", "method": "run.projects.locations.services.list", "params": obj{"parent": "projects/sample-project/locations/us-east1", "pageSize": 5}}
	f.policy.Section = raw(obj{"allowedServices": []string{"run"}, "regions": []string{"us-east1"}})
	data := f.json("api_read", args)
	services := array(at(data, "data", "services"))
	if len(services) != 1 || text(services[0], "privateKey") != "‹masked›" || data["hiddenByPolicy"] != 1.0 || data["version"] != "v2" {
		t.Fatal(data)
	}
	args = obj{"service": "run", "method": "projects.locations.services.patch", "params": obj{"name": runPath, "updateMask": "labels"}, "body": obj{"labels": obj{"test": "changed"}}}
	f.reject("api_change", args)
	f.reject("api_read", args)
	p := f.approve(f.params("api_change", args))
	root = "https://other.googleapis.com/"
	if _, e := f.d.Execute(f.ctx, f.s, p); e == nil || calls != 0 {
		t.Fatal("changed destination accepted")
	}
	root = "https://evil.invalid/"
	f.reject("api_read", obj{"service": "run", "method": "projects.locations.services.list", "params": obj{"parent": "projects/sample-project/locations/us-east1"}})
	root = "https://run.googleapis.com/"
	data = f.json("api_change", args)
	if calls != 1 || len(array(data["notes"])) == 0 {
		t.Fatal(data)
	}
}
func TestCloudDenyBeforeDiscovery(t *testing.T) {
	f := cloudFixture(t, func(r *http.Request) *http.Response { t.Fatalf("unexpected call %s", r.URL); return nil })
	for _, tc := range []struct{ api, method string }{
		{"iamcredentials", "projects.serviceAccounts.generateAccessToken"}, {"secretmanager", "projects.secrets.versions.access"}, {"bigquery", "jobs.list"}, {"bigquery", "jobs.getQueryResults"}, {"firestore", "projects.databases.documents.get"}, {"logging", "entries.list"}, {"monitoring", "projects.timeSeries.list"}, {"compute", "instances.getSerialPortOutput"}, {"cloudasset", "projects.searchAllResources"},
	} {
		f.reject("api_read", obj{"service": tc.api, "method": tc.method, "params": obj{"project": "sample-project"}})
	}
	for _, p := range []obj{{"project": "other-project"}, {"project": "sample-project", "alt": "media"}, {"project": "sample-project", "key": "x"}, {"parent": "projects/sample-project/locations/-"}, {"parent": "folders/987"}, {"parent": "billingAccounts/abc"}} {
		f.policy.Section = raw(obj{"regions": []string{"us-east1"}})
		f.reject("api_read", obj{"service": "run", "method": "projects.locations.services.list", "params": p})
	}
}
