package azure

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
)

const (
	tenant    = "11111111-1111-1111-1111-111111111111"
	sub       = "22222222-2222-2222-2222-222222222222"
	workspace = "33333333-3333-3333-3333-333333333333"
	root      = "/subscriptions/" + sub + "/resourceGroups/demo/providers/"
	account   = root + "Microsoft.Storage/storageAccounts/store001"
	busID     = root + "Microsoft.ServiceBus/namespaces/my-bus"
	vaultID   = root + "Microsoft.KeyVault/vaults/our-vault"
	configID  = root + "Microsoft.AppConfiguration/configurationStores/store001"
	vm        = root + "Microsoft.Compute/virtualMachines/one"
)

var cfg = gpp.ConnectionConfig{ID: "id", Version: 3, Name: "demo", Type: "azure", Env: gpp.EnvDev, Config: raw(obj{"tenantId": tenant, "credentials": obj{"source": "clientSecret", "clientId": tenant}, "subscriptions": []string{sub}, "logAnalyticsWorkspaces": []string{workspace}})}
var limits = gpp.Limits{MaxResponseBytes: 1 << 20, MaxRequestBytes: 1 << 20, MaxLines: 100, MaxRows: 100, ToolTimeoutMs: 8000, MaxRangeMs: 86400000}

func answer(code int, v any) *http.Response {
	b := str(v)
	if b == "" && v != nil {
		b = string(raw(v))
	}
	return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(b))}
}

type fixture struct {
	t                                  *testing.T
	creates, locks, unlocks, completed int
	replaced, badHost                  bool
	handles                            map[string]json.RawMessage
	requests                           []string
	setting                            string
}

func (f *fixture) session() worker.Session {
	f.handles = map[string]json.RawMessage{}
	return worker.Session{
		Secret: func(_ context.Context, path string) (string, error) {
			if path != "/credentials/clientSecret" {
				f.t.Fatal(path)
			}
			return "test", nil
		},
		Taint: func(string) error { return nil },
		Acquire: func(_ context.Context, key string, n int) (bool, error) {
			if !strings.HasPrefix(key, "azure:") || n < 1 {
				f.t.Fatal(key)
			}
			return true, nil
		},
		Mask: func(_ context.Context, b json.RawMessage) (json.RawMessage, error) { return b, nil },
		Seal: func(_ context.Context, key string, b json.RawMessage, _ int64) (string, error) {
			f.handles[key] = b
			return "opaque", nil
		},
		Open: func(_ context.Context, key, token string) (json.RawMessage, error) {
			if token != "opaque" {
				return nil, errCursor
			}
			return f.handles[key], nil
		},
		Do: func(r *http.Request) (*http.Response, error) { return f.request(r), nil },
	}
}
func (f *fixture) request(r *http.Request) *http.Response {
	token := "test." + base64.RawURLEncoding.EncodeToString(raw(obj{"tid": tenant, "appid": tenant})) + ".test"
	if r.URL.Host == "login.microsoftonline.com" {
		if r.FormValue("client_secret") != "test" || !strings.HasSuffix(r.FormValue("scope"), "/.default") {
			f.t.Fatal("bad OAuth request")
		}
		return answer(200, obj{"access_token": token})
	}
	if r.Header.Get("Authorization") != "Bearer "+token {
		f.t.Fatal("bad authorization")
	}
	host, path := r.URL.Host, r.URL.Path
	f.requests = append(f.requests, r.Method+" "+host+path)
	switch host {
	case "management.azure.com":
		switch {
		case path == "/subscriptions":
			return answer(200, obj{"value": []obj{{"subscriptionId": sub, "tenantId": tenant, "displayName": "Test"}}})
		case path == "/subscriptions/"+sub:
			return answer(200, obj{"id": sub})
		case strings.HasSuffix(path, "/permissions"):
			return answer(200, obj{"value": []obj{{"actions": []string{"*/read", "*/write"}}}})
		case path == graphPath:
			return answer(200, obj{"data": []obj{{"id": vm, "type": "Microsoft.Compute/virtualMachines", "accessKey": "hidden-value"}, {"id": vaultID, "type": "Microsoft.KeyVault/vaults"}}, "$skipToken": "opaque-token"})
		case path == vm:
			if r.Method == "DELETE" {
				f.creates++
			}
			return answer(200, obj{"id": vm, "properties": obj{"apiKey": "hidden-value"}})
		case strings.HasSuffix(path, "/metrics"):
			return answer(200, obj{"value": []obj{{"name": obj{"value": "Percentage CPU"}, "timeseries": []obj{{"data": []obj{{"timeStamp": "2026-01-01", "average": 2}}}}}}})
		case strings.HasSuffix(path, "/metricDefinitions"):
			return answer(200, obj{"value": []obj{{"name": obj{"value": "CPU"}}}})
		case strings.HasSuffix(path, "/alerts"):
			return answer(200, obj{"value": []obj{{"properties": obj{"essentials": obj{"targetResource": vm}}}}})
		case strings.HasSuffix(path, "/availabilityStatuses"):
			return answer(200, obj{"value": []obj{{"id": vm + "/providers/Microsoft.ResourceHealth/availabilityStatuses/current", "properties": obj{"availabilityState": "Available"}}}})
		case strings.HasSuffix(path, "/management/values"):
			return answer(200, obj{"value": []obj{{"resourceId": vm, "properties": obj{"requestBody": "hidden-value", "responseBody": "hidden-value"}}}})
		case strings.HasSuffix(path, "/workspaces"):
			return answer(200, obj{"value": []obj{{"properties": obj{"customerId": workspace}}}})
		case strings.HasSuffix(path, "/components"):
			return answer(200, obj{"value": []obj{}})
		case path == account || path == busID || path == vaultID || path == configID || strings.HasPrefix(path, account+"/") || strings.HasPrefix(path, busID+"/"):
			end := obj{}
			for _, svc := range []string{"blob", "queue", "table", "file"} {
				end[svc] = "https://store001." + svc + ".core.windows.net/"
			}
			if f.badHost {
				end["blob"] = "https://arbitrary.test"
			}
			created := "original"
			if f.replaced {
				created = "new"
			}
			return answer(200, obj{"id": path, "location": "westeurope", "properties": obj{"primaryEndpoints": end, "vaultUri": "https://our-vault.vault.azure.net/", "serviceBusEndpoint": "https://my-bus.servicebus.windows.net/", "endpoint": "https://store001.azconfig.io/", "creationTime": created, "countDetails": obj{"deadLetterMessageCount": 1}}})
		}
	case "api.loganalytics.io":
		return answer(200, obj{"tables": []obj{{"columns": []obj{{"name": "TimeGenerated"}, {"name": "Message"}}, "rows": [][]any{{"2024-01-01T00:00:01Z", "hi"}}}}})
	case "store001.table.core.windows.net":
		if r.Method == "GET" {
			return answer(200, obj{"value": []obj{{"name": "Tea", "password": "hidden-value"}}})
		}
		f.creates++
		return answer(204, nil)
	case "store001.queue.core.windows.net":
		if r.Method == "POST" {
			b, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(b), "red &amp; blue") {
				f.t.Fatal(string(b))
			}
			f.creates++
			return answer(201, nil)
		}
		if r.URL.Query().Get("comp") == "metadata" {
			return answer(200, nil)
		}
		return answer(200, "<QueueMessagesList><QueueMessage><MessageId>1</MessageId><MessageText>aGVsbG8=</MessageText></QueueMessage></QueueMessagesList>")
	case "store001.blob.core.windows.net", "store001.file.core.windows.net":
		if r.Method == "HEAD" {
			res := answer(200, nil)
			res.Header.Set("Content-Type", "text/plain")
			res.Header.Set("Content-Length", "5")
			return res
		}
		if r.Method == "GET" && r.URL.Query().Get("comp") == "list" {
			return answer(200, "<EnumerationResults><Blobs><Blob><Name>file.txt</Name></Blob></Blobs><Entries><File><Name>file.txt</Name></File></Entries></EnumerationResults>")
		}
		if r.Method == "GET" {
			if r.Header.Get("x-ms-range") != "bytes=0-4" {
				f.t.Fatal("range")
			}
			return answer(206, "hello")
		}
		if r.Method == "PUT" && r.Header.Get("If-None-Match") != "*" {
			f.t.Fatal("overwrite")
		}
		f.creates++
		return answer(201, nil)
	case "my-bus.servicebus.windows.net":
		if strings.HasSuffix(path, "/head") {
			f.locks++
			if f.locks > 1 {
				return answer(204, nil)
			}
			result := answer(201, "hello")
			result.Header.Set("BrokerProperties", `{"LockToken":"lock","MessageId":"one","SequenceNumber":17}`)
			return result
		}
		if r.Method == "DELETE" {
			f.completed++
			return answer(200, nil)
		}
		if r.Method == "PUT" {
			f.unlocks++
			return answer(200, nil)
		}
		f.creates++
		return answer(201, nil)
	case "our-vault.vault.azure.net":
		return answer(200, obj{"value": []obj{{"id": "https://our-vault.vault.azure.net/secrets/mail/abc", "value": "hidden-value", "attributes": obj{"enabled": true}}}})
	case "store001.azconfig.io":
		if r.Method == "GET" {
			return answer(200, obj{"key": "theme", "value": choose(f.setting, "light"), "label": nil})
		}
		f.creates++
		return answer(200, nil)
	}
	f.t.Fatalf("unhandled %s", r.URL)
	return nil
}

func TestAzureTools(t *testing.T) {
	d := workertest.Track(Drivers())["azure"]
	cases := []struct {
		tool  string
		args  obj
		field string
	}{
		{"azure_describe", obj{}, "rows"},
		{"azure_api_read", obj{"path": vm, "apiVersion": "2024-01-01"}, "body"},
		{"azure_api_change", obj{"method": "DELETE", "path": vm, "apiVersion": "2024-01-01"}, "ok"},
		{"azure_monitor", obj{"resource": vm, "metrics": "Percentage CPU"}, "points"},
		{"azure_monitor", obj{"action": "list_metrics", "resource": vm}, "items"},
		{"azure_monitor", obj{"action": "activity_log"}, "items"},
		{"azure_monitor", obj{"action": "alerts"}, "items"},
		{"azure_monitor", obj{"action": "health"}, "items"},
		{"azure_storage_read", obj{"account": account, "action": "list_blobs", "container": "abc"}, "blobs"},
		{"azure_storage_read", obj{"account": account, "action": "list_files", "share": "abc"}, "files"},
		{"azure_storage_read", obj{"account": account, "action": "read_file", "share": "abc", "path": "file.txt"}, "text"},
		{"azure_storage_read", obj{"account": account, "action": "read_blob", "container": "abc", "blob": "file.txt"}, "text"},
		{"azure_storage_read", obj{"account": account, "action": "peek_messages", "queue": "abc"}, "messages"},
		{"azure_storage_read", obj{"account": account, "action": "query_entities", "table": "Orders"}, "entities"},
		{"azure_storage_change", obj{"account": account, "action": "upload_blob", "container": "abc", "blob": "file.txt", "content": "hi"}, "bytes"},
		{"azure_storage_change", obj{"account": account, "action": "delete_blob", "container": "abc", "blob": "file.txt"}, "status"},
		{"azure_servicebus_read", obj{"namespace": busID, "queue": "abc"}, "messages"},
		{"azure_servicebus_change", obj{"namespace": busID, "queue": "abc", "sequenceNumbers": []int64{17}}, "resubmitted"},
		{"azure_keyvault_read", obj{"vault": vaultID}, "items"},
		{"azure_queue_send", obj{"resource": account + "/queueServices/default/queues/abc", "body": "red & blue"}, "httpStatus"},
		{"azure_table_change", obj{"resource": account + "/tableServices/default/tables/Orders", "operation": "create", "partitionKey": "p", "rowKey": "r", "properties": obj{"cost": 2}}, "httpStatus"},
		{"azure_servicebus_send", obj{"resource": busID + "/queues/abc", "body": "hi"}, "httpStatus"},
		{"azure_appconfig_change", obj{"resource": configID, "key": "theme", "operation": "create", "value": "light"}, "httpStatus"},
		{"azure_appconfig_read", obj{"resource": configID, "key": "theme"}, "value"},
		{"logs_search", obj{"query": "AppTraces", "from": "2024-01-01T00:00:00Z", "to": "2024-01-01T00:05:00Z"}, "entries"},
		{"logs_tail", obj{"since": "-2m", "wait": 0}, "nextCursor"},
	}
	seen := map[string]bool{}
	for i, tc := range cases {
		seen[tc.tool] = true
		t.Run(tc.tool+"_"+field(tc.args, "action"), func(t *testing.T) {
			ctx := t.Context()
			f := &fixture{t: t}
			s := f.session()
			policy := gpp.PolicyView{Limits: &limits}
			if tc.tool == "azure_keyvault_read" {
				policy.Section = raw(obj{"allowedServices": []string{"kv"}})
			}
			call := gpp.ToolCall{CallID: fmt.Sprint(i), Tool: tc.tool, Arguments: raw(tc.args)}
			p := gpp.ExecuteParams{CallID: call.CallID, Tool: tc.tool, Arguments: call.Arguments, Connection: cfg, Limits: limits, Policy: policy}
			kind := d.Classify(gpp.ClassifyParams{Call: call, Connection: cfg, Policy: policy})
			if kind.Kind == gpp.ClassificationDeny {
				t.Fatal(kind)
			}
			change := kind.Kind == gpp.ClassificationMutation
			if change {
				if _, e := d.Execute(ctx, s, p); e == nil || len(f.requests) > 0 {
					t.Fatal("unapproved mutation")
				}
			}
			prepared, e := d.Prepare(ctx, s, gpp.PrepareParams{Call: call, Connection: cfg, Limits: limits, Policy: policy})
			if e != nil || prepared.Preview == nil || len(prepared.Preview.Payload) == 0 || f.creates != 0 {
				t.Fatalf("prepare: %v %+v", e, prepared)
			}
			if change || logTool(tc.tool) {
				p.Approved = true
				p.ApprovalID = "approved"
				p.ApprovedPayload = prepared.Preview.Payload
				p.Arguments = raw(obj{"resource": "changed"})
			}
			result, e := d.Execute(ctx, s, p)
			if e != nil || result.IsError || object(decode(result.StructuredContent))[tc.field] == nil || strings.Contains(string(result.StructuredContent), "hidden-value") {
				t.Fatalf("%v %s: %v", e, result.StructuredContent, f.requests)
			}
			if change && f.creates != 1 || !change && f.creates != 0 {
				t.Fatalf("writes %d", f.creates)
			}
			if tc.tool == "azure_servicebus_read" && f.unlocks != 1 || tc.tool == "azure_servicebus_change" && f.completed != 1 {
				t.Fatal("message lock lifecycle")
			}
		})
	}
	if len(seen) != len(d.Tools) {
		t.Fatal("missing fixture")
	}
}
func TestAzurePolicyAndPinnedTarget(t *testing.T) {
	d := workertest.Track(Drivers())["azure"]
	for _, tc := range []struct {
		tool string
		args obj
	}{
		{"azure_api_read", obj{"method": "POST", "path": vm + "/restart", "apiVersion": "2024-01-01"}},
		{"azure_api_change", obj{"method": "POST", "path": account + "/listKeys", "apiVersion": "2024-01-01"}},
		{"azure_api_read", obj{"path": vm + "/../credentials", "apiVersion": "2024-01-01"}},
		{"azure_keyvault_read", obj{"vault": vaultID}},
		{"azure_storage_read", obj{"action": "read_blob", "account": account, "container": "abc", "blob": "config/.env"}},
		{"azure_appconfig_change", obj{"operation": "delete", "resource": configID, "key": "theme", "ifMatch": "*"}},
		{"azure_describe", obj{"query": "AuthorizationResources | summarize count()"}},
		{"azure_monitor", obj{"action": "alerts", "timeRange": "30d"}},
	} {
		call := gpp.ToolCall{Tool: tc.tool, Arguments: raw(tc.args)}
		if d.Classify(gpp.ClassifyParams{Call: call, Connection: cfg}).Kind != gpp.ClassificationDeny {
			t.Fatalf("not denied %+v", tc)
		}
	}
	ctx := t.Context()
	f := &fixture{t: t}
	session := f.session()
	call := gpp.ToolCall{Tool: "azure_queue_send", Arguments: raw(obj{"resource": account + "/queueServices/default/queues/abc", "body": "red & blue"})}
	p, e := d.Prepare(ctx, session, gpp.PrepareParams{Call: call, Connection: cfg, Limits: limits})
	if e != nil || p.Preview == nil {
		t.Fatal(e)
	}
	f.replaced = true
	if _, e = d.Execute(ctx, session, gpp.ExecuteParams{Connection: cfg, Approved: true, ApprovalID: "reviewed", ApprovedPayload: p.Preview.Payload, Tool: call.Tool, Limits: limits}); e != errApproval || f.creates != 0 {
		t.Fatal("replaced resource", e)
	}
	f.badHost = true
	if _, e = d.Execute(ctx, session, gpp.ExecuteParams{Connection: cfg, Tool: "azure_storage_read", Arguments: raw(obj{"account": account, "action": "list_blobs", "container": "abc"})}); e != errTarget {
		t.Fatal(e)
	}
}

func TestAzureMetadata(t *testing.T) {
	ctx := t.Context()
	f := &fixture{t: t}
	session := f.session()
	d := workertest.Track(Drivers())["azure"]
	if r := d.Test(ctx, session, gpp.TestParams{Connection: cfg}); !r.OK || r.Permissions.Level != "WRITE" || !strings.Contains(string(r.MetadataUpdate), tenant) {
		t.Fatal(r)
	}
	if r := d.Health(ctx, session, gpp.TestParams{Connection: cfg}); r.State != "HEALTHY" {
		t.Fatal(r)
	}
	if r := d.Suggest(ctx, session, gpp.SuggestParams{Connection: cfg, Scope: gpp.SuggestScopeService}); len(r.Fields["/logAnalyticsWorkspaces"].Options) != 1 {
		t.Fatal(r)
	}
	if r, e := d.Describe(ctx, session, gpp.DescribeConnectionParams{Connection: cfg}); e != nil || !strings.Contains(string(r.Value), workspace) {
		t.Fatal(e)
	}
}

func TestARMReadOnlyPostAndPolicyGlobs(t *testing.T) {
	d := workertest.Track(Drivers())["azure"]
	for _, tc := range []struct {
		path    string
		allowed bool
	}{
		{"/subscriptions/" + sub + "/providers/Microsoft.Insights/metrics", true},
		{"/subscriptions/" + sub + "/resourceGroups/Microsoft.Insights/metrics", false},
		{vm + "/providers/Microsoft.CostManagement/forecast", true},
		{root + "Microsoft.Compute/virtualMachines/Microsoft.CostManagement/query", false},
	} {
		call := gpp.ToolCall{Tool: "azure_api_read", Arguments: raw(obj{"method": "POST", "path": tc.path, "apiVersion": "2024-01-01"})}
		kind := d.Classify(gpp.ClassifyParams{Call: call, Connection: cfg}).Kind
		if (kind == gpp.ClassificationRead) != tc.allowed {
			t.Fatalf("classified %s as %s", tc.path, kind)
		}
	}
	p := policy{Resources: []string{root + "Microsoft.Compute/virtualMachines/on?"}, Regions: []string{"E?st*"}}
	if p.check(parseID(vm+"/extensions/foo")) != "" || p.check(parseID(vm+"x")) == "" || !p.region("East US") || p.region("West US") {
		t.Fatal("Azure scope masks")
	}
}
