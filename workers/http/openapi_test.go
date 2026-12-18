package httpconn

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
)

const billingURL = "https://billing.stage.acme.dev/v1"

func billingTemplate(t *testing.T) (gpp.TemplateParams, []object) {
	t.Helper()
	file := filepath.Join("..", "..", "jvm", "connectors", "http", "src", "test", "resources", "openapi", "billing-30.tools.json")
	body, e := os.ReadFile(file)
	if e != nil {
		t.Fatal(e)
	}
	var golden []object
	if e = json.Unmarshal(body, &golden); e != nil {
		t.Fatal(e)
	}
	ops := []object{}
	for _, g := range golden {
		op := mapValue(g["binding"])
		in := object{}
		for k, v := range op {
			in[k] = v
		}
		in["name"], in["title"], in["inputSchema"] = g["name"], g["title"], g["inputSchema"]
		if g["name"] == "billing_create_refund" {
			in["description"] = "Create a refund"
		}
		ops = append(ops, in)
	}
	c, _ := config(billingURL)
	return gpp.TemplateParams{RunsOn: c, Kind: "openapi", Definition: raw(object{"name": "billing-api v2", "prefix": "billing", "server": billingURL, "operations": ops})}, golden
}

func TestOpenAPIBillingGolden(t *testing.T) {
	p, golden := billingTemplate(t)
	d := workertest.Track(Drivers())["http"]
	compiled := d.TemplateCompile(p)
	if len(compiled.Errors) > 0 || len(compiled.Tools) != len(golden) {
		t.Fatal(compiled.Errors, len(compiled.Tools))
	}
	_, policy := config(billingURL)
	for i, tool := range compiled.Tools {
		g := golden[i]
		def := tool.Definition
		t.Run(def.Name, func(t *testing.T) {
			ann := def.Annotations
			var binding, input object
			if json.Unmarshal(tool.Binding, &binding) != nil || json.Unmarshal(def.InputSchema, &input) != nil {
				t.Fatal("invalid JSON")
			}
			got := object{
				"opKey": tool.OpKey, "name": def.Name, "title": def.Title, "description": def.Description, "nature": string(def.Nature),
				"mode":        string(def.DefaultMode) + " / prod " + string(def.ProdDefaultMode),
				"annotations": fmt.Sprintf("readOnly=%t destructive=%t idempotent=%t openWorld=%t", *ann.ReadOnlyHint, *ann.DestructiveHint, *ann.IdempotentHint, *ann.OpenWorldHint),
				"inputSchema": input, "binding": binding,
			}
			if !reflect.DeepEqual(got, g) {
				t.Fatalf("Go %s\nJVM %s", raw(got), raw(g))
			}
			args := []object{
				{"Idempotency-Key": "refund-48213", "body": object{"order_id": 48213, "amount": 1999, "currency": "EUR"}},
				{"limit": 5, "status": "pending", "created": object{"gte": 1700000000}},
				{"refundId": "re_ü 1"},
				{"id": 42, "query_id": "x"},
				{},
				{"body": object{"value": "root"}},
			}[i]
			args["path"] = "https://unbound.example.invalid"
			args["headers"] = object{"Authorization": "must-not-escape"}
			args["expect"] = object{"status": 999}
			call := gpp.ToolCall{Tool: def.Name, Arguments: raw(args), Template: &gpp.TemplateBinding{TemplateID: "tpl_billing", Version: 3, OpKey: tool.OpKey, Binding: tool.Binding}}
			cl := d.Classify(gpp.ClassifyParams{Connection: p.RunsOn, Call: call, Policy: policy})
			if string(cl.Kind) != string(def.Nature) {
				t.Fatal(cl)
			}
			preview := d.TemplatePreview(gpp.TemplateParams{RunsOn: p.RunsOn, Kind: p.Kind, Definition: p.Definition, Arguments: raw(object{"operation": tool.OpKey, "arguments": args})})
			if preview.Kind != "HTTP" || !strings.HasPrefix(preview.Text, str(binding["method"])+" "+billingURL) {
				t.Fatal(preview)
			}
			x := gpp.ExecuteParams{Connection: p.RunsOn, Tool: call.Tool, Template: call.Template, Arguments: call.Arguments, Limits: *policy.Limits, Policy: policy}
			sent := 0
			session := worker.Session{Do: func(r *http.Request) (*http.Response, error) {
				sent++
				if r.Header.Get("Authorization") != "" || r.Host != "billing.stage.acme.dev" || !strings.HasPrefix(preview.Text, r.Method+" "+r.URL.String()) {
					t.Fatal("different request", r.URL)
				}
				if i == 0 {
					b, _ := io.ReadAll(r.Body)
					if !strings.HasSuffix(preview.Text, string(b)) || r.Header.Get("Idempotency-Key") != "refund-48213" || r.Header.Get("Content-Type") != "application/json" {
						t.Fatal("lost body or header")
					}
				}
				if i == 1 && r.URL.Query().Get("created[gte]") != "1700000000" {
					t.Fatal("lost deepObject")
				}
				if i == 2 && r.URL.EscapedPath() != "/v1/refunds/re_%C3%BC%201" {
					t.Fatal("path encoding", r.URL)
				}
				if i == 3 && r.URL.Query().Get("id") != "x" {
					t.Fatal("collision")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}"))}, nil
			}}
			if def.Nature == gpp.NatureMutation {
				if _, e := d.Execute(t.Context(), session, x); e == nil || sent > 0 {
					t.Fatal("unapproved change")
				}
				prep, e := d.Prepare(t.Context(), session, gpp.PrepareParams{Connection: p.RunsOn, Call: call, Policy: policy})
				if e != nil || prep.Preview == nil || prep.Preview.AuditFacets["http.operation"] != tool.OpKey || prep.Preview.Fields[0].Label != "Operation" {
					t.Fatal(e, prep)
				}
				x.ApprovedPayload, x.ApprovalID, x.Approved = prep.Preview.Payload, "human", true
				for _, key := range []string{"template", "version", "opKey", "binding", "tool"} {
					bad := x
					b := *bad.Template
					bad.Template = &b
					switch key {
					case "template":
						b.TemplateID = "other"
					case "version":
						b.Version++
					case "opKey":
						b.OpKey = "POST /different"
					case "binding":
						binding["template"] = "altered"
						b.Binding = raw(binding)
					case "tool":
						bad.Tool = "other_tool"
					}
					if _, e := d.Execute(t.Context(), session, bad); e == nil || sent > 0 {
						t.Fatal("approved a different", key)
					}
				}
			}
			if _, e := d.Execute(t.Context(), session, x); e != nil || sent != 1 {
				t.Fatal(e, sent)
			}
		})
	}
}

func TestOpenAPIGuardsAndStyles(t *testing.T) {
	c, policy := config(billingURL)
	op := object{"name": "search", "opKey": "POST /search", "method": "POST", "path": "/search", "nature": "read", "inputSchema": object{"type": "object", "properties": object{"body": object{}, "filters": object{}, "tags": object{}}},
		"params": []object{{"arg": "tags", "name": "tag", "in": "query", "explode": true}, {"arg": "filters", "name": "filter", "in": "query", "explode": false}},
		"body":   object{"arg": "body", "mediaType": "application/x-www-form-urlencoded", "required": true}}
	p := gpp.TemplateParams{RunsOn: c, Kind: "openapi"}
	compile := func() gpp.CompileResult {
		p.Definition = raw(object{"server": billingURL, "operations": []object{op}})
		return templateCompile(p)
	}
	if len(compile().Errors) == 0 {
		t.Fatal("unconfirmed POST read")
	}
	op["readOnlyConfirmed"] = true
	p.RunsOn.Env = gpp.EnvProd
	if len(compile().Errors) == 0 {
		t.Fatal("prod POST read")
	}
	p.RunsOn.Env = gpp.EnvDev
	result := compile()
	if len(result.Errors) > 0 || len(result.Warnings) == 0 {
		t.Fatal(result)
	}
	tool := result.Tools[0]
	call := gpp.ToolCall{Tool: tool.Definition.Name, Arguments: raw(object{"body": object{"items": []object{{"amount": 25}, {"amount": 35}}, "tags": []string{"a", "b"}}, "tags": []string{"x", "y"}, "filters": object{"region": "us", "after": "today"}}), Template: &gpp.TemplateBinding{TemplateID: "tpl", Version: 1, OpKey: tool.OpKey, Binding: tool.Binding}}
	pl, e := makePlan(c, call, &policy)
	if e != nil || pl.change || pl.follow || pl.target.Query().Get("filter") != "after,today,region,us" || !slices.Equal(pl.target.Query()["tag"], []string{"x", "y"}) {
		t.Fatal(e, pl)
	}
	form, e := url.ParseQuery(string(pl.body))
	if e != nil || form.Get("items[1][amount]") != "35" || len(form["tags[]"]) != 2 {
		t.Fatal(e, form)
	}
	prod := c
	prod.Env = gpp.EnvProd
	if _, e := makePlan(prod, call, &policy); e == nil {
		t.Fatal("direct prod read")
	}
	p, _ = billingTemplate(t)
	for _, v := range []string{"../admin", "a/b", "..", ".", "", "x?y", "x#y", "a\\b", "%2F", "%252f", "\r\n"} {
		p.Arguments = raw(object{"operation": "billing_get_refund_by_id", "arguments": object{"refundId": v}})
		if preview := templatePreview(p); preview.Kind != "TEXT" {
			t.Fatal(v, preview)
		}
	}
	var binding object
	json.Unmarshal(tool.Binding, &binding)
	binding["server"] = "https://outside.example.invalid"
	call.Template.Binding = raw(binding)
	if _, e := makePlan(c, call, &policy); e == nil {
		t.Fatal("outside base")
	}
}

func TestAnonymousDiscovery(t *testing.T) {
	c, _ := config("https://docs.test/v1")
	c.Config = raw(object{"baseUrls": []string{"https://docs.test/v1"}, "auth": object{"type": "apiKeyHeader", "headerName": "X-Old-Key"}, "secretHeaders": []object{{"name": "X-Extra"}}, "defaultHeaders": object{"Accept": "application/json", "X-Token": "canary"}})
	c.SecretFields = []string{"/auth/apiKey", "/secretHeaders/0/value"}
	p := gpp.SuggestParams{Connection: c, Scope: gpp.SuggestScopeService}
	doc := `openapi: 3.1.0
info: {title: Billing, version: '1'}
servers:
  - url: /v1
  - url: "https://sandbox.test/{version}?leak=private"
    variables: {version: {default: v1}}
security: [{billing: []}]
components:
  securitySchemes:
    billing: {$ref: "#/components/securitySchemes/key"}
    key: {type: apiKey, in: header, name: X-Billing-Key}
paths:
  /invoices: {}
  /invoices/{id}: {}
  /refunds: {}
  /{tenant}/reports: {}
`
	apiDocuments.Lock()
	clear(apiDocuments.cache)
	apiDocuments.Unlock()
	called := 0
	session := worker.Session{
		Secret: func(context.Context, string) (string, error) {
			t.Fatal("resolved secret during discovery")
			return "", nil
		},
		Do: func(r *http.Request) (*http.Response, error) {
			called++
			if r.Method != "GET" || r.Host != "docs.test" || len(r.Header) != 1 || r.Header.Get("Accept") != "application/json" || r.URL.RawQuery != "" {
				t.Fatal("unexpected discovery request")
			}
			if called == 1 && r.URL.Path == "/v1/openapi.json" {
				return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"https://untrusted.invalid/"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
			}
			if called != 2 || r.URL.Path != "/v1/openapi.yaml" {
				t.Fatal(r.URL)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(doc))}, nil
		},
	}
	out := suggest(t.Context(), session, p)
	if len(out.Fields["/allowedPaths"].Options) != 2 || out.Fields["/auth/headerName"].Value != "X-Billing-Key" || len(out.Fields["/baseUrls"].Options) != 1 || out.Fields["/baseUrls"].Options[0].Value != "https://sandbox.test/v1" || out.Fields["/baseUrls"].Value != "" || strings.Contains(string(raw(out)), "private") {
		t.Fatal(out)
	}
	_ = suggest(t.Context(), session, p)
	if called != 2 {
		t.Fatal("cache", called)
	}
	root, _ := url.Parse("https://docs.test/v1")
	for _, bad := range []string{"openapi: 2.0", "openapi: 3.0.1\na: &a [*a]", "openapi: 3.0.1\npaths: {}\npaths: {}", "openapi: 3.0.3\nx: {$ref: https://example.invalid}", "openapi: 3.1.0\n---\nopenapi: 3.1.0"} {
		if parseSummary([]byte(bad), root, root) != nil {
			t.Fatal("accepted invalid document")
		}
	}
}

func TestSuggestedScopeIncludesParent(t *testing.T) {
	c, policy := config(billingURL)
	c.Config = raw(object{"baseUrls": []string{billingURL}, "auth": object{"type": "none"}, "allowedPaths": []string{"/invoices/**"}, "mutatingGetPaths": []string{"/invoices/recalculate/**"}})
	for _, tc := range []struct {
		path    string
		allowed bool
	}{
		{"/invoices", true}, {"/invoices/1", true}, {"/invoices-other", false}, {"/invoices/recalculate", false}, {"/invoices/Recalculate;id", false},
	} {
		call := gpp.ToolCall{Tool: get, Arguments: raw(object{"path": tc.path})}
		if _, e := makePlan(c, call, &policy); (e == nil) != tc.allowed {
			t.Fatal(tc, e)
		}
	}
}
