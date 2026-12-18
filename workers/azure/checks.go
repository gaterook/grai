package azure

import (
	"context"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/azureauth"
)

const subscriptionsAPI = "2022-12-01"

func describe(_ context.Context, _ worker.Session, p gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
	s, e := config(p.Connection)
	if e != nil {
		return gpp.DescribeConnectionResult{}, e
	}
	prefix := "/subscriptions/" + s.subs[0]
	out := obj{"provider": "azure", "cloud": s.account.Cloud, "subscriptions": s.subs, "identity": choose(s.account.Client, s.account.Source),
		"exampleQueries": []string{"resources | summarize count() by type", "resources | project id, type, location, name", "resourcecontainers | project id, name, location"},
		"exampleCalls":   []obj{{"tool": "azure_api_read", "path": prefix + "/resourceGroups", "apiVersion": "2021-04-01"}, {"tool": "azure_api_read", "path": prefix + "/providers/Microsoft.Web", "apiVersion": "2021-04-01"}, {"tool": "azure_api_change", "method": "POST", "path": prefix + "/resourceGroups/<group>/providers/Microsoft.Web/sites/<name>/restart", "apiVersion": "2023-12-01"}},
		"exampleMetrics": []string{"Percentage CPU", "Http5xx", "Requests", "AverageResponseTime", "cpu_percent", "node_cpu_usage_percentage"},
		"note":           "Resource Graph may lag by a few minutes. Use azure_api_read for live resource data."}
	if s.tenant != "" {
		out["tenant"] = s.tenant
	}
	if s.hasLogs() {
		out["logging"] = obj{"tools": []string{"logs_search", "logs_tail"}, "language": "KQL", "workspaces": s.workspaces, "applicationInsights": s.components, "exampleQueries": []string{"AppExceptions | where SeverityLevel >= 3", "ContainerLogV2 | where LogLevel == 'error'"}, "refused": "External sources, cross-resource functions and control commands"}
	}
	return gpp.DescribeConnectionResult{Value: raw(out)}, nil
}

func health(ctx context.Context, w worker.Session, p gpp.TestParams) gpp.HealthResult {
	start := time.Now()
	s, e := config(p.Connection)
	if e == nil {
		c := client{settings: s, w: w, ctx: ctx}
		_, e = c.readARM("/subscriptions/"+s.subs[0], subscriptionsAPI)
	}
	if e != nil {
		return gpp.HealthResult{State: "UNREACHABLE", Message: e.Error()}
	}
	return gpp.HealthResult{State: "HEALTHY", LatencyMs: time.Since(start).Milliseconds()}
}

func (c *client) subscriptions() (map[string]obj, error) {
	key := "tenant:" + c.account.Tenant
	if len(c.subs) > 0 {
		key = c.subs[0]
	}
	if e := c.quota(key, "Resource Manager", 300); e != nil {
		return nil, e
	}
	data, e := c.readARM("/subscriptions", subscriptionsAPI)
	if e != nil {
		return nil, e
	}
	result := map[string]obj{}
	for _, v := range list(data["value"]) {
		item := object(v)
		id := strings.ToLower(field(item, "subscriptionId"))
		if !guid.MatchString(id) || !strings.EqualFold(choose(field(item, "state"), "Enabled"), "Enabled") {
			continue
		}
		if tenant := field(item, "tenantId"); tenant != "" && c.account.TokenTenant() != "" && !strings.EqualFold(tenant, c.account.TokenTenant()) {
			continue
		}
		result[id] = item
	}
	return result, nil
}

func test(ctx context.Context, w worker.Session, p gpp.TestParams) gpp.TestResult {
	var result gpp.TestResult
	fail := func(code string, e error) gpp.TestResult {
		result.Error = &gpp.TestError{Code: "azure." + code, Message: e.Error()}
		result.Checks = append(result.Checks, gpp.TestCheck{Name: code, Detail: e.Error()})
		return result
	}
	s, e := config(p.Connection)
	if e != nil {
		return fail("config", e)
	}
	confirmation, e := s.account.Confirm(ctx, w)
	if e != nil {
		return fail("authentication", errAuth)
	}
	if confirmation != nil {
		result.NeedsConfirmation = confirmation
		return result
	}
	c := client{settings: s, ctx: ctx, w: w, setup: true}
	token, e := c.token(azureauth.ARM)
	tenant := s.account.TokenTenant()
	if e != nil || tenant == "" {
		return fail("authentication", errAuth)
	}
	result.Checks = append(result.Checks, gpp.TestCheck{Name: "sign-in", OK: true, Detail: tenant})
	start := time.Now()
	subscriptions, e := c.subscriptions()
	if e != nil {
		return fail("subscriptions", e)
	}
	result.LatencyMs = time.Since(start).Milliseconds()
	names := map[string]string{}
	for _, id := range s.subs {
		sub, ok := subscriptions[id]
		if !ok {
			return fail("subscription", errAccess)
		}
		names[id] = field(sub, "displayName")
	}
	result.Checks = append(result.Checks, gpp.TestCheck{Name: "subscriptions", OK: true, Ms: result.LatencyMs})
	if e := c.quota(s.subs[0], "Resource Graph", 45); e != nil {
		return fail("quota", e)
	}
	graph, e := c.arm("POST", graphPath, version(graphAPI), obj{"subscriptions": s.subs, "query": "resources | summarize count()", "options": obj{"resultFormat": "objectArray"}})
	if e != nil || !graph.ok() {
		return fail("graph", errAPI)
	}
	result.Checks = append(result.Checks, gpp.TestCheck{Name: "Resource Graph", OK: true})
	perm := &gpp.TestPermissions{Level: "READ", Read: "Reads " + strings.Join(s.subs, ", ") + " through Resource Manager, Resource Graph and Azure Monitor", Write: "None found"}
	for _, id := range s.subs {
		if e := c.quota(id, "Resource Manager", 300); e != nil {
			return fail("quota", e)
		}
		grants, e := c.readARM("/subscriptions/"+id+"/providers/Microsoft.Authorization/permissions", "2022-04-01")
		result.Checks = append(result.Checks, gpp.TestCheck{Name: "permissions " + id, OK: e == nil})
		if e != nil {
			perm.Level = "UNKNOWN"
			perm.Write = "Unknown"
			continue
		}
		for _, v := range list(grants["value"]) {
			grant := object(v)
			blocked := stringsOf(grant["notActions"])
			for _, name := range stringsOf(grant["actions"]) {
				lower := strings.ToLower(name)
				if slices.ContainsFunc(blocked, func(b string) bool { return strings.EqualFold(name, b) }) {
					continue
				}
				if lower == "*" || strings.HasSuffix(lower, "/write") || strings.HasSuffix(lower, "/action") || strings.HasSuffix(lower, "/delete") || strings.HasSuffix(lower, "/*") {
					if !slices.Contains(perm.Admin, name) && len(perm.Admin) < 20 {
						perm.Admin = append(perm.Admin, name)
					}
				}
			}
		}
	}
	hint := func(code, msg string) {
		result.Hints = append(result.Hints, gpp.TestHint{Severity: "INFO", Code: "azure." + code, Text: msg, Field: "/credentials"})
	}
	if len(perm.Admin) > 0 {
		perm.Level = "WRITE"
		perm.Write = "Can change resources with approval"
		hint("can-write", "This identity can change resources. Consider the Reader role for read-only work.")
	}
	if e := c.quota(s.subs[0], "Azure Monitor", 200); e != nil {
		return fail("quota", e)
	}
	q := version("2019-03-01")
	q.Set("pageCount", "1")
	alerts, e := c.arm("GET", "/subscriptions/"+s.subs[0]+"/providers/Microsoft.AlertsManagement/alerts", q, nil)
	result.Checks = append(result.Checks, gpp.TestCheck{Name: "alerts", OK: e == nil && alerts.ok()})
	if s.hasLogs() {
		if _, e := c.token(azureauth.LogAnalytics); e != nil {
			return fail("logs", errAuth)
		}
		result.Checks = append(result.Checks, gpp.TestCheck{Name: "Log Analytics sign-in", OK: true})
	}
	switch s.account.Source {
	case "clientSecret":
		if p.Connection.Env == gpp.EnvProd {
			hint("client-secret", "Consider a client certificate for production.")
		}
	case "cli":
		hint("cli", "Azure requests use your Azure CLI sign-in.")
	case "deviceCode":
		hint("device-sign-in", "Test the connection again after restarting to renew the device sign-in.")
	}
	identity := choose(s.account.Client, s.account.Source)
	application := s.account.Client
	if parts := strings.Split(token, "."); len(parts) == 3 {
		data, _ := base64.RawURLEncoding.DecodeString(parts[1])
		claims := object(decode(data))
		for _, key := range []string{"preferred_username", "upn", "unique_name", "name", "appid"} {
			if v := field(claims, key); v != "" {
				identity = v
				break
			}
		}
		application = choose(field(claims, "appid"), application)
	}
	label := fmt.Sprintf("%d subscriptions", len(s.subs))
	if len(s.subs) == 1 {
		label = names[s.subs[0]]
	}
	result.OK, result.ServerVersion, result.Identity, result.Permissions = true, "Azure Resource Manager · "+s.account.Cloud, identity, perm
	result.Details = raw(obj{"tenant": tenant, "account": identity, "application": application, "subscriptions": names})
	result.MetadataUpdate = raw(obj{"serverVersion": "Azure · " + s.account.Cloud + " · " + label, "tenant": tenant})
	return result
}

func suggest(ctx context.Context, w worker.Session, p gpp.SuggestParams) gpp.Suggestions {
	m := object(decode(p.Connection.Config))
	chosen := stringsOf(m["subscriptions"])
	source := choose(str(at(m, "credentials", "source")), "cli")
	if p.Scope != gpp.SuggestScopeService {
		return azureauth.LocalSubscriptions(w, source, chosen)
	}
	if source == "cli" {
		return gpp.Suggestions{Notes: []string{"Use Test connection for Azure CLI sign-in."}}
	}
	a, e := azureauth.New(p.Connection, field(m, "cloud"), "/credentials")
	if e != nil {
		return gpp.Suggestions{Notes: []string{errConfig.Error()}}
	}
	c := client{ctx: ctx, w: w, setup: true, settings: settings{account: a, subs: chosen}}
	subs, e := c.subscriptions()
	if e != nil {
		return gpp.Suggestions{Notes: []string{e.Error()}}
	}
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	add := func(ptr, id, label, detail string) {
		f := out.Fields[ptr]
		f.Complete = true
		f.Source = "Azure"
		f.Options = append(f.Options, gpp.SuggestedOption{Value: id, Label: label, Detail: detail})
		out.Fields[ptr] = f
	}
	for id, item := range subs {
		add("/subscriptions", id, field(item, "displayName"), "")
	}
	if len(chosen) == 0 && len(subs) == 1 {
		f := out.Fields["/subscriptions"]
		f.Value = f.Options[0].Value
		out.Fields["/subscriptions"] = f
		chosen = []string{f.Value}
	}
	for _, sub := range chosen {
		if subs[sub] == nil || !c.timeLeft() {
			continue
		}
		for _, kind := range []struct{ key, path, api string }{{"/logAnalyticsWorkspaces", "Microsoft.OperationalInsights/workspaces", "2023-09-01"}, {"/applicationInsights", "Microsoft.Insights/components", "2020-02-02"}} {
			if c.quota(sub, "Resource Manager", 300) != nil {
				continue
			}
			data, err := c.readARM("/subscriptions/"+sub+"/providers/"+kind.path, kind.api)
			if err != nil {
				continue
			}
			for _, v := range list(data["value"]) {
				item := object(v)
				id := field(item, "id")
				if kind.key == "/logAnalyticsWorkspaces" {
					id = str(at(item, "properties", "customerId"))
					if !guid.MatchString(id) {
						continue
					}
				} else if resource := parseID(id); resource.sub != sub || resource.typ != "microsoft.insights/components" {
					continue
				}
				add(kind.key, id, field(item, "name"), field(item, "location"))
			}
		}
	}
	for _, f := range out.Fields {
		slices.SortFunc(f.Options, func(a, b gpp.SuggestedOption) int { return strings.Compare(a.Label, b.Label) })
	}
	return out
}
