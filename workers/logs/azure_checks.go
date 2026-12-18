package logs

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/azureauth"
)

func azureDriver() worker.Driver {
	d := cloud("azure-monitor", azureSettings)
	d.Test = testAzure
	d.Suggest = suggestAzure
	d.Health = func(ctx context.Context, s worker.Session, x gpp.TestParams) gpp.HealthResult {
		start := time.Now()
		cfg, e := azureSettings(x.Connection)
		if e == nil {
			e = cfg.cloud.(*azureMonitor).authorize(ctx, s, true)
		}
		return health(start, e)
	}
	d.Describe = func(ctx context.Context, s worker.Session, x gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
		cfg, e := azureSettings(x.Connection)
		if e != nil {
			return gpp.DescribeConnectionResult{}, e
		}
		c := cfg.cloud.(*azureMonitor)
		return gpp.DescribeConnectionResult{Value: raw(obj{
			"backend": "azure-monitor", "title": "Azure Monitor Logs", "language": "KQL", "example": "AppExceptions | where SeverityLevel >= 3", "workspaces": append([]string{}, c.workspaces...), "applicationInsights": append([]string{}, c.components...),
			"timeColumn":           "TimeGenerated in workspaces, timestamp in Application Insights components",
			"examples":             []string{"AppExceptions | where SeverityLevel >= 3 | project TimeGenerated, ProblemId, OuterMessage", "ContainerLogV2 | where LogLevel == 'error' | project TimeGenerated, PodName, LogMessage", "AzureDiagnostics | where Category == 'FunctionAppLogs'", "requests | where success == false", "AppRequests | summarize failures = countif(Success == false) by bin(TimeGenerated, 5m)"},
			"refused":              "Cross-resource calls, external data, plugins that call other services and control commands",
			"tailWaitsUpToSeconds": min(8, max(0, x.Limits.ToolTimeoutMs/1000-2)),
			"discovery":            "azure_logs_fields lists tables and columns. azure_logs_field_values counts column values.",
		})}, nil
	}
	return d
}

func testAzure(ctx context.Context, s worker.Session, x gpp.TestParams) gpp.TestResult {
	var out gpp.TestResult
	cfg, e := azureSettings(x.Connection)
	if e != nil {
		return testFailure(out, "config", e)
	}
	c := cfg.cloud.(*azureMonitor)
	start := time.Now()
	decision, e := c.a.Confirm(ctx, s)
	step := "sign-in"
	if c.a.Source == "cli" {
		step = "Azure CLI"
	}
	detail := "ready"
	if decision != nil {
		detail = "waiting for you"
	}
	addCheck(&out, start, step, detail, e)
	if e != nil {
		return testFailure(out, "logs.authentication", e)
	}
	if decision != nil {
		out.NeedsConfirmation = decision
		return out
	}
	start = time.Now()
	e = c.authorize(ctx, s, false)
	tenant := c.a.TokenTenant()
	addCheck(&out, start, "token", tenant, e)
	if e != nil {
		return testFailure(out, "logs.authentication", e)
	}
	if !guid.MatchString(tenant) {
		return testFailure(out, "logs.azure-tenant", worker.PublicError("The token must identify the Azure tenant."))
	}
	for _, name := range cfg.sources {
		start = time.Now()
		_, e = c.query(ctx, s, name, obj{"query": "print gaterook = 1", "timespan": "PT5M"})
		addCheck(&out, start, name, "query allowed", e)
		if e != nil {
			return testFailure(out, "logs.refused", e)
		}
		if out.LatencyMs == 0 {
			out.LatencyMs = max(1, time.Since(start).Milliseconds())
		}
	}
	if c.a.Source == "clientSecret" && cfg.cfg.Env == gpp.EnvProd {
		out.Hints = append(out.Hints, gpp.TestHint{Severity: "WARNING", Code: "logs.azure-client-secret", Field: "/credentials/source", Text: "Use a certificate to avoid long-lived passwords in production."})
	}
	if c.a.Source == "deviceCode" {
		out.Hints = append(out.Hints, gpp.TestHint{Severity: "INFO", Code: "logs.azure-device-sign-in", Field: "/credentials/source", Text: "Test the connection again after restarting Grai to renew the device sign-in."})
	}
	out.OK = true
	out.Identity = c.a.Client
	if out.Identity == "" {
		out.Identity = c.a.Source
	}
	out.ServerVersion = "Log Analytics query API · " + c.a.Cloud
	out.Permissions = &gpp.TestPermissions{Level: "READ", Read: "Queries " + strings.Join(cfg.sources, ", "), Write: "None"}
	out.MetadataUpdate = raw(obj{"serverVersion": "Azure Monitor Logs · " + c.a.Cloud, "tenant": tenant})
	return out
}

const resourceGraph = "resources | where type =~ 'microsoft.operationalinsights/workspaces' or type =~ 'microsoft.insights/components' | project id, name, type, location, subscriptionId, resourceGroup, customerId = tostring(properties.customerId) | order by name asc"

func suggestAzure(ctx context.Context, s worker.Session, x gpp.SuggestParams) gpp.Suggestions {
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	m := object(decode(x.Connection.Config))
	if x.Scope != gpp.SuggestScopeService {
		return azureauth.Local(s, getOr(object(m["credentials"]), "source", "cli"))
	}
	if _, e := cloudSettings("azure-monitor", x.Connection); e != nil {
		out.Notes = []string{e.Error()}
		return out
	}
	a, e := azureauth.New(x.Connection, field(m, "cloud"), "/credentials")
	if e != nil {
		out.Notes = []string{"Select an Azure tenant and credentials."}
		return out
	}
	token, e := a.Token(ctx, s, azureauth.ARM)
	if e != nil {
		out.Notes = []string{"Run Test connection to confirm the Azure sign-in."}
		return out
	}
	base := a.Base(azureauth.ARM)
	list, e := azureAPI(ctx, s, base+"/subscriptions?api-version=2022-12-01", token, nil)
	if e != nil {
		out.Notes = []string{e.Error()}
		return out
	}
	names := map[string]string{}
	ids := []string{}
	complete := field(list, "nextLink") == ""
	for _, v := range array(list["value"]) {
		item := object(v)
		id := strings.ToLower(field(item, "subscriptionId"))
		if !guid.MatchString(id) || getOr(item, "state", "Enabled") != "Enabled" {
			continue
		}
		if len(ids) >= 200 {
			complete = false
			break
		}
		ids = append(ids, id)
		names[id] = getOr(item, "displayName", id)
	}
	if len(ids) == 0 {
		out.Notes = []string{"No enabled Azure subscriptions found. Enter workspace IDs manually."}
		return out
	}
	data, e := azureAPI(ctx, s, base+"/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01", token, obj{"subscriptions": ids, "query": resourceGraph, "options": obj{"$top": 400, "resultFormat": "objectArray"}})
	if e != nil {
		out.Notes = []string{e.Error()}
		return out
	}
	complete = complete && field(data, "$skipToken") == ""
	groups := map[string][]gpp.SuggestedOption{"/workspaces": {}, "/applicationInsights": {}}
	for _, v := range array(data["data"]) {
		r := object(v)
		sub := strings.ToLower(field(r, "subscriptionId"))
		if names[sub] == "" {
			continue
		}
		key, id := "", ""
		switch strings.ToLower(field(r, "type")) {
		case "microsoft.operationalinsights/workspaces":
			key = "/workspaces"
			id = strings.ToLower(field(r, "customerId"))
			if !guid.MatchString(id) {
				continue
			}
		case "microsoft.insights/components":
			key = "/applicationInsights"
			id = "/subscriptions/" + sub + "/resourceGroups/" + field(r, "resourceGroup") + "/providers/Microsoft.Insights/components/" + field(r, "name")
			if !allowedComponent(id) {
				continue
			}
		default:
			continue
		}
		if len(groups[key]) >= 200 {
			complete = false
			continue
		}
		detail := names[sub]
		if region := field(r, "location"); region != "" {
			detail = region + " · " + detail
		}
		groups[key] = append(groups[key], gpp.SuggestedOption{Value: id, Label: cut(clean(field(r, "name")), 256), Detail: cut(clean(detail), 256)})
	}
	for key, options := range groups {
		out.Fields[key] = gpp.SuggestedField{Source: "your Azure subscriptions", Complete: complete, Options: options}
	}
	out.Notes = []string{fmt.Sprintf("Found %d workspaces and %d Application Insights components in %d subscriptions.", len(groups["/workspaces"]), len(groups["/applicationInsights"]), len(names))}
	return out
}

// AzureMonitorDriver exposes the standalone log tools to the Azure resource worker.
func AzureMonitorDriver() worker.Driver { return azureDriver() }
