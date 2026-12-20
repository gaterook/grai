package azure

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/azureauth"
	"github.com/gaterook/grai/workers/logs"
)

var toolNames = strings.Fields("azure_describe azure_api_read azure_api_change azure_monitor azure_storage_read azure_storage_change azure_servicebus_read azure_servicebus_change azure_keyvault_read azure_queue_send azure_table_change azure_servicebus_send azure_appconfig_read azure_appconfig_change logs_search logs_tail")
var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var logDriver = logs.AzureMonitorDriver()

func Drivers() map[string]worker.Driver {
	return map[string]worker.Driver{"cosmosdb": cosmosDriver(), "azure": {
		Tools: toolNames, Supports: supports, EndpointTools: definitions, Classify: classify, Preview: preview, Prepare: prepare, Execute: execute, Test: test, Health: health, Suggest: suggest, Describe: describe, Masked: true, Quota: true,
	}}
}
func logTool(tool string) bool   { return tool == "logs_search" || tool == "logs_tail" }
func logName(tool string) string { return "azure_" + tool }
func supports(p gpp.SupportsToolParams) gpp.SupportsToolResult {
	cfg := object(decode(p.Connection.Config))
	var out gpp.SupportsToolResult
	for _, tool := range p.Tools {
		if slices.Contains(toolNames, tool) && (!logTool(tool) || len(list(cfg["logAnalyticsWorkspaces"]))+len(list(cfg["applicationInsights"])) > 0) {
			out.Supported = append(out.Supported, tool)
		}
	}
	return out
}
func definitions(p gpp.ToolsParams, tools []gpp.ToolDefinition) ([]gpp.ToolDefinition, error) {
	var lines, ids []string
	connections := slices.Clone(p.Endpoint.Connections)
	slices.SortFunc(connections, func(a, b gpp.ConnectionConfig) int { return strings.Compare(a.Name, b.Name) })
	for _, c := range connections {
		s, e := config(c)
		if e != nil {
			continue
		}
		lines = append(lines, c.Name+": "+strings.Join(s.subs, ", ")+" ("+s.account.Cloud+")")
		ids = append(ids, s.subs...)
	}
	if len(lines) == 0 {
		return tools, nil
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	out := slices.Clone(tools)
	for i, t := range out {
		if logTool(t.Name) {
			continue
		}
		out[i].Description += " Subscriptions: " + strings.Join(lines, "; ") + "."
		schema := object(decode(t.InputSchema))
		if sub := object(at(schema, "properties", "subscription")); sub != nil {
			sub["enum"] = ids
			out[i].InputSchema = raw(schema)
		}
	}
	return out, nil
}

type action struct {
	client
	tool, method, op, sub, owner, location, entity, service string
	path                                                    resource
	args, facts                                             obj
	mutable, data, secretPath                               bool
	limit                                                   int
	query                                                   url.Values
	monitor                                                 window
}

func (a *action) address(value string) string {
	r := parseID(value)
	if r.sub == "" {
		return "azure_path"
	}
	if !slices.Contains(a.subs, r.sub) {
		return "subscription"
	}
	if rule := a.check(r); rule != "" {
		return rule
	}
	a.path = r
	a.sub = r.sub
	return ""
}
func parse(cfg gpp.ConnectionConfig, tool string, input json.RawMessage, view gpp.PolicyView) (*action, string) {
	s, e := config(cfg)
	if e != nil {
		return nil, "config_invalid"
	}
	if !slices.Contains(toolNames, tool) {
		return nil, "unknown_tool"
	}
	a := &action{client: client{settings: s, policy: cloudPolicy(cfg, view)}, tool: tool, args: object(decode(input)), facts: obj{}}
	if view.Limits != nil {
		a.limits = *view.Limits
	}
	if a.args == nil {
		return nil, "bad_input"
	}
	a.op = field(a.args, "action")
	a.sub = strings.ToLower(field(a.args, "subscription"))
	if a.sub != "" && !slices.Contains(s.subs, a.sub) {
		return nil, "subscription"
	}
	if a.sub == "" && len(s.subs) == 1 {
		a.sub = s.subs[0]
	}
	a.limit = max(1, min(number(a.args["limit"], 50), a.MaxItems))
	a.mutable = strings.HasSuffix(tool, "_change") || strings.HasSuffix(tool, "_send")
	var rule string
	switch tool {
	case "logs_search", "logs_tail":
		if !s.hasLogs() {
			rule = "no_log_sources"
		} else if a.restricted() {
			rule = "log_scope"
		}
	case "azure_api_read", "azure_api_change":
		rule = a.parseARM()
	case "azure_describe":
		rule = a.parseGraph()
	case "azure_monitor":
		rule = a.parseMonitor()
	case "azure_storage_read", "azure_storage_change":
		rule = a.parseStorage()
	case "azure_servicebus_read", "azure_servicebus_change":
		rule = a.parseBus()
	case "azure_keyvault_read":
		rule = a.parseVault()
	default:
		a.data = true
		rule = a.parseData()
	}
	return a, rule
}

func (a *action) logView(p gpp.PolicyView) gpp.PolicyView {
	l := a.limits
	if l.MaxLines == 0 || l.MaxLines > a.MaxItems {
		l.MaxLines = a.MaxItems
	}
	p.Limits = &l
	p.Section = raw(obj{"defaultLimit": a.MaxItems})
	return p
}
func reason(rule string) string {
	switch rule {
	case "config_invalid":
		return errConfig.Error()
	case "azure_secret_action":
		return "Azure credential and secret retrieval actions are forbidden."
	case "not_a_read":
		return "This operation changes Azure. Use azure_api_change with an exact approval."
	case "is_a_read":
		return "Use azure_api_read for a read-only operation."
	case "request_too_large":
		return errLimit.Error()
	case "log_scope":
		return "Cloud service, location and resource restrictions cannot be enforced on log entries."
	case "no_log_sources":
		return "Choose a Log Analytics workspace or Application Insights component."
	case "sensitive_service", "service_not_allowed", "subscription", "resource_not_allowed":
		return errAccess.Error()
	case "azure_path":
		return "Supply a complete ARM path under a configured subscription without a host, query or encoded characters."
	}
	return errInput.Error()
}
func classify(p gpp.ClassifyParams) gpp.Classification {
	a, r := parse(p.Connection, p.Call.Tool, p.Call.Arguments, p.Policy)
	if r != "" {
		return gpp.Classification{Kind: gpp.ClassificationDeny, RuleID: p.Policy.Rule(r), Reason: reason(r)}
	}
	if logTool(a.tool) {
		p.Connection = a.logs()
		p.Call.Tool = logName(a.tool)
		p.Policy = a.logView(p.Policy)
		return logDriver.Classify(p)
	}
	if a.mutable {
		return gpp.Classification{Kind: gpp.ClassificationMutation, Reason: a.tool + " changes the selected Azure resource.", Facts: raw(a.facts)}
	}
	return gpp.Classification{Kind: gpp.ClassificationRead}
}

func (a *action) preview(target obj) gpp.ActionPreview {
	payload := obj{"tool": a.tool, "arguments": a.args, "connectionId": a.cfg.ID, "version": a.cfg.Version}
	if target != nil {
		payload["target"] = target
	}
	shown := a.args
	if target != nil {
		shown = obj{"arguments": a.args, "target": target}
	}
	preview := gpp.ActionPreview{Kind: "JSON", Language: "json", Text: string(raw(shown)), Target: a.cfg.Name + " · " + strings.Join(a.subs, ", ") + " · " + a.account.Cloud, Summary: a.tool + " on " + a.cfg.Name, Payload: raw(payload), AuditFacets: map[string]string{}}
	for k, v := range a.facts {
		preview.AuditFacets[k] = str(v)
	}
	if a.sub != "" {
		preview.Fields = append(preview.Fields, gpp.ActionField{Label: "Subscription", Value: a.sub})
	}
	if a.path.path != "" {
		preview.Fields = append(preview.Fields, gpp.ActionField{Label: "Resource", Value: a.path.path})
	}
	if a.tool == "azure_api_read" || a.tool == "azure_api_change" {
		preview.Kind, preview.Language = "HTTP", "http"
		preview.Text = a.method + " " + a.account.Base(azureauth.ARM) + encoded(a.path.path) + "?" + a.query.Encode() + "\nAuthorization: Bearer ‹masked›"
		if a.args["body"] != nil {
			preview.Text += "\n\n" + string(raw(a.args["body"]))
		}
		preview.Summary = a.method + " " + a.path.path
	}
	if a.tool == "azure_storage_change" {
		a.storagePreview(&preview)
	}
	if a.tool == "azure_servicebus_change" {
		preview.Warnings = []string{"Resubmission sends a copy before removing each dead letter. A failure after sending may leave both copies."}
	}
	return preview
}
func preview(p gpp.DescribeActionParams) gpp.ActionPreview {
	if logTool(p.Call.Tool) {
		if s, e := config(p.Connection); e == nil {
			p.Connection = s.logs()
			p.Call.Tool = logName(p.Call.Tool)
			return logDriver.Preview(p)
		}
	}
	a, r := parse(p.Connection, p.Call.Tool, p.Call.Arguments, gpp.PolicyView{})
	if r != "" {
		return gpp.ActionPreview{Kind: "JSON", Language: "json", Text: string(p.Call.Arguments), Summary: reason(r)}
	}
	return a.preview(nil)
}
func prepare(ctx context.Context, w worker.Session, p gpp.PrepareParams) (gpp.PreparedAction, error) {
	p.Policy.Limits = &p.Limits
	a, r := parse(p.Connection, p.Call.Tool, p.Call.Arguments, p.Policy)
	if r != "" {
		return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: reason(r)}, nil
	}
	a.ctx, a.w = ctx, w
	var target obj
	if a.mutable && a.data {
		var err error
		target, err = a.resolve()
		if err != nil {
			return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: err.Error()}, nil
		}
	}
	show := a.preview(target)
	if logTool(a.tool) {
		show = preview(gpp.DescribeActionParams{Call: p.Call, Connection: p.Connection})
	}
	return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &show}, nil
}

func execute(ctx context.Context, w worker.Session, p gpp.ExecuteParams) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	args := p.Arguments
	var approved obj
	if p.Approved && len(p.ApprovedPayload) > 0 {
		approved = object(decode(p.ApprovedPayload))
		if approved["tool"] != p.Tool || object(approved["arguments"]) == nil {
			return empty, errApproval
		}
		args = raw(approved["arguments"])
	}
	p.Policy.Limits = &p.Limits
	a, r := parse(p.Connection, p.Tool, args, p.Policy)
	if r != "" {
		return empty, worker.PublicError(reason(r))
	}
	if a.mutable && (approved == nil || approved["connectionId"] != p.Connection.ID || fmt.Sprint(approved["version"]) != fmt.Sprint(p.Connection.Version) || a.data && p.ApprovalID == "") {
		return empty, errApproval
	}
	a.ctx, a.w = watchMasking(ctx), w
	if a.tool == "logs_search" || a.tool == "logs_tail" {
		p.Connection = a.logs()
		p.Tool = logName(a.tool)
		p.Policy = a.logView(p.Policy)
		p.Limits = *p.Policy.Limits
		return logDriver.Execute(ctx, w, p)
	}
	res, e := a.run(approved)
	if e == nil && !a.mutable && maskingStopped(a.ctx) {
		// Masking stops when the call ends and masks what it has not read,
		// so such a read reports the end of the call, not an answer with
		// parts hidden. A read masked in full keeps its answer, however
		// late it is. A change was sent: its answer shows its outcome, and
		// an error would invite sending it again, so it stays, with a note
		// (see callARM).
		return empty, ctx.Err()
	}
	return res, e
}

// run runs an Azure tool other than the log tools.
func (a *action) run(approved obj) (gpp.ToolResult, error) {
	switch a.tool {
	case "azure_describe":
		return a.graph()
	case "azure_api_read", "azure_api_change":
		return a.callARM()
	case "azure_monitor":
		return a.runMonitor()
	case "azure_storage_read", "azure_storage_change":
		return a.runStorage()
	case "azure_servicebus_read", "azure_servicebus_change":
		return a.runBus()
	case "azure_keyvault_read":
		return a.runVault()
	default:
		return a.transfer(object(approved["target"]))
	}
}
func subset(m obj, fields ...string) obj {
	if m == nil {
		return obj{}
	}
	out := maps.Clone(m)
	for k := range out {
		if !slices.Contains(fields, k) {
			delete(out, k)
		}
	}
	return out
}
