package logs

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

// Saved "logs" connections have stable shared tool names. Keep those names
// for approvals, cursors and endpoint policy while selecting a single backend
// using only the connection configuration.
func legacy() worker.Driver {
	drivers := map[string]worker.Driver{
		"loki": loki(), "cloudwatch": watchDriver(), "gcp-logging": googleDriver(), "azure-monitor": azureDriver(), "opensearch": search("opensearch"),
	}
	scoped := cloud("opensearch", legacySearch)
	tools := []string{"logs_search", "logs_tail", "logs_context", "logs_patterns", "logs_fields", "logs_field_values", "opensearch_indices", "opensearch_query", "opensearch_request"}
	route := func(cfg *gpp.ConnectionConfig, tool string) (worker.Driver, string, bool) {
		if cfg.Type != "logs" {
			return worker.Driver{}, "", false
		}
		m := object(decode(cfg.Config))
		name := field(m, "backend")
		d, ok := drivers[name]
		if !ok {
			return worker.Driver{}, "", false
		}
		if name != "opensearch" {
			cfg.Type = name
		}
		if tool == "" {
			return d, "", true
		}
		if !slices.Contains(tools, tool) {
			return d, "", false
		}
		if strings.HasPrefix(tool, "opensearch_") {
			access := getOr(m, "apiAccess", "full")
			return d, tool, name == "opensearch" && (access == "full" || access == "logs" && tool == "opensearch_indices")
		}
		switch name {
		case "loki":
			if tool == "logs_fields" {
				return d, "loki_labels", true
			}
			if tool == "logs_field_values" {
				return d, "loki_label_values", true
			}
		case "opensearch":
			if tool != "logs_fields" && tool != "logs_field_values" {
				d = scoped
			}
		}
		internal := logPrefix(name) + strings.TrimPrefix(tool, "logs")
		return d, internal, slices.Contains(d.Tools, internal)
	}
	unsupported := worker.PublicError("This log connection does not support the selected operation.")
	return worker.Driver{
		Tools: tools, Masked: true, Quota: true,
		EndpointTools: func(_ gpp.ToolsParams, all []gpp.ToolDefinition) ([]gpp.ToolDefinition, error) { return all, nil },
		Supports: func(x gpp.SupportsToolParams) gpp.SupportsToolResult {
			result := gpp.SupportsToolResult{Supported: []string{}}
			for _, tool := range x.Tools {
				cfg := x.Connection
				if _, _, ok := route(&cfg, tool); ok {
					result.Supported = append(result.Supported, tool)
				}
			}
			return result
		},
		Classify: func(x gpp.ClassifyParams) gpp.Classification {
			d, tool, ok := route(&x.Connection, x.Call.Tool)
			if !ok {
				return deny(x.Policy, "unsupported_tool", unsupported.Error())
			}
			x.Call.Tool = tool
			return d.Classify(x)
		},
		Preview: func(x gpp.DescribeActionParams) gpp.ActionPreview {
			original := x.Call.Tool
			d, tool, ok := route(&x.Connection, original)
			if !ok {
				return invalidPreview(x)
			}
			x.Call.Tool = tool
			out := d.Preview(x)
			if strings.HasPrefix(out.Summary, tool+" on ") {
				out.Summary = original + strings.TrimPrefix(out.Summary, tool)
			}
			if strings.HasPrefix(out.Text, tool+" ·") {
				out.Text = original + strings.TrimPrefix(out.Text, tool)
			}
			return out
		},
		Execute: func(ctx context.Context, s worker.Session, x gpp.ExecuteParams) (gpp.ToolResult, error) {
			d, tool, ok := route(&x.Connection, x.Tool)
			if !ok {
				return gpp.ToolResult{}, unsupported
			}
			x.Tool = tool
			return d.Execute(ctx, s, x)
		},
		Test: func(ctx context.Context, s worker.Session, x gpp.TestParams) gpp.TestResult {
			d, _, ok := route(&x.Connection, "")
			if !ok {
				return testFailure(gpp.TestResult{}, "config", unsupported)
			}
			if x.Connection.Type == "logs" && field(object(decode(x.Connection.Config)), "apiAccess") == "logs" {
				return testScoped(ctx, s, x)
			}
			return d.Test(ctx, s, x)
		},
		Health: func(ctx context.Context, s worker.Session, x gpp.TestParams) gpp.HealthResult {
			d, _, ok := route(&x.Connection, "")
			if !ok {
				return gpp.HealthResult{State: "UNREACHABLE", Message: unsupported.Error()}
			}
			return d.Health(ctx, s, x)
		},
		Suggest: func(ctx context.Context, s worker.Session, x gpp.SuggestParams) gpp.Suggestions {
			d, _, ok := route(&x.Connection, "")
			if !ok {
				return gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}, Notes: []string{"Select a log backend."}}
			}
			return d.Suggest(ctx, s, x)
		},
		DiscoverProjects: func(ctx context.Context, s worker.Session, x gpp.TestParams) gpp.TestResult {
			d, _, ok := route(&x.Connection, "")
			if !ok || x.Connection.Type != "gcp-logging" {
				return noProjects(ctx, s, x)
			}
			return d.DiscoverProjects(ctx, s, x)
		},
		Describe: func(ctx context.Context, s worker.Session, x gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
			d, _, ok := route(&x.Connection, "")
			if !ok {
				return gpp.DescribeConnectionResult{}, unsupported
			}
			m := object(decode(x.Connection.Config))
			if x.Connection.Type == "logs" && field(m, "apiAccess") == "logs" {
				return describeScoped(ctx, s, x)
			}
			out, e := d.Describe(ctx, s, x)
			if e != nil {
				return out, e
			}
			return legacyDescription(out.Value, x, m)
		},
	}
}

// legacyDescription adds the fields of saved "logs" connections to the
// description of their backend. Encoded again, a description can grow past the
// JSON budget although the backend's answer was within it: it is then refused.
func legacyDescription(value json.RawMessage, x gpp.DescribeConnectionParams, m obj) (gpp.DescribeConnectionResult, error) {
	v, e := parse(value)
	if e != nil {
		return gpp.DescribeConnectionResult{}, e
	}
	data := object(v)
	if data == nil {
		return gpp.DescribeConnectionResult{}, worker.PublicError("The connection description could not be read.")
	}
	switch x.Connection.Type {
	case "logs":
		data["scope"] = "Server permissions control REST targets. Configured log index patterns and filters apply to log tools."
		data["sources"] = texts(m["indices"])
		if m["indices"] == nil {
			data["sources"] = []string{"*"}
		}
	case "azure-monitor":
		data["sources"] = append(texts(m["workspaces"]), texts(m["applicationInsights"])...)
	case "gcp-logging":
		data["sources"] = texts(m["resourceNames"])
	case "cloudwatch":
		data["sources"] = texts(m["logGroups"])
	}
	data["discovery"] = "Use logs_fields and logs_field_values for this log source."
	data["tailWaitsUpToSeconds"] = min(8, max(0, x.Limits.ToolTimeoutMs/1000-2))
	return gpp.DescribeConnectionResult{Value: raw(data)}, nil
}
