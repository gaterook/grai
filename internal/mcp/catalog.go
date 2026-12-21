package mcp

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/ops"
)

// GateRook's auto mode counts unique connector definitions, excluding gateway tools.
const (
	maxListedTools     = 40
	maxDefinitionBytes = 100 * 1024
	maxPopularTools    = 10
)

var directToolName = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,128}$`)

type connectorCatalog struct {
	tools   []ops.ToolSummary
	listed  map[string]mcpToolDef
	compact bool
}

func (s *Session) catalog(ctx context.Context) (*connectorCatalog, error) {
	tools, err := s.engine.ModelTools(ctx, s.clientName, s.endpointSlug, ops.ToolFilter{})
	if err != nil {
		return nil, err
	}
	c := &connectorCatalog{tools: tools, listed: map[string]mcpToolDef{}}
	groups := make(map[string][]ops.ToolSummary)
	for _, tool := range tools {
		groups[tool.ToolName] = append(groups[tool.ToolName], tool)
	}
	reserved := make(map[string]bool)
	for _, d := range gatewayTools {
		reserved[d.Name] = true
	}

	// Build the small list once. For a high tool count, only materialize popular schemas.
	used := 0
	add := func(name string) bool {
		if reserved[name] || len(groups[name]) == 0 {
			return true
		}
		def, ok := directDefinition(groups[name])
		if !ok {
			// Conflicting definitions stay available through find_tools.
			return true
		}
		n := modelBytes(def)
		if used+n > maxDefinitionBytes {
			return false
		}
		used += n
		c.listed[name] = def
		return true
	}
	c.compact = len(groups) > maxListedTools
	if !c.compact {
		for name := range groups {
			if !add(name) {
				c.compact = true
				break
			}
		}
	}
	if c.compact {
		clear(c.listed)
		used = 0
		// Popularity only affects convenience. On an audit read failure, keep search available.
		popular, _ := s.engine.Store().MostCalledTools(ctx, s.endpointSlug)
		for _, name := range popular {
			if len(c.listed) >= maxPopularTools {
				break
			}
			add(name)
		}
	}
	return c, nil
}

func modelBytes(def mcpToolDef) int {
	schema, err := canonical.Marshal(def.InputSchema)
	if err != nil {
		return maxDefinitionBytes + 1
	}
	return len(def.Name) + len(def.Title) + len(def.Description) + len(schema)
}

// A single direct name must have one unambiguous contract across all connections.
// The wrappers remain available when schemas disagree or an upstream argument
// already uses the routing field.
func directDefinition(group []ops.ToolSummary) (mcpToolDef, bool) {
	first := group[0]
	if !directToolName.MatchString(first.ToolName) {
		return mcpToolDef{}, false
	}
	external := first.ConnectorType == "mcp-server"
	labels := make([]string, 0, len(group))
	readOnly := true
	for _, t := range group {
		if t.Title != first.Title || t.Description != first.Description || (t.ConnectorType == "mcp-server") != external || !bytes.Equal(t.InputSchema, first.InputSchema) {
			return mcpToolDef{}, false
		}
		readOnly = readOnly && t.ReadOnlyHint && !t.RequiresReview
		labels = append(labels, fmt.Sprintf("%s (%s, %s, %s)", t.ConnectionName, t.ConnectorType, t.Env, t.Mode))
	}
	value, err := canonical.DecodeValue(first.InputSchema)
	schema, ok := value.(map[string]any)
	if err != nil || !ok || schema["type"] != "object" {
		return mcpToolDef{}, false
	}
	props, ok := schema["properties"].(map[string]any)
	if !ok {
		return mcpToolDef{}, false
	}
	_, hasConnection := props["connection"]
	if external {
		if hasConnection {
			return mcpToolDef{}, false
		}
		// Adding a required property can invalidate constraints on the root object.
		for _, key := range []string{"$ref", "$dynamicRef", "allOf", "anyOf", "oneOf", "not", "if", "const", "enum",
			"maxProperties", "minProperties", "propertyNames", "patternProperties", "dependencies", "dependentRequired", "dependentSchemas"} {
			if _, constrained := schema[key]; constrained {
				return mcpToolDef{}, false
			}
		}
		props["connection"] = strProp("GRAI connection name")
		required, _ := schema["required"].([]any)
		schema["required"] = append(required, "connection")
	} else if !hasConnection {
		return mcpToolDef{}, false
	}
	slices.Sort(labels)
	return mcpToolDef{
		Name: first.ToolName, Title: first.Title, InputSchema: schema,
		Description: strings.TrimSpace(first.Description + " Connections: " + strings.Join(labels, ", ") + "."),
		Annotations: map[string]any{"readOnlyHint": readOnly},
	}, true
}

func (c *connectorCatalog) reach() string {
	counts := map[string]int{}
	for _, t := range c.tools {
		if _, ok := c.listed[t.ToolName]; !ok {
			counts[t.ConnectionName]++
		}
	}
	names := make([]string, 0, len(counts))
	for name := range counts {
		names = append(names, name)
	}
	slices.SortFunc(names, func(a, b string) int {
		return cmp.Or(cmp.Compare(counts[b], counts[a]), strings.Compare(a, b))
	})
	var parts []string
	rest := 0
	for i, name := range names {
		if i < 8 {
			parts = append(parts, fmt.Sprintf("%d on %s", counts[name], name))
		} else {
			rest += counts[name]
		}
	}
	if rest > 0 {
		parts = append(parts, fmt.Sprintf("%d on %d more connections", rest, len(names)-8))
	}
	return strings.Join(parts, ", ")
}

func (s *Session) handleToolsList(ctx context.Context) map[string]any {
	tools := slices.Clone(gatewayTools)
	if !s.engine.SharingActive() {
		tools = slices.DeleteFunc(tools, func(def mcpToolDef) bool {
			return def.Name == "list_shared_tools" || def.Name == "call_shared_tool"
		})
	}
	if !s.supportsUI {
		tools = slices.DeleteFunc(tools, func(def mcpToolDef) bool { return appOnlyTools[def.Name] })
	}
	s.advertised = make(map[string]bool)
	if c, err := s.catalog(ctx); err == nil {
		if reach := c.reach(); reach != "" {
			for i := range tools {
				if tools[i].Name == "find_tools" {
					tools[i].Description += " Additional tools: " + reach + "."
				}
			}
		}
		base := len(tools)
		for name, def := range c.listed {
			s.advertised[name] = true
			tools = append(tools, def)
		}
		slices.SortFunc(tools[base:], func(a, b mcpToolDef) int { return strings.Compare(a.Name, b.Name) })
	}
	return map[string]any{"tools": tools}
}

// The direct form can outlive a list change. Recheck the current targets and use
// the same policy, approval, masking and audit path as call_tool.
func (s *Session) callDirect(ctx context.Context, name string, args json.RawMessage) (any, *rpcError) {
	group, err := s.engine.ModelTools(ctx, s.clientName, s.endpointSlug, ops.ToolFilter{Names: []string{name}})
	if err != nil {
		return toolErrorResult(err.Error()), nil
	}
	if len(group) == 0 {
		return nil, &rpcError{Code: -32602, Message: "Unknown tool: " + name}
	}
	if _, ok := directDefinition(group); !ok {
		return toolErrorResult("Use find_tools and call_tool with an explicit connection for this tool."), nil
	}
	var params map[string]json.RawMessage
	var conn string
	if json.Unmarshal(args, &params) != nil || json.Unmarshal(params["connection"], &conn) != nil || conn == "" {
		return toolErrorResult("A connector tool requires a connection name."), nil
	}
	for _, t := range group {
		if t.ConnectionName != conn {
			continue
		}
		if t.ConnectorType == "mcp-server" {
			delete(params, "connection")
			args, err = json.Marshal(params)
			if err != nil {
				return toolErrorResult(err.Error()), nil
			}
		}
		return s.callConnector(ctx, conn, name, args, false)
	}
	return toolErrorResult("This tool is unavailable on that connection. Use find_tools to check the available tools."), nil
}
