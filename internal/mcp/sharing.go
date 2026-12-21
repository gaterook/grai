package mcp

import (
	"cmp"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"slices"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/internal/teams"
)

// MCP can consume accepted shares. The company, membership and access controls
// all belong to the signed-in page.
type sharedService interface {
	SharingActive() bool
	SharedTools(context.Context) ([]teams.ReceivedTool, error)
	CallSharedTool(context.Context, string, string, string, json.RawMessage, bool, string) (json.RawMessage, error)
}

type sharedSearch struct {
	Query      string `json:"query"`
	Endpoint   string `json:"endpoint"`
	Connection string `json:"connection"`
	Offset     int    `json:"offset"`
	Limit      int    `json:"limit"`
}

type sharedCall struct {
	Endpoint   string          `json:"endpoint"`
	Connection string          `json:"connection"`
	Tool       string          `json:"tool"`
	Arguments  json.RawMessage `json:"arguments"`
}

func (s *Session) sharedTool(ctx context.Context, service sharedService, name string, args json.RawMessage) map[string]any {
	const unavailable = `Shared tools are unavailable. Nothing ran. For sharing settings, call open_in_grai(screen: "sharing").`
	if !service.SharingActive() || s.endpointSlug != "" && s.endpointSlug != store.DefaultEndpointSlug {
		return toolErrorResult(unavailable)
	}
	search := sharedSearch{Limit: defaultToolHits}
	call := sharedCall{Arguments: json.RawMessage(`{}`)}
	strict := jsonv2.RejectUnknownMembers(true)
	if name == "list_shared_tools" {
		if err := jsonv2.Unmarshal(args, &search, strict); err != nil || search.Limit < 1 || search.Limit > maxToolHits || search.Offset < 0 {
			return toolErrorResult("Use optional query, endpoint, connection, non-negative offset and limit from 1 to 20.")
		}
	} else if err := jsonv2.Unmarshal(args, &call, strict); err != nil || call.Endpoint == "" || call.Connection == "" || call.Tool == "" || len(call.Arguments) == 0 || call.Arguments[0] != '{' {
		return toolErrorResult("Use the exact endpoint, connection and tool from list_shared_tools and an arguments object.")
	}

	tools, err := service.SharedTools(ctx)
	if err != nil {
		return toolErrorResult(unavailable)
	}
	// Recheck after discovery, which may have waited on the network.
	_, ep, err := s.engine.EnsureClientGrant(ctx, s.clientName, s.endpointSlug)
	if err != nil {
		return toolErrorResult("GRAI no longer serves this app. Nothing ran.")
	}
	allowed := func(t teams.ReceivedTool) bool {
		if t.Endpoint == "" || t.Connection == "" || t.Tool == "" || appOnlyTools[t.Tool] {
			return false
		}
		return t.Mode == "FORWARD" && (!ep.ReadOnly || !t.Mutating) || t.Mode == "APPROVAL" && !ep.ReadOnly
	}
	if name == "list_shared_tools" {
		return search.page(tools, allowed)
	}

	matches := 0
	for _, t := range tools {
		if t.Endpoint == call.Endpoint && t.Connection == call.Connection && t.Tool == call.Tool {
			if !allowed(t) {
				return toolErrorResult("Access to this shared tool is disabled or restricted. Nothing ran.")
			}
			matches++
		}
	}
	if matches != 1 {
		return toolErrorResult("No unique shared tool matches those identifiers. Nothing ran. Check list_shared_tools.")
	}
	raw, err := service.CallSharedTool(ctx, call.Endpoint, call.Connection, call.Tool, call.Arguments, ep.ReadOnly, s.clientName)
	var result gpp.ToolResult
	if err != nil || len(raw) > maxMCPFrameBytes-4096 || json.Unmarshal(raw, &result) != nil || result.Content == nil {
		return toolErrorResult("The shared call could not be confirmed. Its outcome is unknown. Do not repeat the call.")
	}
	// The engine masks the result. Send only the supported MCP content fields,
	// including local approval handles, never remote extension metadata.
	return convertToolResultToMCP(result)
}

func (q sharedSearch) page(tools []teams.ReceivedTool, allowed func(teams.ReceivedTool) bool) map[string]any {
	query := strings.ToLower(strings.TrimSpace(q.Query))
	var matches []teams.ReceivedTool
	for _, t := range tools {
		if !allowed(t) || q.Endpoint != "" && q.Endpoint != t.Endpoint || q.Connection != "" && q.Connection != t.Connection {
			continue
		}
		if query == "" || strings.Contains(strings.ToLower(t.Tool+" "+t.Description), query) {
			matches = append(matches, t)
		}
	}
	slices.SortFunc(matches, func(a, b teams.ReceivedTool) int {
		return cmp.Or(cmp.Compare(a.Endpoint, b.Endpoint), cmp.Compare(a.Connection, b.Connection), cmp.Compare(a.Tool, b.Tool))
	})

	offset := min(q.Offset, len(matches))
	end := offset + min(q.Limit, len(matches)-offset)
	items := make([]map[string]any, 0, end-offset)
	remaining := maxDefinitionBytes - 512
	for _, t := range matches[offset:end] {
		// Exclude the host's account and other private directory information.
		item := map[string]any{
			"endpoint": t.Endpoint, "title": t.Title, "env": t.Env,
			"connection": t.Connection, "tool": t.Tool, "description": t.Description,
			"inputSchema": t.InputSchema, "mode": t.Mode, "mutating": t.Mutating,
		}
		cost := discoveryCost(item)
		if cost > remaining && len(items) > 0 {
			break
		}
		if cost > maxMCPFrameBytes-4096 {
			return toolErrorResult("Shared tool definition exceeds the response limit.")
		}
		remaining -= cost
		items = append(items, item)
	}
	out := map[string]any{"tools": items, "count": len(items), "total": len(matches)}
	if next := offset + len(items); next < len(matches) {
		out["nextOffset"] = next
	}
	return discoveryResult(out)
}
