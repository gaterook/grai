package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/ops"
)

const (
	defaultToolHits   = 8
	maxToolHits       = 20
	maxToolNames      = 10
	maxExactNameRunes = 128 + 16 // An upstream name plus the external connection prefix.
	previewSchemas    = 3
	previewRunes      = 600
)

type toolSearch struct {
	Query      string   `json:"query"`
	Connection string   `json:"connection"`
	Names      []string `json:"names"`
	Limit      *int     `json:"limit"`
	Offset     int      `json:"offset"`
}

func parseSearch(args json.RawMessage) (toolSearch, error) {
	var a toolSearch
	if err := json.Unmarshal(args, &a); err != nil {
		return a, fmt.Errorf("invalid search arguments: %w", err)
	}
	a.Query = strings.TrimSpace(a.Query)
	a.Connection = strings.TrimSpace(a.Connection)
	if utf8.RuneCountInString(a.Query) > 200 || utf8.RuneCountInString(a.Connection) > 128 {
		return a, fmt.Errorf("use at most 200 characters for query and 128 for connection")
	}
	if (a.Limit != nil && (*a.Limit < 1 || *a.Limit > maxToolHits)) || a.Offset < 0 {
		return a, fmt.Errorf("limit must be 1 to %d and offset must be non-negative", maxToolHits)
	}
	if a.Names != nil {
		if a.Query != "" || len(a.Names) == 0 || len(a.Names) > maxToolNames {
			return a, fmt.Errorf("provide either a query or 1 to %d exact names", maxToolNames)
		}
		seen := map[string]bool{}
		for _, name := range a.Names {
			if strings.TrimSpace(name) == "" || utf8.RuneCountInString(name) > maxExactNameRunes || seen[name] {
				return a, fmt.Errorf("use unique non-empty tool names of up to %d characters", maxExactNameRunes)
			}
			seen[name] = true
		}
	}
	return a, nil
}

func onConnection(tools []ops.ToolSummary, name string) []ops.ToolSummary {
	if name == "" {
		return tools
	}
	matches := make([]ops.ToolSummary, 0)
	for _, t := range tools {
		if strings.EqualFold(t.ConnectionName, name) || strings.EqualFold(t.ConnectionID, name) {
			matches = append(matches, t)
		}
	}
	return matches
}

type toolHit struct {
	ops.ToolSummary
	Listed bool `json:"listed"`
}

func (s *Session) findTools(ctx context.Context, args json.RawMessage) map[string]any {
	a, err := parseSearch(args)
	if err != nil {
		return toolErrorResult(err.Error())
	}
	tools, err := s.engine.ModelTools(ctx, s.clientName, s.endpointSlug, ops.ToolFilter{Connection: a.Connection, Names: a.Names})
	if err != nil {
		return toolErrorResult(err.Error())
	}
	var matches []ops.ToolSummary
	out := map[string]any{}
	if a.Connection != "" {
		out["connection"] = a.Connection
	}
	if len(a.Names) > 0 {
		var unknown []string
		for _, name := range a.Names {
			before := len(matches)
			for _, t := range tools {
				if t.ToolName == name {
					matches = append(matches, t)
				}
			}
			if len(matches) == before {
				unknown = append(unknown, name)
			}
		}
		if len(unknown) > 0 {
			out["unknown"] = unknown
		}
	} else {
		matches = ops.RankTools(tools, a.Query)
		if a.Query != "" {
			out["query"] = a.Query
		}
	}
	out["total"] = len(matches)
	if len(matches) == 0 {
		out["quickActions"] = buildDiscoveryQuickActions(a.Connection, "No matching tools found in GRAI.")
	}
	// Support both structured and text-only clients. Count both copies, including
	// escaping, so a few unusually large schemas cannot flood a keyword search.
	offset := min(a.Offset, len(matches))
	limit := max(defaultToolHits, len(a.Names))
	if a.Limit != nil {
		limit = *a.Limit
	}
	end := offset + min(limit, len(matches)-offset)
	hits := make([]toolHit, 0, end-offset)
	out["tools"], out["count"], out["nextOffset"] = hits, limit, len(matches)
	out["schemaHint"] = "Use names and connection for a full definition."
	remaining := maxDefinitionBytes - discoveryCost(out) - 512
	omitted := false
	for _, t := range matches[offset:end] {
		if t.ConnectorType == "mcp-server" && len(t.InputSchema) == 0 {
			out["reviewHint"] = "For external tools without a saved schema, test the connection to refresh verified definitions."
		}
		if a.Names == nil {
			if utf8.RuneCountInString(t.Description) > previewRunes {
				t.Description = string([]rune(t.Description)[:previewRunes-1]) + "…"
				omitted = true
			}
			if len(hits) >= previewSchemas && len(t.InputSchema) > 0 {
				t.InputSchema = nil
				omitted = true
			}
		}
		hit := toolHit{ToolSummary: t, Listed: s.advertised[t.ToolName]}
		cost := discoveryCost(hit)
		if cost > remaining && a.Names == nil && len(hit.InputSchema) > 0 {
			hit.InputSchema = nil
			omitted = true
			cost = discoveryCost(hit)
		}
		if cost > remaining {
			if len(hits) > 0 {
				break
			}
			// A single exact lookup is explicit and may exceed the automatic list budget.
			if a.Names == nil || cost > maxMCPFrameBytes-4096 {
				return toolErrorResult("Tool definition exceeds the response limit.")
			}
		}
		hits = append(hits, hit)
		remaining -= cost
	}
	if !omitted {
		delete(out, "schemaHint")
	}
	out["tools"], out["count"] = hits, len(hits)
	if next := offset + len(hits); next < len(matches) {
		out["nextOffset"] = next
	} else {
		delete(out, "nextOffset")
	}
	return discoveryResult(out)
}

func discoveryCost(value any) int {
	raw, err := json.Marshal(value)
	if err != nil {
		return maxMCPFrameBytes
	}
	quoted, _ := json.Marshal(string(raw))
	return len(raw) + len(quoted)
}

func discoveryResult(value any) map[string]any {
	raw, err := json.Marshal(value)
	if err != nil {
		return toolErrorResult(err.Error())
	}
	return structuredToolResult(string(raw), value)
}

func (s *Session) describeConnection(ctx context.Context, target string) map[string]any {
	c, err := s.catalog(ctx)
	if err != nil {
		return toolErrorResult(err.Error())
	}
	detail, err := s.engine.ConnectionInfo(ctx, target)
	if err != nil {
		return toolErrorResult(err.Error())
	}
	detail.Tools = onConnection(c.tools, detail.Name)
	detail.ToolCount = len(detail.Tools)
	if detail.ToolCount > 0 && (c.compact || discoveryCost(detail.Tools) > maxDefinitionBytes) {
		detail.Tools = []ops.ToolSummary{}
		return discoveryResult(struct {
			ops.ConnectionDetail
			Hint string `json:"toolHint"`
		}{detail, "Use find_tools with this connection to browse tools and request schemas by name."})
	}
	return discoveryResult(detail)
}
