package ops

import (
	"context"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/extmcp"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/policy"
	"github.com/gaterook/grai/internal/store"
)

// ToolFilter restricts catalog reads to a connection and/or exact tool names.
type ToolFilter struct {
	Connection string
	Names      []string
}

func (e *Engine) ListTools(ctx context.Context, endpointSlug, connFilter string) ([]ToolSummary, error) {
	if endpointSlug == "" {
		endpointSlug = store.DefaultEndpointSlug
	}
	ep, err := e.store.GetEndpointBySlug(ctx, endpointSlug)
	if err != nil {
		return nil, err
	}
	return e.toolSummaries(ctx, ep, ToolFilter{Connection: connFilter}, false)
}

// ModelTools reads only local, integrity-checked definitions. Listing and searching
// must never start a connector or fetch a live external MCP declaration.
func (e *Engine) ModelTools(ctx context.Context, clientName, endpointSlug string, filter ToolFilter) ([]ToolSummary, error) {
	_, ep, err := e.EnsureClientGrant(ctx, clientName, endpointSlug)
	if err != nil {
		return nil, err
	}
	return e.toolSummaries(ctx, ep, filter, true)
}

func (e *Engine) toolSummaries(ctx context.Context, ep store.Endpoint, filter ToolFilter, modelOnly bool) ([]ToolSummary, error) {
	conns, err := e.store.ListConnections(ctx)
	if err != nil {
		return nil, err
	}
	connByID := make(map[string]store.Connection, len(conns))
	filter.Connection = strings.TrimSpace(filter.Connection)
	var connectionID string
	for _, c := range conns {
		if filter.Connection != "" && !strings.EqualFold(c.Name, filter.Connection) && !strings.EqualFold(c.ID, filter.Connection) {
			continue
		}
		if modelOnly && (!c.Enabled || !store.VerifyConnection(e.vault, c)) {
			continue
		}
		connByID[c.ID] = c
		if filter.Connection != "" {
			connectionID = c.ID
			if strings.EqualFold(c.Name, filter.Connection) {
				break
			}
		}
	}
	if len(connByID) == 0 {
		return []ToolSummary{}, nil
	}

	pairs, err := e.store.FilterToolPairs(ctx, ep.ID, connectionID, filter.Names)
	if err != nil {
		return nil, err
	}

	out := make([]ToolSummary, 0, len(pairs))
	for _, p := range pairs {
		conn, ok := connByID[p.ConnectionID]
		if !ok {
			continue
		}
		mode := gpp.Mode(p.Mode)
		if modelOnly && (mode == gpp.ModeOff || !store.VerifyToolPair(e.vault, p)) {
			continue
		}
		td := e.lookupToolDef(conn.Type, p.ToolName)
		if conn.Type == "mcp-server" {
			snap, ok := reviewedTool(p)
			if !ok || (modelOnly && !snap.UI.ModelVisible()) {
				continue
			}
			if snap.Definition != nil {
				td = *snap.Definition
			}
		} else if modelOnly && len(td.InputSchema) == 0 {
			// A stale pair whose connector is no longer installed.
			continue
		}
		if modelOnly {
			var until *time.Time
			if p.TempBypassUntil != nil {
				expiry := time.UnixMilli(*p.TempBypassUntil)
				until = &expiry
			}
			mode = policy.EffectiveMode(mode, until, e.store.Now(), td, ep.ReadOnly)
			if ep.ReadOnly && policy.ClampReadOnly(td, mode) == gpp.ModeOff {
				continue
			}
		}
		roHint := td.Nature == gpp.NatureRead && (td.Annotations.ReadOnlyHint == nil || *td.Annotations.ReadOnlyHint)
		requiresReview := mode == gpp.ModeApproval || (mode != gpp.ModeBypass && td.Nature == gpp.NatureMutation) || td.RequiresHumanApproval()
		out = append(out, ToolSummary{
			EndpointSlug:   ep.Slug,
			ConnectionID:   conn.ID,
			ConnectionName: conn.Name,
			ConnectorType:  conn.Type,
			Env:            conn.Env,
			ToolName:       p.ToolName,
			Title:          td.Title,
			Description:    td.Description,
			Mode:           string(mode),
			Nature:         string(td.Nature),
			ReadOnlyHint:   roHint,
			RequiresReview: requiresReview,
			InputSchema:    td.InputSchema,
			TempBypassMs:   p.TempBypassUntil,
		})
	}
	return out, nil
}

// A legacy reviewed record can still be found by name until its next verified health check.
func reviewedTool(p store.ToolPair) (*extmcp.ReviewedToolSnapshot, bool) {
	snap, err := extmcp.ParseReviewedSnapshot(p.ReviewedDefinitionJSON)
	return snap, err == nil && snap != nil && snap.ToolName == p.ToolName &&
		snap.DefinitionHash != "" && snap.DefinitionHash == p.DefinitionHash
}

// FindTools is the CLI search. MCP applies its own paging and schema budget to the same ranking.
func (e *Engine) FindTools(ctx context.Context, endpointSlug, query, connFilter string) ([]ToolSummary, error) {
	if endpointSlug == "" {
		endpointSlug = store.DefaultEndpointSlug
	}
	ep, err := e.store.GetEndpointBySlug(ctx, endpointSlug)
	if err != nil {
		return nil, err
	}
	if !store.VerifyEndpoint(e.vault, ep) || !ep.Enabled {
		return nil, ErrAccessDenied
	}
	tools, err := e.toolSummaries(ctx, ep, ToolFilter{Connection: connFilter}, true)
	if err != nil {
		return nil, err
	}
	return RankTools(tools, query), nil
}
