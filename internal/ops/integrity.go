package ops

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/extmcp"
	"github.com/gaterook/grai/internal/store"
)

// The integrity recorder retries independently. A failed outside write is
// a warning in status, not a reason to retry a committed change.
func writeFailure(err error) error {
	if errors.Is(err, store.ErrRecordNotSaved) {
		return nil
	}
	return err
}

func integrityProblem(st store.IntegrityStatus) string {
	switch {
	case st.Hold != nil:
		return st.Hold.Text
	case len(st.Alarms) > 0:
		return st.Alarms[0].Text
	case st.NotProtected:
		return "GRAI must start once to protect its records."
	case !st.OK:
		return "GRAI found changes to its records."
	default:
		return st.RecordProblem
	}
}

// ModelStatus leaves out row identifiers, alarm scopes and system diagnostics.
func (e *Engine) ModelStatus(ctx context.Context) (any, error) {
	st, err := e.Status(ctx)
	if err != nil {
		return nil, err
	}
	st.AutomaticUpdates = nil // The person's setting, not the model's.
	i := st.Integrity
	first := ""
	if !i.OK || i.RecordProblem != "" {
		first = "Review the problems under Integrity in GRAI."
	}
	if i.Hold != nil {
		first = holdMessage
	}
	return struct {
		StatusReport
		Integrity map[string]any `json:"integrity"`
	}{st, map[string]any{"ok": i.OK && i.RecordProblem == "", "hold": i.Hold != nil, "problems": len(i.Alarms) + i.AlarmsDropped, "first": first}}, nil
}

// IntegrityReview is the signed-in page's review. Never send the token or
// connection settings over MCP or a daemon method.
func (e *Engine) IntegrityReview(ctx context.Context) (store.IntegrityReview, error) {
	e.auditCheck.Wait()
	if _, err := e.store.CheckIntegrity(ctx); writeFailure(err) != nil {
		return store.IntegrityReview{}, err
	}
	return e.store.IntegrityReview(ctx)
}

// AcceptIntegrity accepts only what the signed-in person just reviewed.
// Check the token before contacting a server. The store checks it again
// inside the write transaction after all external I/O.
func (e *Engine) AcceptIntegrity(ctx context.Context, token, actor string) (store.AcceptResult, error) {
	rev, err := e.IntegrityReview(ctx)
	if err != nil {
		return store.AcceptResult{}, err
	}
	if token == "" || token != rev.Token {
		return store.AcceptResult{}, store.ErrReviewChanged
	}
	for _, a := range rev.Status.Alarms {
		if a.Kind == store.AlarmVaultChanged {
			return store.AcceptResult{}, store.ErrVaultChanged
		}
	}
	req := store.AcceptRequest{Token: token, Actor: actor, Reviews: map[string]store.ToolReview{}}
	// One bounded tools/list per verified server. Without a live review
	// the store turns the affected tool Off. A connection being repaired
	// must never receive credentials to perform its own repair.
	byConn := map[string]map[string]store.ToolReview{}
	probe, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for _, row := range rev.Rows {
		if row.Accept != store.AcceptReviewAgain {
			continue
		}
		name, _ := row.Values["connection"].(string)
		tool, _ := row.Values["tool"].(string)
		slug, _ := row.Values["endpoint"].(string)
		conn, err := e.store.GetConnectionByName(ctx, name)
		if err != nil || !conn.Enabled || conn.Type != "mcp-server" || !store.VerifyConnection(e.vault, conn) {
			continue
		}
		ep, err := e.store.GetEndpointBySlug(ctx, slug)
		if err != nil || !ep.Enabled || !store.VerifyEndpoint(e.vault, ep) {
			continue
		}
		pair, err := e.store.GetToolPair(ctx, ep.ID, conn.ID, tool)
		if err != nil || pair.ID != row.ID {
			continue
		}
		if _, ok := byConn[conn.ID]; !ok {
			byConn[conn.ID] = e.liveReviews(probe, conn)
		}
		if r, ok := byConn[conn.ID][tool]; ok {
			req.Reviews[row.ID] = r
		}
	}
	result, err := e.store.AcceptIntegrity(ctx, req)
	if writeFailure(err) == nil {
		// A reset can replace a connection without changing its version.
		// Never reuse a process or an authenticated session from before it.
		conns, _ := e.store.ListConnections(ctx)
		for _, c := range conns {
			e.invalidateConnectionCache(c.ID)
		}
		e.healthMu.Lock()
		clear(e.healthCache)
		clear(e.draftHealthCache)
		e.healthMu.Unlock()
		e.emitToolsChanged()
	}
	return result, err
}

func (e *Engine) liveReviews(ctx context.Context, c store.Connection) map[string]store.ToolReview {
	fields, err := e.store.ListSecretFields(ctx, c.ID)
	if err != nil {
		return nil
	}
	cfg, err := parseExtMCPConfig(c.Name, c.ConfigJSON, fields)
	if err != nil {
		return nil
	}
	cl, err := extmcp.NewClient(cfg, e.extMCPSecretResolver(c))
	if err != nil {
		return nil
	}
	defer cl.Close()
	snaps, err := cl.ListToolSnapshots(ctx)
	if err != nil {
		return nil
	}
	out := make(map[string]store.ToolReview, len(snaps))
	for _, snap := range snaps {
		if snap.Definition == nil || strings.TrimSpace(snap.ToolName) == "" {
			continue
		}
		if raw, ok := safeToolReview(snap); ok {
			out[snap.ToolName] = store.ToolReview{DefinitionHash: snap.DefinitionHash, ReviewedDefinitionJSON: raw}
		}
	}
	return out
}
