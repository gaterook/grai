package store

import (
	"context"
	"strings"

	"github.com/gaterook/grai/internal/audit"
)

// ActivityRange selects both audit chains in [From, To), newest first.
// A continuation starts strictly after the last (time, kind, id) returned.
type ActivityRange struct {
	From, To int64
	LastTime int64
	LastKind string
	LastID   int64
	Limit    int
}

// ActivityRows fetches at most limit+1 rows per chain. Both chains have a
// created_at index, ordered by row ID within a millisecond. Read full rows
// for MAC verification, but only fetch companion summaries for this page.
func (s *Store) ActivityRows(ctx context.Context, page ActivityRange) ([]audit.ToolCallRow, []audit.SetupChangeRow, map[string]AuditCallDetail, error) {
	window := func(kind string) (string, []any) {
		q := "WHERE created_at >= ? AND created_at < ?"
		args := []any{page.From, page.To}
		if page.LastKind != "" {
			// Setup changes precede tool calls with the same timestamp.
			switch {
			case kind == page.LastKind:
				q += " AND (created_at, id) < (?, ?)"
				args = append(args, page.LastTime, page.LastID)
			case kind < page.LastKind:
				q += " AND created_at < ?"
				args = append(args, page.LastTime)
			default:
				q += " AND created_at <= ?"
				args = append(args, page.LastTime)
			}
		}
		return q + " ORDER BY created_at DESC, id DESC LIMIT ?", append(args, page.Limit+1)
	}
	q, args := window("tool_call")
	calls, err := queryToolCalls(ctx, s.db, q, args...)
	if err != nil {
		return nil, nil, nil, err
	}
	q, args = window("setup_change")
	changes, err := querySetupChanges(ctx, s.db, q, args...)
	if err != nil {
		return nil, nil, nil, err
	}
	details := make(map[string]AuditCallDetail)
	var ids []any
	for _, r := range calls {
		if r.CallID != "" {
			ids = append(ids, r.CallID)
		}
		if r.ApprovalID != "" && r.ApprovalID != r.CallID {
			ids = append(ids, r.ApprovalID)
		}
	}
	if len(ids) == 0 {
		return calls, changes, details, nil
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT call_id, connection_type, connection_env, client_name, action_text,
		       policy_reason, error_detail, approval_id
		FROM audit_call_details WHERE call_id IN (?`+strings.Repeat(",?", len(ids)-1)+")", ids...)
	if err != nil {
		return nil, nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var d AuditCallDetail
		if err := rows.Scan(&d.CallID, &d.ConnectionType, &d.ConnectionEnv, &d.ClientName,
			&d.ActionText, &d.PolicyReason, &d.ErrorDetail, &d.ApprovalID); err != nil {
			return nil, nil, nil, err
		}
		details[d.CallID] = d
	}
	return calls, changes, details, rows.Err()
}

// BrowserCounts supplies navigation badges without loading audit details
// or client grant records on every visit to the connection wizard.
func (s *Store) BrowserCounts(ctx context.Context) (activity, clients int, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM audit_tool_calls) + (SELECT COUNT(*) FROM audit_setup_changes),
		(SELECT COUNT(*) FROM client_grants)`).Scan(&activity, &clients)
	return
}
