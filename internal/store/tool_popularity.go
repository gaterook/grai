package store

import (
	"context"
	"time"
)

// MostCalledTools ranks tool names across an endpoint's connections by successful
// completions in the past 30 days. The caller filters these names against the
// current catalog before applying its limit.
func (s *Store) MostCalledTools(ctx context.Context, endpointSlug string) ([]string, error) {
	now := s.now()
	rows, err := s.db.QueryContext(ctx, `
		SELECT tool_name
		FROM audit_tool_calls
		WHERE endpoint_slug = ? AND created_at BETWEEN ? AND ?
		  AND phase = 'completed' AND decision IN ('allowed', 'approved')
		  AND error_kind = '' AND COALESCE(outcome_unknown, 0) = 0
		  AND tool_name <> ''
		GROUP BY tool_name
		ORDER BY COUNT(*) DESC, tool_name ASC`,
		endpointSlug, now.Add(-30*24*time.Hour).UnixMilli(), now.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}
