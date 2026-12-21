package store

import (
	"context"
	"database/sql"
	"time"
)

// InsightDay counts logical tool calls. Samples distinguish a measured zero
// from a historical call for which GRAI recorded no size.
type InsightDay struct {
	Date           string `json:"date"`
	Calls          int    `json:"calls"`
	Allowed        int    `json:"allowed"`
	Denied         int    `json:"denied"`
	Rejected       int    `json:"rejected"`
	Failed         int    `json:"failed"`
	Expired        int    `json:"expired"`
	Pending        int    `json:"pending"`
	RequestBytes   int64  `json:"requestBytes"`
	ResultBytes    int64  `json:"resultBytes"`
	RequestSamples int    `json:"requestSamples"`
	ResultSamples  int    `json:"resultSamples"`
}

// DailyInsights returns the last 30 local calendar days including today.
// Attribute each call to its latest phase. A retry can reuse the same approval
// with a new call ID, and the resolution and completion use the approval ID
// itself as call ID. Keep one measurement per direction across these rows.
func (s *Store) DailyInsights(ctx context.Context) ([]InsightDay, error) {
	now := s.now()
	// Some zones skip midnight when clocks advance. Generate calendar
	// labels independently of that transition, then group in local time.
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	days := make([]InsightDay, 30)
	start := today.AddDate(0, 0, 1-len(days))
	byDate := make(map[string]*InsightDay, len(days))
	for i := range days {
		days[i].Date = start.AddDate(0, 0, i).Format(time.DateOnly)
		byDate[days[i].Date] = &days[i]
	}

	// Include an extra day for time zones ahead of UTC and keep only
	// records whose local date is in the calendar above.
	rows, err := s.db.QueryContext(ctx, `
		WITH calls AS (
			SELECT MAX(id) AS last_id, MAX(request_bytes) AS bytes_in, MAX(result_bytes) AS bytes_out
			FROM audit_tool_calls
			WHERE endpoint_slug = ? AND created_at BETWEEN ? AND ?
			GROUP BY COALESCE(NULLIF(approval_id, ''), NULLIF(call_id, ''), id)
		)
		SELECT a.created_at, a.phase, a.decision, a.error_kind, COALESCE(a.outcome_unknown, 0),
		       c.bytes_in, c.bytes_out
		FROM calls c JOIN audit_tool_calls a ON a.id = c.last_id`,
		DefaultEndpointSlug, start.AddDate(0, 0, -1).UnixMilli(), now.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var at int64
		var phase, decision, errorKind string
		var unknown bool
		var input, output sql.NullInt64
		if err := rows.Scan(&at, &phase, &decision, &errorKind, &unknown, &input, &output); err != nil {
			return nil, err
		}
		day := byDate[time.UnixMilli(at).In(now.Location()).Format(time.DateOnly)]
		if day == nil {
			continue
		}
		day.Calls++
		switch {
		case decision == "denied" || decision == "blocked":
			day.Denied++
		case decision == "rejected":
			day.Rejected++
		case decision == "expired":
			day.Expired++
		case errorKind != "" || unknown:
			day.Failed++
		case decision == "pending" || (decision == "approved" && phase == "resolved"):
			day.Pending++
		case decision == "allowed" || decision == "approved":
			day.Allowed++
		default:
			day.Failed++
		}
		if input.Valid && input.Int64 >= 0 {
			day.RequestBytes += input.Int64
			day.RequestSamples++
		}
		if output.Valid && output.Int64 >= 0 {
			day.ResultBytes += output.Int64
			day.ResultSamples++
		}
	}
	return days, rows.Err()
}
