package store

import (
	"testing"
	"time"

	"github.com/gaterook/grai/internal/audit"
)

func TestDailyInsights(t *testing.T) {
	ctx := t.Context()
	st, clock := openTestStore(t)
	zone := time.FixedZone("local", 3*3600)
	now := time.Date(2026, 12, 21, 0, 10, 0, 0, zone)
	clock.set(now)
	start := time.Date(2026, 11, 22, 0, 0, 0, 0, zone)

	days, err := st.DailyInsights(ctx)
	if err != nil || len(days) != 30 {
		t.Fatalf("empty database: %d days, %v", len(days), err)
	}
	for i, day := range days {
		if day != (InsightDay{Date: start.AddDate(0, 0, i).Format(time.DateOnly)}) {
			t.Fatalf("empty day %d: %+v", i, day)
		}
	}

	zero, input, output := int64(0), int64(120), int64(4096)
	for _, row := range []audit.ToolCallRow{
		{CallID: "old", Phase: "completed", Decision: "allowed", CreatedAtMs: start.UnixMilli() - 1},
		{CallID: "future", Phase: "completed", Decision: "allowed", CreatedAtMs: now.UnixMilli() + 1},
		{CallID: "elsewhere", Phase: "completed", Decision: "allowed", EndpointSlug: "other"},
		{CallID: "legacy", Phase: "completed", Decision: "allowed", CreatedAtMs: start.UnixMilli()},
		{CallID: "direct", Phase: "completed", Decision: "allowed", RequestBytes: &input, ResultBytes: &zero},
		{CallID: "denied", Phase: "completed", Decision: "denied", ErrorKind: "POLICY_DENIED"},
		{CallID: "tool", Phase: "completed", Decision: "allowed", ErrorKind: "TOOL_ERROR"},
		{CallID: "declined", Phase: "resolved", Decision: "rejected"},
		{CallID: "expired", Phase: "resolved", Decision: "expired"},
		{CallID: "waiting", Phase: "received", Decision: "pending"},
		{CallID: "running", Phase: "resolved", Decision: "approved"},
		// A cross-midnight approval with one retry and a single execution.
		{CallID: "first", ApprovalID: "ap", Phase: "received", Decision: "pending", RequestBytes: &input, CreatedAtMs: now.Add(-11 * time.Minute).UnixMilli()},
		{CallID: "retry", ApprovalID: "ap", Phase: "received", Decision: "pending", RequestBytes: &input},
		{CallID: "ap", ApprovalID: "ap", Phase: "resolved", Decision: "approved"},
		{CallID: "ap", ApprovalID: "ap", Phase: "completed", Decision: "approved", ResultBytes: &output},
	} {
		if row.EndpointSlug == "" {
			row.EndpointSlug = DefaultEndpointSlug
		}
		if err := st.AppendToolCall(ctx, &row); err != nil {
			t.Fatal(err)
		}
	}
	days, err = st.DailyInsights(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if days[0] != (InsightDay{Date: "2026-11-22", Calls: 1, Allowed: 1}) || days[28].Calls != 0 {
		t.Fatalf("unexpected historical counts: %+v, %+v", days[0], days[28])
	}
	want := InsightDay{Date: "2026-12-21", Calls: 8, Allowed: 2, Denied: 1, Rejected: 1, Failed: 1, Expired: 1, Pending: 2,
		RequestSamples: 2, RequestBytes: 240, ResultSamples: 2, ResultBytes: 4096}
	if days[29] != want {
		t.Fatalf("today: %+v, want %+v", days[29], want)
	}
}

func TestDailyInsightsWhenClocksSkipMidnight(t *testing.T) {
	zone, err := time.LoadLocation("America/Santiago")
	if err != nil {
		t.Skip("time zone database unavailable")
	}
	st, clock := openTestStore(t)
	clock.set(time.Date(2026, 9, 6, 1, 1, 0, 0, zone))
	if err := st.AppendToolCall(t.Context(), &audit.ToolCallRow{
		EndpointSlug: DefaultEndpointSlug, CallID: "today", Phase: "completed", Decision: "allowed",
	}); err != nil {
		t.Fatal(err)
	}
	days, err := st.DailyInsights(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if today := days[len(days)-1]; today.Date != "2026-09-06" || today.Calls != 1 {
		t.Fatalf("missing call on the morning of the transition: %+v", today)
	}
}
