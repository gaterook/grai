package store

import (
	"slices"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/vault"
)

func TestMostCalledTools(t *testing.T) {
	ctx := t.Context()
	home := t.TempDir()
	v, err := vault.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	now := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	st, err := openWithClock(home, v, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	check := func(want ...string) {
		t.Helper()
		got, err := st.MostCalledTools(ctx, DefaultEndpointSlug)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("MostCalledTools = %v, %v, want %v", got, err, want)
		}
	}
	check()

	// A direct call and a call approved by a person both count. Only the
	// completion counts, even if the same call also has a resolution row.
	for _, r := range []struct {
		id, endpoint, connection, name, phase, decision, errorKind string
		age                                                        time.Duration
	}{
		{"1", "default", "dev", "sql_query", "completed", "allowed", "", 30 * 24 * time.Hour},
		{"2", "default", "prod", "sql_query", "completed", "approved", "", time.Hour},
		{"3", "default", "prod", "sql_execute", "resolved", "approved", "", time.Minute},
		{"3", "default", "prod", "sql_execute", "completed", "approved", "", time.Minute},
		{"4", "default", "dev", "list_tables", "completed", "allowed", "", 0},
		{"5", "other", "dev", "other_tool", "completed", "allowed", "", 0},
		{"6", "default", "dev", "old", "completed", "allowed", "", 30*24*time.Hour + time.Millisecond},
		{"7", "default", "dev", "future", "completed", "allowed", "", -time.Millisecond},
		{"8", "default", "dev", "denied", "completed", "denied", "", 0},
		{"9", "default", "dev", "failed", "completed", "error", "EXECUTION_ERROR", 0},
		{"10", "default", "dev", "connector_error", "completed", "allowed", "TOOL_ERROR", 0},
		{"11", "default", "dev", "pending", "received", "pending", "", 0},
		{"12", "default", "dev", "", "completed", "allowed", "", 0},
	} {
		if err := st.AppendToolCall(ctx, &audit.ToolCallRow{
			CallID: r.id, Phase: r.phase, CreatedAtMs: now.Add(-r.age).UnixMilli(),
			EndpointSlug: r.endpoint, ConnectionName: r.connection, ToolName: r.name,
			Decision: r.decision, ErrorKind: r.errorKind,
		}); err != nil {
			t.Fatal(err)
		}
	}
	check("sql_query", "list_tables", "sql_execute")
}
