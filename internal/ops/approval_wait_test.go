package ops

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/store"
)

// G-13: approval_status documents a wait of 0-30 s, and GRAI waits no longer.
func TestApprovalWaitIsAtMostThirtySeconds(t *testing.T) {
	if MaxApprovalWait != 30*time.Second {
		t.Fatalf("MaxApprovalWait = %s, want 30s", MaxApprovalWait)
	}
	for _, tc := range []struct {
		seconds int
		want    time.Duration
	}{
		{math.MinInt, 0}, {-5, 0}, {0, 0}, {1, time.Second}, {15, 15 * time.Second}, {29, 29 * time.Second},
		{30, 30 * time.Second}, {31, 30 * time.Second}, {60, 30 * time.Second}, {120, 30 * time.Second},
		{math.MaxInt, 30 * time.Second},
	} {
		if got := approvalWait(tc.seconds); got != tc.want {
			t.Errorf("approvalWait(%d) = %s, want %s", tc.seconds, got, tc.want)
		}
	}
}

func TestWaitApprovalWaitsTheClampedTime(t *testing.T) {
	eng := newTestEngine(t)
	ctx := context.Background()
	d, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "wait-db", Type: "postgres", Env: "dev",
		Config: map[string]any{"connection": map[string]any{"host": "10.0.0.5", "port": 5432, "database": "app"}}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := eng.CommitDraft(ctx, CommitDraftRequest{DraftID: d.ID, ClientName: "codex"})
	if err != nil || res.Approval == nil {
		t.Fatalf("expected a pending approval, got %+v, %v", res, err)
	}
	var asked []time.Duration
	eng.approvalTimer = func(d time.Duration) *time.Timer {
		asked = append(asked, d)
		return time.NewTimer(time.Millisecond)
	}
	for _, seconds := range []int{60, 3600, 7, 0, -1} {
		ap, err := eng.WaitApproval(ctx, res.Approval.Handle, seconds)
		if err != nil || ap.Status != store.ApprovalStatusPending {
			t.Fatalf("wait %d: got %s, %v", seconds, ap.Status, err)
		}
	}
	if len(asked) != 3 || asked[0] != 30*time.Second || asked[1] != 30*time.Second || asked[2] != 7*time.Second {
		t.Fatalf("expected waits of 30s, 30s and 7s and none for 0 or less, got %v", asked)
	}
}
