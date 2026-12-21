package ops

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/store"
)

// G-10: the temporary draft of a direct submission holds secrets the person typed and
// lives 15 minutes, not the 2 hours of a draft.
func TestDirectSubmissionDraftLivesFifteenMinutes(t *testing.T) {
	eng := newTestEngine(t)
	d, err := eng.stageDirectSubmission(context.Background(), DirectConnectionSubmission{
		Name: "direct-pg", Type: "postgres", Env: "dev", Config: pgDraftConfig("db.example.com"),
		Secrets: map[string]SubmittedSecret{"/credentials/password": {Source: "loopback_value", Value: "typed"}},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := time.Duration(d.ExpiresAt-d.CreatedAt) * time.Millisecond; got != 15*time.Minute {
		t.Fatalf("a direct submission's draft lives %s", got)
	}
}

// G-10: the AI's commit keeps the draft while its request waits for the person, and the
// 15-second maintenance removes drafts that expired.
func TestCommitKeepsTheDraftAndMaintenancePurgesExpiredOnes(t *testing.T) {
	eng := newTestEngine(t)
	ctx := context.Background()
	draft, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "late-db", Type: "postgres", Env: "dev", Config: pgDraftConfig("db.example.com")})
	if err != nil {
		t.Fatal(err)
	}
	// The draft is about to expire when the AI commits it: GRAI writes it again
	// with a minute left (an expiry changed in grai.db would be a changed draft).
	d0, err := eng.store.GetConnectionDraft(ctx, draft.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.store.DeleteConnectionDraft(ctx, draft.ID); err != nil {
		t.Fatal(err)
	}
	d0.ExpiresAt, d0.RowMAC = eng.store.Now().Add(time.Minute).UnixMilli(), ""
	if err := eng.store.CreateConnectionDraft(ctx, &d0); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.SetDraftSecretDirect(ctx, draft.ID, "", []byte("pw"), "cli-direct"); err != nil {
		t.Fatal(err)
	}
	res, err := eng.CommitDraft(ctx, CommitDraftRequest{DraftID: draft.ID, ClientName: "codex"})
	if err != nil || res.Approval == nil {
		t.Fatalf("commit: %v %+v", err, res)
	}
	d, err := eng.store.GetConnectionDraft(ctx, draft.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d.ExpiresAt < res.Approval.ExpiresAt+approvalDraftMargin.Milliseconds() {
		t.Fatalf("the draft expires at %d, before its request (%d) and the margin", d.ExpiresAt, res.Approval.ExpiresAt)
	}

	other, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "old-db", Type: "postgres", Env: "dev", Config: pgDraftConfig("db.example.com")})
	if err != nil {
		t.Fatal(err)
	}
	past := eng.store.Now().Add(-time.Second).UnixMilli()
	if _, err := eng.store.DB().ExecContext(ctx, `UPDATE connection_drafts SET expires_at = ? WHERE id = ?`, past, other.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.GetDraft(ctx, other.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an expired draft was read: %v", err)
	}
	if _, err := eng.ExpirePendingApprovals(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := eng.store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM connection_drafts WHERE id = ?`, other.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("the maintenance kept an expired draft: %d %v", n, err)
	}
	if _, err := eng.GetDraft(ctx, draft.ID); err != nil {
		t.Fatalf("the maintenance removed a draft its request holds: %v", err)
	}
}
