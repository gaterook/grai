package ops

import (
	"context"
	"errors"
	"strings"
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

func TestApprovalOfExpiredDraftDoesNotCreateAConnection(t *testing.T) {
	ctx, e := t.Context(), newTestEngine(t)
	draft, err := e.CreateDraft(ctx, CreateDraftRequest{Name: "expired", Type: "postgres", Env: "dev", Config: pgDraftConfig("db.example.com")})
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.CommitDraft(ctx, CommitDraftRequest{DraftID: draft.ID, ClientName: "codex"})
	if err != nil || res.Approval == nil {
		t.Fatalf("commit: %+v %v", res, err)
	}
	if _, err := e.store.DB().ExecContext(ctx, "UPDATE connection_drafts SET expires_at=? WHERE id=?", e.store.Now().Add(-time.Minute).UnixMilli(), draft.ID); err != nil {
		t.Fatal(err)
	}
	ap, err := e.DecideApproval(ctx, DecideApprovalRequest{IDOrHandle: res.Approval.ID, Decision: "approve", Via: "app", DigestPrefix: res.Approval.Digest[:12]})
	if err != nil || ap.Status != store.ApprovalStatusFailed || !strings.Contains(ap.ErrorText, "Nothing was created") {
		t.Fatalf("failed approval: %+v %v", ap, err)
	}
	if _, err := e.store.GetConnectionByName(ctx, "expired"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("connection created: %v", err)
	}
}

// A refused extension must leave neither a new approval nor its received
// audit entry. An audit failure also rolls the extended draft and its MAC
// back. A retry can safely use the original draft.
func TestDraftExtensionAndApprovalCommitTogether(t *testing.T) {
	ctx, e := t.Context(), newTestEngine(t)
	st := e.store
	draft := store.ConnectionDraft{
		ID: "dr_atomic", Name: "atomic", Type: "postgres", Env: "dev",
		ExpiresAt: st.Now().Add(time.Minute).UnixMilli(),
	}
	if err := st.CreateConnectionDraft(ctx, &draft); err != nil {
		t.Fatal(err)
	}
	req := CommitDraftRequest{DraftID: draft.ID, ClientName: "codex"}
	sql := func(query string) {
		t.Helper()
		if _, err := st.DB().ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	for _, when := range []string{
		"BEFORE UPDATE OF expires_at ON connection_drafts",
		"BEFORE INSERT ON audit_setup_changes WHEN NEW.what='change-request'",
	} {
		sql("CREATE TRIGGER refuse_draft_commit " + when + " BEGIN SELECT RAISE(ABORT, 'test failure'); END")
		if res, err := e.CommitDraft(ctx, req); err == nil || res.Approval != nil || !strings.Contains(err.Error(), "test failure") {
			t.Fatalf("%s: %+v %v", when, res, err)
		}
		sql("DROP TRIGGER refuse_draft_commit")
		cur, err := st.GetConnectionDraft(ctx, draft.ID)
		if err != nil || cur.RowMAC != draft.RowMAC || cur.ExpiresAt != draft.ExpiresAt {
			t.Fatalf("draft after rollback: %+v %v", cur, err)
		}
		var n int
		for _, query := range []string{
			"SELECT COUNT(*) FROM approvals",
			"SELECT COUNT(*) FROM audit_setup_changes WHERE what='change-request'",
		} {
			if err := st.DB().QueryRowContext(ctx, query).Scan(&n); err != nil || n != 0 {
				t.Fatalf("%s: %d %v", query, n, err)
			}
		}
	}
	first, err := e.CommitDraft(ctx, req)
	if err != nil || first.Approval == nil {
		t.Fatalf("retry: %+v %v", first, err)
	}
	again, err := e.CommitDraft(ctx, req)
	if err != nil || again.Approval == nil || again.Approval.ID != first.Approval.ID || again.Approval.ExpiresAt != first.Approval.ExpiresAt {
		t.Fatalf("reused request: %+v %v", again, err)
	}
	cur, err := st.GetConnectionDraft(ctx, draft.ID)
	if err != nil || cur.ExpiresAt != first.Approval.ExpiresAt+approvalDraftMargin.Milliseconds() {
		t.Fatalf("draft expiry after reuse: %+v %v", cur, err)
	}
	if rep, err := st.VerifyAuditChain(ctx); err != nil || !rep.OK {
		t.Fatalf("chain after retry: %+v %v", rep, err)
	}
}
