package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/audit"
)

// MaxDraftLifetime bounds how long a connection draft can live from its creation,
// however often it is extended for a change request that waits or runs.
const MaxDraftLifetime = 24 * time.Hour

// DraftExpiredError reports a connection draft that is past its expiry. GRAI no longer
// uses it, never decrypts its secrets, and the maintenance purge removes it. It counts
// as ErrNotFound, so callers that only handle a missing draft keep working; callers
// that want the time use errors.As.
type DraftExpiredError struct {
	ID        string
	ExpiresAt int64
}

func (e *DraftExpiredError) Error() string {
	return fmt.Sprintf("Connection draft %s expired at %s. GRAI can no longer use it or its secrets. Start again from Add connection.",
		e.ID, time.UnixMilli(e.ExpiresAt).Local().Format("2006-01-02 15:04:05 MST"))
}

// Is makes a DraftExpiredError match ErrNotFound.
func (e *DraftExpiredError) Is(target error) bool { return target == ErrNotFound }

// checkDraftLifetime refuses a draft without an expiry or one that would outlive
// MaxDraftLifetime.
func checkDraftLifetime(d ConnectionDraft) error {
	if d.ExpiresAt <= 0 {
		return fmt.Errorf("store: connection draft %s has no expiry", d.ID)
	}
	if d.ExpiresAt > d.CreatedAt+MaxDraftLifetime.Milliseconds() {
		return fmt.Errorf("store: connection draft %s would live longer than %s", d.ID, MaxDraftLifetime)
	}
	return nil
}

// ExtendConnectionDraft keeps a draft alive until at least until, so a change request
// that waits for the person or runs still finds it. The new expiry never passes
// created_at + MaxDraftLifetime and never moves earlier. d is the draft as the caller
// read it: when its expiry changed since, nothing is written and ErrConflict returns.
// An expired draft is not extended, nor one changed outside GRAI. It returns the draft
// as written.
func (s *Store) ExtendConnectionDraft(ctx context.Context, d ConnectionDraft, until int64) (ConnectionDraft, error) {
	var out ConnectionDraft
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		cur, err := s.liveDraftTx(ctx, tx, s.integ.cur, d.ID, s.now().UnixMilli())
		if err != nil {
			return err
		}
		if cur.ExpiresAt != d.ExpiresAt || cur.CreatedAt != d.CreatedAt {
			return ErrConflict
		}
		out, err = s.extendDraftTx(ctx, tx, cur, until)
		return err
	})
	if err != nil {
		return ConnectionDraft{}, err
	}
	return out, nil
}

// KeepApprovalDraftTx reads the latest verified draft and extends its life
// in the same transaction that creates or reuses its approval.
func (s *Store) KeepApprovalDraftTx(ctx context.Context, tx *sql.Tx, id string, until int64) error {
	cur, err := s.liveDraftTx(ctx, tx, s.integ.cur, id, s.now().UnixMilli())
	if err != nil {
		return err
	}
	_, err = s.extendDraftTx(ctx, tx, cur, until)
	return err
}

func (s *Store) extendDraftTx(ctx context.Context, tx *sql.Tx, cur ConnectionDraft, until int64) (ConnectionDraft, error) {
	until = min(until, cur.CreatedAt+MaxDraftLifetime.Milliseconds())
	if until <= cur.ExpiresAt {
		return cur, nil
	}
	next := cur
	next.ExpiresAt = until
	if err := s.writeDraftTx(ctx, tx, s.integ.cur, cur, &next); err != nil {
		return ConnectionDraft{}, err
	}
	return next, nil
}

// PurgeExpiredConnectionDrafts removes expired drafts with their secrets and returns
// the ids it removed. A draft stays while a change request for it, whose row MAC
// verifies, is RUNNING, or is PENDING and unexpired; the PENDING hold ends at
// created_at + MaxDraftLifetime. Status is not covered by the MAC, so a forged request
// row (whose MAC fails) keeps nothing alive. One setup change row "drafts-expired"
// records each purge that removed a draft.
func (s *Store) PurgeExpiredConnectionDrafts(ctx context.Context) ([]string, error) {
	nowMs := s.now().UnixMilli()
	var purged []string
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		purged = nil
		type candidate struct {
			id, name  string
			createdAt int64
		}
		rows, err := tx.QueryContext(ctx,
			`SELECT id, name, created_at FROM connection_drafts WHERE expires_at <= ? ORDER BY id`, nowMs)
		if err != nil {
			return err
		}
		var candidates []candidate
		for rows.Next() {
			var c candidate
			if err := rows.Scan(&c.id, &c.name, &c.createdAt); err != nil {
				rows.Close()
				return err
			}
			candidates = append(candidates, c)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if len(candidates) == 0 {
			return nil
		}

		type removed struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Secrets int    `json:"secrets"`
		}
		var gone []removed
		for _, c := range candidates {
			running, pending, err := s.draftHeldTx(ctx, tx, c.id, nowMs)
			if err != nil {
				return err
			}
			if running || (pending && c.createdAt+MaxDraftLifetime.Milliseconds() > nowMs) {
				continue
			}
			var secrets int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM draft_secrets WHERE draft_id=?`, c.id).Scan(&secrets); err != nil {
				return err
			}
			// draft_secrets go with the draft (ON DELETE CASCADE); deleting them first
			// keeps that true even on a connection without foreign keys.
			if _, err := tx.ExecContext(ctx, `DELETE FROM draft_secrets WHERE draft_id=?`, c.id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM connection_drafts WHERE id=? AND expires_at <= ?`, c.id, nowMs); err != nil {
				return err
			}
			s.integ.cur.delDraftRows(c.id, true)
			gone = append(gone, removed{ID: c.id, Name: c.name, Secrets: secrets})
			purged = append(purged, c.id)
		}
		if len(gone) == 0 {
			return nil
		}
		names := make([]string, 0, len(gone))
		for _, g := range gone {
			names = append(names, g.Name)
		}
		sort.Strings(names)
		subject := strings.Join(names, ", ")
		if len(subject) > 400 {
			subject = subject[:400] + "..."
		}
		details, err := json.Marshal(map[string]any{"drafts": gone})
		if err != nil {
			return err
		}
		return s.AppendSetupChangeTx(ctx, tx, &audit.SetupChangeRow{
			CreatedAtMs: nowMs,
			What:        "drafts-expired",
			Subject:     subject,
			ChangeTo:    "removed",
			Reason:      fmt.Sprintf("%d expired connection draft(s) removed with their secrets", len(gone)),
			ByActor:     "grai",
			DetailsJSON: details,
		})
	})
	if err != nil {
		return nil, err
	}
	return purged, nil
}

// draftHeldTx says whether a change request for the draft, whose row MAC verifies, is
// RUNNING, or PENDING and unexpired.
func (s *Store) draftHeldTx(ctx context.Context, tx *sql.Tx, draftID string, nowMs int64) (running, pending bool, err error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT `+approvalSelectCols+` FROM approvals
		 WHERE connection_id=? AND kind=? AND (status='RUNNING' OR (status='PENDING' AND expires_at > ?))`,
		draftID, string(ApprovalKindChangeRequest), nowMs)
	if err != nil {
		return false, false, err
	}
	defer rows.Close()
	open, err := scanApprovals(rows)
	if err != nil {
		return false, false, err
	}
	for _, a := range open {
		if !VerifyApproval(s.vault, a) {
			continue
		}
		switch a.Status {
		case ApprovalStatusRunning:
			running = true
		case ApprovalStatusPending:
			pending = true
		}
	}
	return running, pending, nil
}
