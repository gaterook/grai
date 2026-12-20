package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/gaterook/grai/internal/audit"
)

// This file protects a database that has no integrity head yet: a fresh
// install, or a database of an earlier release (design 3.6). It is
// self-contained so that it can go when earlier releases no longer need it.

func emptyRowsDigest() rowsDigest {
	sum := sha256.Sum256([]byte("[]"))
	return rowsDigest{N: 0, SHA: hex.EncodeToString(sum[:])}
}

// upgradeIntegrity writes the first head in one transaction. For a database
// of an earlier release it first checks the old audit anchor and chain and
// keeps what it finds as open alarms, binds stored secrets to their slots,
// pins the old audit rows by their hashes (the baseline) and appends a setup
// change row; the old anchor goes. Then it writes the outside record at once.
func (s *Store) upgradeIntegrity(ctx context.Context, hold *IntegrityHold) error {
	in := s.integ
	kr := s.vault.Keyring()
	in.setTrusted(integrityHead{
		V:      integrityHeadVersion,
		Vault:  kr.VaultID,
		Gen:    kr.Generation,
		Origin: "fresh",
		Rows:   emptyRowsDigest(),
		Alarms: []IntegrityAlarm{},
	}, nil)
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		st := in.cur
		nowMs := s.now().UnixMilli()
		tool, err := auditTail(ctx, tx, audit.TableToolCalls)
		if err != nil {
			return err
		}
		setup, err := auditTail(ctx, tx, audit.TableSetupChanges)
		if err != nil {
			return err
		}
		st.head.Base = headBase{At: nowMs, Tool: tool, Setup: setup}
		st.head.Audit = audit.Heads{Tool: tool, Setup: setup}
		st.changed = true
		legacyRaw, err := readMetaBytes(ctx, tx, audit.HeadAnchorMetaKey)
		if err != nil {
			return err
		}
		upgrade := legacyRaw != nil || tool.ID > 0 || setup.ID > 0
		var (
			problems    []string
			anchorState = "missing"
		)
		if upgrade {
			st.head.Origin = "upgrade"
			problems, anchorState, err = s.legacyAuditProblems(ctx, tx, legacyRaw)
			if err != nil {
				return err
			}
		}
		if hold != nil {
			st.setHold(hold.Kind, hold.Text, nowMs)
		}
		if err := s.reencryptLegacySecretsTx(ctx, tx); err != nil {
			return fmt.Errorf("store: bind stored secrets: %w", err)
		}
		if upgrade {
			details, err := json.Marshal(map[string]any{
				"toolCalls":    tool.ID,
				"setupChanges": setup.ID,
				"legacyAnchor": anchorState,
				"problems":     problems,
			})
			if err != nil {
				return err
			}
			reason := fmt.Sprintf("GRAI now signs every audit row it writes; the %d agent call row(s) and %d setup change row(s) from before are pinned by their hashes", tool.ID, setup.ID)
			if len(problems) > 0 {
				reason += fmt.Sprintf("; %d problem(s) in the old audit history: %s", len(problems), problems[0])
			}
			if err := s.appendSetupChangeStaged(ctx, tx, st, &audit.SetupChangeRow{
				CreatedAtMs: nowMs,
				What:        "integrity-upgrade",
				Subject:     "grai.db",
				ChangeTo:    "protected",
				Reason:      reason,
				ByActor:     "grai",
				DetailsJSON: details,
			}); err != nil {
				return err
			}
			for _, p := range problems {
				st.addAlarm(AlarmLegacyAudit, p, "Before GRAI protected its records: "+p, nowMs)
			}
		}
		if legacyRaw != nil {
			if _, err := tx.ExecContext(ctx, `DELETE FROM meta WHERE key = ?`, audit.HeadAnchorMetaKey); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return s.syncRecordAtStartup(ctx)
}

// legacyAuditProblems checks the anchor and the chains of an earlier release.
// The anchor's verifiedFrom is used only when its MAC verifies; otherwise the
// chains are walked from their start.
func (s *Store) legacyAuditProblems(ctx context.Context, q queryer, raw []byte) ([]string, string, error) {
	calls, err := listToolCalls(ctx, q, 0)
	if err != nil {
		return nil, "", err
	}
	changes, err := listSetupChanges(ctx, q, 0)
	if err != nil {
		return nil, "", err
	}
	if raw == nil {
		if len(calls) == 0 && len(changes) == 0 {
			return nil, "missing", nil
		}
		return audit.VerifyLegacyChain(s.vault, nil, calls, changes).Problems, "missing", nil
	}
	var anchor audit.HeadAnchor
	if err := json.Unmarshal(raw, &anchor); err != nil {
		problems := []string{"the stored head of the audit chain can't be read"}
		rep := audit.VerifyLegacyChain(s.vault, nil, calls, changes)
		return append(problems, withoutNoAnchor(rep.Problems)...), "unreadable", nil
	}
	if !audit.VerifyHeadAnchor(s.vault, anchor) {
		problems := []string{"the stored head of the audit chain didn't verify"}
		rep := audit.VerifyLegacyChain(s.vault, nil, calls, changes)
		return append(problems, withoutNoAnchor(rep.Problems)...), "invalid", nil
	}
	return audit.VerifyLegacyChain(s.vault, &anchor, calls, changes).Problems, "valid", nil
}

func withoutNoAnchor(problems []string) []string {
	out := problems[:0:0]
	for _, p := range problems {
		if p != "the audit history has no anchor yet" {
			out = append(out, p)
		}
	}
	return out
}
