package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/vault"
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
// re-signs the rows whose earlier MACs verify and registers them (OD-S4), pins
// the old audit rows by their hashes (the baseline) and appends a setup change
// row; the old anchor goes. The default endpoint is created with its defaults
// in the same transaction when there is none. Then it writes the outside
// record at once.
func (s *Store) upgradeIntegrity(ctx context.Context, hold *IntegrityHold, alarms []startupAlarm) error {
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
	in.setRegistry(map[string]regEntry{})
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
		for _, a := range alarms {
			st.addAlarm(a.kind, a.subject, a.text, nowMs)
		}
		if err := s.reencryptLegacySecretsTx(ctx, tx); err != nil {
			return fmt.Errorf("store: bind stored secrets: %w", err)
		}
		if err := s.registerEarlierRowsTx(ctx, tx, st); err != nil {
			return fmt.Errorf("store: register protected rows: %w", err)
		}
		if err := s.ensureDefaultEndpointTx(ctx, tx, st, nowMs); err != nil {
			return fmt.Errorf("store: create default endpoint: %w", err)
		}
		// Protected rows that aren't registered are reported by the check.
		if err := s.checkProtectedRows(ctx, tx, st, nowMs); err != nil {
			return err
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
	if err := startupWrite(err); err != nil {
		return err
	}
	return s.syncRecordAtStartup(ctx)
}

// ensureDefaultEndpointTx creates the default endpoint with its defaults when
// the first head is written and there is none.
func (s *Store) ensureDefaultEndpointTx(ctx context.Context, tx *sql.Tx, st *integStage, nowMs int64) error {
	var one int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM endpoints WHERE slug = ?`, DefaultEndpointSlug).Scan(&one)
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	ep := Endpoint{
		ID:         DefaultEndpointID,
		Slug:       DefaultEndpointSlug,
		Name:       "Default",
		Env:        "",
		Enabled:    true,
		LimitsJSON: json.RawMessage(`{}`),
		CreatedAt:  nowMs,
		UpdatedAt:  nowMs,
	}
	return s.createEndpointTx(ctx, tx, st, &ep)
}

// registerEarlierRowsTx registers the protected rows of a database without a
// head. Endpoints, connections and tool pairs whose MAC of an earlier release
// verifies are signed again for v2; rows whose MAC fails stay unregistered,
// so GRAI keeps refusing them and the check reports them. Client grants and
// drafts had no MAC and are signed as found (a draft only when its lifetime is
// within bounds); stored secrets are registered when they open for their slot.
func (s *Store) registerEarlierRowsTx(ctx context.Context, tx *sql.Tx, st *integStage) error {
	v := s.vault
	var endpoints []Endpoint
	if err := eachRow(ctx, tx, `SELECT `+endpointCols+` FROM endpoints`, func(r *sql.Rows) error {
		e, err := scanEndpoint(r)
		endpoints = append(endpoints, e)
		return err
	}); err != nil {
		return err
	}
	for _, e := range endpoints {
		switch {
		case verifyEndpointMAC(v, e, purposeEndpointV1):
			if err := SignEndpoint(v, &e); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE endpoints SET row_mac=? WHERE id=?`, e.RowMAC, e.ID); err != nil {
				return err
			}
		case !verifyEndpointMAC(v, e, purposeEndpoint):
			continue
		}
		st.put(endpointKey(e.ID), e.RowMAC, "")
	}
	var conns []Connection
	if err := eachRow(ctx, tx, `SELECT `+connectionCols+` FROM connections`, func(r *sql.Rows) error {
		c, err := scanConnection(r)
		conns = append(conns, c)
		return err
	}); err != nil {
		return err
	}
	for _, c := range conns {
		switch {
		case verifyConnectionMAC(v, c, purposeConnectionV1):
			if err := SignConnection(v, &c); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE connections SET row_mac=? WHERE id=?`, c.RowMAC, c.ID); err != nil {
				return err
			}
		case !verifyConnectionMAC(v, c, purposeConnection):
			continue
		}
		st.put(connectionKey(c.ID), c.RowMAC, "")
	}
	var pairs []ToolPair
	if err := eachRow(ctx, tx, `SELECT `+toolPairCols+` FROM tool_pairs`, func(r *sql.Rows) error {
		p, err := scanToolPair(r)
		pairs = append(pairs, p)
		return err
	}); err != nil {
		return err
	}
	for _, p := range pairs {
		switch {
		case verifyToolPairMAC(v, p, purposeToolPairV1):
			if err := SignToolPair(v, &p); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE tool_pairs SET row_mac=? WHERE id=?`, p.RowMAC, p.ID); err != nil {
				return err
			}
		case !verifyToolPairMAC(v, p, purposeToolPair):
			continue
		}
		st.put(toolPairKey(p.ID), p.RowMAC, toolPairOwner(p.EndpointID, p.ConnectionID))
	}
	var grants []ClientGrant
	if err := eachRow(ctx, tx, `SELECT `+clientGrantCols+` FROM client_grants`, func(r *sql.Rows) error {
		g, err := scanClientGrant(r)
		grants = append(grants, g)
		return err
	}); err != nil {
		return err
	}
	for _, g := range grants {
		if err := SignClientGrant(v, &g); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE client_grants SET row_mac=? WHERE id=?`, g.RowMAC, g.ID); err != nil {
			return err
		}
		st.put(clientGrantKey(g.ID), g.RowMAC, clientGrantOwner(g.EndpointID, g.ClientName))
	}
	var drafts []ConnectionDraft
	if err := eachRow(ctx, tx, `SELECT `+draftCols+` FROM connection_drafts`, func(r *sql.Rows) error {
		d, err := scanDraft(r)
		drafts = append(drafts, d)
		return err
	}); err != nil {
		return err
	}
	for _, d := range drafts {
		if checkDraftLifetime(d) != nil || SignConnectionDraft(v, &d) != nil {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE connection_drafts SET row_mac=? WHERE id=?`, d.RowMAC, d.ID); err != nil {
			return err
		}
		st.put(draftKey(d.ID), d.RowMAC, "")
	}
	for _, t := range legacySecretTables {
		type secretRow struct {
			owner, field string
			version      int
			ct           []byte
		}
		var all []secretRow
		if err := eachRow(ctx, tx, `SELECT `+t.ownerColumn+`, field, version, ciphertext FROM `+t.table, func(r *sql.Rows) error {
			var sr secretRow
			err := r.Scan(&sr.owner, &sr.field, &sr.version, &sr.ct)
			all = append(all, sr)
			return err
		}); err != nil {
			return err
		}
		for _, sr := range all {
			pt, err := v.DecryptSecretFor(t.owner(sr.owner), sr.field, sr.version, sr.ct)
			if errors.Is(err, vault.ErrClosed) {
				return err
			}
			if err != nil {
				continue
			}
			vault.ZeroBytes(pt)
			key := secretKey(sr.owner, sr.field)
			if t.table == "draft_secrets" {
				key = draftSecretKey(sr.owner, sr.field)
			}
			st.put(key, secretTag(sr.version, sr.ct), secretOwner(sr.owner))
		}
	}
	return nil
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
