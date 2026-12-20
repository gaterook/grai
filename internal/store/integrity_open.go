package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/vault"
)

var auditTables = []string{audit.TableToolCalls, audit.TableSetupChanges}

type recordVerdict int

const (
	recordTrusted recordVerdict = iota
	recordAhead
	recordForked
)

// compareRecord applies the startup rule to a valid head in grai.db and a valid
// outside record (S6). The record is accepted when it is the head itself, the
// head's confirmed record, or a later record written before its confirmation
// reached a head (same confirmed pointer, seq no greater than the head's). A
// record further on means grai.db is older than GRAI's last record; any other
// record means the two went separate ways.
func compareRecord(db integrityHead, dbBytes []byte, rec integrityHead, recBytes []byte) recordVerdict {
	switch {
	case bytes.Equal(dbBytes, recBytes):
		return recordTrusted
	case rec.Seq > db.Seq:
		return recordAhead
	case rec.Seq == db.Seq:
		return recordForked
	case db.Confirmed != nil && rec.Seq == db.Confirmed.Seq && recordSHA(recBytes) == db.Confirmed.SHA:
		return recordTrusted
	case samePointer(rec.Confirmed, db.Confirmed):
		return recordTrusted
	}
	return recordForked
}

func samePointer(a, b *recordPointer) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func rollbackText(v recordVerdict, dbSeq, recSeq int64) string {
	if v == recordAhead {
		return fmt.Sprintf("grai.db is older than GRAI's last record (%d < %d): it was restored from a copy or replaced. If you restored it yourself, review and accept.", dbSeq, recSeq)
	}
	return fmt.Sprintf("grai.db and GRAI's last record went separate ways (grai.db at %d, record at %d): grai.db was restored from a copy, or another copy of GRAI wrote the record. If you restored it yourself, review and accept.", dbSeq, recSeq)
}

// hasV2Data says whether grai.db holds data only a protected GRAI writes, so a
// missing head is a problem rather than a database of an earlier release.
func hasV2Data(ctx context.Context, q queryer) (bool, error) {
	for _, t := range auditTables {
		var one int
		err := q.QueryRowContext(ctx, `SELECT 1 FROM `+t+` WHERE row_mac <> '' LIMIT 1`).Scan(&one)
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
	}
	return false, nil
}

func (in *integrity) setTrusted(h integrityHead, b []byte) {
	in.stateMu.Lock()
	in.head, in.headBytes, in.ready = h, b, true
	in.stateMu.Unlock()
}

// openIntegrity runs the startup rules (design 3.3 with M4.1 and S6): it
// establishes the trusted head, compares it with the outside record and sets a
// hold when GRAI can't tell which records changed.
func (s *Store) openIntegrity(ctx context.Context, tries int, gap time.Duration) error {
	in := s.integ
	where := in.rec.rs.Where()
	dbBytes, err := readMetaBytes(ctx, s.db, integrityHeadMetaKey)
	if err != nil {
		return err
	}
	dbErr := errors.New("there is none")
	var dbHead integrityHead
	if dbBytes != nil {
		dbHead, dbErr = decodeHead(s.vault, dbBytes)
	}
	v2, err := hasV2Data(ctx, s.db)
	if err != nil {
		return err
	}
	recBytes, recErr := in.rec.load(tries, gap)
	var (
		recHead      integrityHead
		recDecodeErr error
	)
	if recErr == nil {
		recHead, recDecodeErr = decodeHead(s.vault, recBytes)
	}
	nowMs := s.now().UnixMilli()

	// No head and nothing only a protected GRAI writes: a fresh install or a
	// database of an earlier release.
	if dbBytes == nil && !v2 {
		var hold *IntegrityHold
		switch {
		case recErr == nil:
			hold = &IntegrityHold{Kind: HoldReplaced, Text: "grai.db was replaced by a copy older than GRAI's protection of its records.", Since: nowMs}
		case errors.Is(recErr, vault.ErrRecordNotFound):
		default:
			hold = &IntegrityHold{Kind: HoldRecordUnavailable, Text: unavailableText(where, recErr), Since: nowMs}
		}
		if in.readOnly {
			in.stateMu.Lock()
			in.notProtected = true
			in.head = integrityHead{V: integrityHeadVersion, Hold: hold}
			in.stateMu.Unlock()
			return nil
		}
		if hold != nil && hold.Kind == HoldRecordUnavailable {
			in.startupDB = &startupHead{}
			in.rec.setPaused(true)
		}
		return s.upgradeIntegrity(ctx, hold)
	}

	// The head in grai.db is missing or doesn't verify although GRAI protected
	// this database: start from the outside record when it verifies.
	if dbErr != nil {
		text := "The integrity record in grai.db is missing or didn't verify."
		var start integrityHead
		fromRecord := recErr == nil && recDecodeErr == nil
		if fromRecord {
			start = recHead.clone()
		} else {
			start, err = s.headFromRows(ctx)
			if err != nil {
				return err
			}
		}
		in.setTrusted(start, nil)
		return s.startupTransaction(ctx, HoldHeadMissing, text, fromRecord)
	}

	in.setTrusted(dbHead, dbBytes)
	var holdKind, holdText string
	switch {
	case errors.Is(recErr, vault.ErrRecordNotFound):
		if dbHead.Sealed {
			holdKind, holdText = HoldRecordMissing, fmt.Sprintf("GRAI's outside record in %s is missing.", where)
		}
	case recErr != nil:
		holdKind, holdText = HoldRecordUnavailable, unavailableText(where, recErr)
		if !in.readOnly {
			in.startupDB = &startupHead{head: dbHead.clone(), bytes: dbBytes}
			in.rec.setPaused(true)
		}
	case recDecodeErr != nil:
		holdKind, holdText = HoldRecordInvalid, fmt.Sprintf("GRAI's outside record in %s didn't verify: %v.", where, recDecodeErr)
	default:
		switch v := compareRecord(dbHead, dbBytes, recHead, recBytes); v {
		case recordTrusted:
			in.rec.found(recBytes, recHead.Seq)
		default:
			holdKind, holdText = HoldRollback, rollbackText(v, dbHead.Seq, recHead.Seq)
		}
	}
	return s.startupTransaction(ctx, holdKind, holdText, false)
}

func unavailableText(where string, err error) string {
	return fmt.Sprintf("GRAI couldn't read its outside record in %s (%v), so it can't tell whether grai.db is the one it wrote last.", where, err)
}

// startupTransaction sets the startup hold, checks the audit tails against the
// head and brings the outside record up to date. A read-only store keeps what
// it finds in memory.
func (s *Store) startupTransaction(ctx context.Context, holdKind, holdText string, advanceOwn bool) error {
	in := s.integ
	check := func(q queryer, st *integStage) error {
		nowMs := s.now().UnixMilli()
		if holdKind != "" {
			st.setHold(holdKind, holdText, nowMs)
		}
		for _, t := range auditTables {
			if advanceOwn {
				if err := s.advanceOverOwnRows(ctx, q, st, t); err != nil {
					return err
				}
			}
			if _, err := s.checkAuditTail(ctx, q, st, t); err != nil {
				return err
			}
		}
		return nil
	}
	if in.readOnly {
		st := in.begin()
		if err := check(s.db, st); err != nil {
			return err
		}
		in.stateMu.Lock()
		in.head = st.head
		in.stateMu.Unlock()
		return nil
	}
	if err := s.WithTx(ctx, func(tx *sql.Tx) error { return check(tx, in.cur) }); err != nil {
		return err
	}
	return s.syncRecordAtStartup(ctx)
}

// syncRecordAtStartup writes the head to the outside record (it may lag by up
// to a second) and seals the head after the first write.
func (s *Store) syncRecordAtStartup(ctx context.Context) error {
	in := s.integ
	in.mu.Lock()
	defer in.mu.Unlock()
	in.stateMu.RLock()
	b, seq := in.headBytes, in.head.Seq
	in.stateMu.RUnlock()
	if b == nil {
		return nil
	}
	if err := in.rec.writeNow(b, seq); err != nil {
		// The status shows the failure; the recorder retries in the background.
		return nil
	}
	return s.sealLocked(ctx)
}

// headFromRows builds a head when neither grai.db nor the outside record has
// a valid one: the baseline ends before the first row with a valid MAC.
func (s *Store) headFromRows(ctx context.Context) (integrityHead, error) {
	kr := s.vault.Keyring()
	h := integrityHead{V: integrityHeadVersion, Vault: kr.VaultID, Gen: kr.Generation, Origin: "upgrade", Rows: emptyRowsDigest(), Alarms: []IntegrityAlarm{}}
	for _, t := range auditTables {
		base, tail, err := s.guessBase(ctx, t)
		if err != nil {
			return h, err
		}
		if t == audit.TableToolCalls {
			h.Base.Tool, h.Audit.Tool = base, tail
		} else {
			h.Base.Setup, h.Audit.Setup = base, tail
		}
	}
	h.Base.At = s.now().UnixMilli()
	return h, nil
}

func (s *Store) guessBase(ctx context.Context, table string) (base, tail audit.Position, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, row_sha256, row_mac FROM `+table+` ORDER BY id ASC`)
	if err != nil {
		return base, tail, err
	}
	defer rows.Close()
	base = audit.Position{SHA: audit.Genesis}
	tail = base
	found := false
	for rows.Next() {
		var p audit.Position
		var mac string
		if err := rows.Scan(&p.ID, &p.SHA, &mac); err != nil {
			return base, tail, err
		}
		if !found && s.vault.VerifyAuditMAC(audit.RowMACPurpose, audit.RowMACData(table, p.SHA), mac) {
			found = true
		}
		if !found {
			base = p
		}
		tail = p
	}
	return base, tail, rows.Err()
}

// advanceOverOwnRows moves the head over rows after it that GRAI wrote (valid
// MAC, linked to the head's row): a head taken from an outside record that
// lagged behind grai.db.
func (s *Store) advanceOverOwnRows(ctx context.Context, q queryer, st *integStage, table string) error {
	pos := headPosition(&st.head, table)
	rows, err := q.QueryContext(ctx, `SELECT id, prev_sha256, row_sha256, row_mac FROM `+table+` WHERE id > ? ORDER BY id ASC`, pos.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	cur := *pos
	if cur.ID == 0 {
		cur.SHA = audit.Genesis
	}
	for rows.Next() {
		var p audit.Position
		var prev, mac string
		if err := rows.Scan(&p.ID, &prev, &p.SHA, &mac); err != nil {
			return err
		}
		if prev != cur.SHA || !s.vault.VerifyAuditMAC(audit.RowMACPurpose, audit.RowMACData(table, p.SHA), mac) {
			break
		}
		cur = p
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if cur != *pos {
		*pos = cur
		st.changed = true
	}
	return nil
}

// CheckIntegrity compares what GRAI wrote with grai.db and the outside record:
// the head in grai.db must be the one in memory, the audit tails must be where
// the head says, and the outside record must be the one GRAI wrote last (M4.2).
// New problems become alarms in one transaction. The daemon runs it every
// minute; it is cheap.
func (s *Store) CheckIntegrity(ctx context.Context) (IntegrityStatus, error) {
	in := s.integ
	if in.readOnly {
		return s.IntegrityStatus(), nil
	}
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		st := in.cur
		nowMs := s.now().UnixMilli()
		dbBytes, err := readMetaBytes(ctx, tx, integrityHeadMetaKey)
		if err != nil {
			return err
		}
		if !bytes.Equal(dbBytes, in.headBytes) {
			// flushStage rewrites GRAI's head (and raises the alarm) when the
			// stage changed; mark it so the head is written back.
			st.changed = true
		}
		for _, t := range auditTables {
			if _, err := s.checkAuditTail(ctx, tx, st, t); err != nil {
				return err
			}
		}
		s.checkRecord(st, nowMs)
		return nil
	})
	return s.IntegrityStatus(), err
}

// CheckAuditChain walks both audit chains (VerifyAuditChain) and keeps each
// problem it finds as an open alarm, so that status and the console show it.
// GRAI runs it once in the background after it starts; the per-transaction
// checks only look at the last rows.
func (s *Store) CheckAuditChain(ctx context.Context) (audit.VerifyReport, error) {
	rep, err := s.VerifyAuditChain(ctx)
	if err != nil || s.integ.readOnly || len(rep.Problems) == 0 {
		return rep, err
	}
	err = s.WithTx(ctx, func(*sql.Tx) error {
		st := s.integ.cur
		nowMs := s.now().UnixMilli()
		for _, p := range rep.Problems {
			st.addAlarm(AlarmAuditChain, p, "The audit history check found: "+p+".", nowMs)
		}
		return nil
	})
	return rep, err
}

// checkRecord compares the outside record with what GRAI wrote last. A record
// further on than the running head, or one from another line of heads, means
// another GRAI or a restored copy: the rollback hold, keeping the record as
// evidence. A record that doesn't verify or an older one of GRAI's own is
// rewritten, with an alarm. Read failures are a warning.
func (s *Store) checkRecord(st *integStage, nowMs int64) {
	in := s.integ
	r := in.rec
	if sd := in.startupDB; sd != nil {
		s.deferredRecordCheck(st, sd, nowMs)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.paused {
		return
	}
	b, err := r.rs.Load()
	setReadErr := func(msg string) {
		in.stateMu.Lock()
		in.recordReadErr = msg
		in.stateMu.Unlock()
	}
	switch {
	case errors.Is(err, vault.ErrRecordNotFound):
		setReadErr("")
		if r.written == nil {
			return
		}
		st.addAlarm(AlarmRecordChanged, "removed "+recordSHA(r.written), fmt.Sprintf("GRAI's outside record in %s was removed while GRAI ran; GRAI wrote it again.", r.rs.Where()), nowMs)
		r.writtenSeq = 0
		return
	case err != nil:
		setReadErr(err.Error())
		return
	}
	setReadErr("")
	if r.written != nil && bytes.Equal(b, r.written) {
		return
	}
	if r.written == nil && !st.head.Sealed {
		return
	}
	text := "Another copy of GRAI or another program changed GRAI's outside record."
	h, derr := decodeHead(s.vault, b)
	if derr == nil {
		v := compareRecord(st.head, nil, h, b)
		if v != recordTrusted || h.Seq >= st.head.Seq {
			st.setHold(HoldRollback, rollbackText(v, st.head.Seq, h.Seq), nowMs)
			st.addAlarm(AlarmRecordChanged, "record "+recordSHA(b), text, nowMs)
			r.paused = true
			return
		}
	}
	st.addAlarm(AlarmRecordChanged, "record "+recordSHA(b), text, nowMs)
	// Write GRAI's head again with the next head.
	r.writtenSeq = 0
}

// deferredRecordCheck runs the startup comparison once the outside record can
// be read (record_unavailable, M4.1): against the head grai.db had at startup.
func (s *Store) deferredRecordCheck(st *integStage, sd *startupHead, nowMs int64) {
	in := s.integ
	where := in.rec.rs.Where()
	b, err := in.rec.load(1, 0)
	if err != nil && !errors.Is(err, vault.ErrRecordNotFound) {
		in.stateMu.Lock()
		in.recordReadErr = err.Error()
		in.stateMu.Unlock()
		return
	}
	in.startupDB = nil
	in.stateMu.Lock()
	in.recordReadErr = ""
	in.stateMu.Unlock()
	kind, text := "", ""
	switch {
	case sd.bytes == nil:
		if err == nil {
			kind, text = HoldReplaced, "grai.db was replaced by a copy older than GRAI's protection of its records."
		}
	case errors.Is(err, vault.ErrRecordNotFound):
		if sd.head.Sealed {
			kind, text = HoldRecordMissing, fmt.Sprintf("GRAI's outside record in %s is missing.", where)
		}
	default:
		h, derr := decodeHead(s.vault, b)
		if derr != nil {
			kind, text = HoldRecordInvalid, fmt.Sprintf("GRAI's outside record in %s didn't verify: %v.", where, derr)
		} else if v := compareRecord(sd.head, sd.bytes, h, b); v != recordTrusted {
			kind, text = HoldRollback, rollbackText(v, sd.head.Seq, h.Seq)
		}
	}
	if st.head.Hold != nil && st.head.Hold.Kind == HoldRecordUnavailable {
		// The comparison ran: the hold for the unreadable record ends with it.
		st.head.Hold = nil
		kept := st.head.Alarms[:0:0]
		for _, a := range st.head.Alarms {
			if a.Kind != HoldRecordUnavailable {
				kept = append(kept, a)
			}
		}
		st.head.Alarms = kept
		st.changed = true
	}
	if kind != "" {
		st.setHold(kind, text, nowMs)
	}
	in.rec.setPaused(false)
	st.changed = true
}
