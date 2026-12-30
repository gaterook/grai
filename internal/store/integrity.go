package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/vault"
)

// GRAI's integrity head is a small MAC'd document in meta (integrityHeadMetaKey)
// that names what GRAI last wrote: the last row of each audit chain, the start
// of the MAC'd part of each chain, a sequence number that grows with every
// transaction that changes it, open alarms and a hold. GRAI keeps the trusted
// copy in memory while it runs, so the copy in grai.db can't steer it, and
// copies it to an outside record (vault.RecordStore) so that a grai.db put back
// from an older copy is noticed at the next start.

const (
	integrityHeadMetaKey = "integrity.head"
	integrityHeadPurpose = "integrity-head/v2"
	integrityHeadVersion = 2

	// maxAlarms is the number of open alarms the head keeps; alarms GRAI can
	// find again (rows without a MAC) are dropped first when it is reached.
	maxAlarms = 32
	// maxKeptAlarms bounds the head when every open alarm is one GRAI can't
	// find again: beyond it new ones are only counted (and logged).
	maxKeptAlarms = 256
)

// Hold kinds: GRAI can't tell which records changed, so it asks the person
// about every action until they review the problem and accept.
const (
	HoldReplaced          = "replaced"
	HoldHeadMissing       = "head_missing"
	HoldRecordMissing     = "record_missing"
	HoldRecordInvalid     = "record_invalid"
	HoldRecordUnavailable = "record_unavailable"
	HoldRollback          = "rollback"
	HoldSecondWriter      = "second_writer"
	HoldRegistryChanged   = "registry_changed"
)

// Alarm kinds besides the hold kinds (a hold adds an alarm of its own kind).
const (
	AlarmAuditRowsAdded   = "audit_rows_added"
	AlarmAuditRowsRemoved = "audit_rows_removed"
	AlarmAuditRowChanged  = "audit_row_changed"
	AlarmHeadChanged      = "head_changed"
	AlarmRecordChanged    = "record_changed"
	AlarmLegacyAudit      = "legacy_audit"
	AlarmAuditChain       = "audit_chain"
	// Protected rows: changed (stale or a MAC that fails), added (not written
	// by GRAI) or removed outside GRAI. Each alarm covers one table.
	AlarmRowsChanged = "rows_changed"
	AlarmRowsAdded   = "rows_added"
	AlarmRowsRemoved = "rows_removed"
	// AlarmDefaultEndpoint: the default endpoint was removed and GRAI created it
	// again turned off and read-only (M7).
	AlarmDefaultEndpoint = "default_endpoint_removed"
	// AlarmVaultChanged: a head in grai.db or the outside record names
	// another vault key. Accept refuses while it is open.
	AlarmVaultChanged = "vault_changed"
)

// ErrReadOnly is returned by writes to a store opened read-only.
var ErrReadOnly = errors.New("store: grai.db is open read-only")

// IntegrityAlarm is an open problem GRAI found in its records.
type IntegrityAlarm struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// Scope names the table of a protected-row alarm; GRAI keeps one alarm per
	// kind and table, replaced when what it finds there changes.
	Scope string `json:"scope,omitempty"`
	Text  string `json:"text"`
	At    int64  `json:"at"`
}

// IntegrityHold is set when GRAI can't tell which of its records changed.
type IntegrityHold struct {
	Kind  string `json:"kind"`
	Text  string `json:"text"`
	Since int64  `json:"since"`
}

type headBase struct {
	At    int64          `json:"at"`
	Tool  audit.Position `json:"tool"`
	Setup audit.Position `json:"setup"`
}

type rowsDigest struct {
	N   int    `json:"n"`
	SHA string `json:"sha"`
}

// recordPointer names an outside record write that succeeded: its head's seq
// and the SHA-256 of the record bytes.
type recordPointer struct {
	Seq int64  `json:"seq"`
	SHA string `json:"sha"`
}

type integrityHead struct {
	V      int    `json:"v"`
	Vault  string `json:"vault"`
	Gen    int64  `json:"gen"`
	Seq    int64  `json:"seq"`
	Sealed bool   `json:"sealed"`
	// Origin is how the current baseline started: fresh, upgrade or accepted.
	Origin string `json:"origin"`
	// Base is the last row of each chain from before GRAI's row MACs.
	Base headBase `json:"base"`
	// Audit is the last row of each chain as GRAI wrote it.
	Audit audit.Heads `json:"audit"`
	Rows  rowsDigest  `json:"rows"`
	// GateRook is the SHA-256 of the list of remembered GateRook builds
	// (gaterook.go), empty when there is none.
	GateRook string `json:"gateRook,omitempty"`
	// Confirmed is the last outside record write known to have succeeded.
	Confirmed     *recordPointer   `json:"confirmed"`
	Hold          *IntegrityHold   `json:"hold"`
	Alarms        []IntegrityAlarm `json:"alarms"`
	AlarmsDropped int              `json:"alarmsDropped"`
	At            int64            `json:"at"`
}

func (h integrityHead) clone() integrityHead {
	c := h
	if h.Confirmed != nil {
		p := *h.Confirmed
		c.Confirmed = &p
	}
	if h.Hold != nil {
		x := *h.Hold
		c.Hold = &x
	}
	c.Alarms = append([]IntegrityAlarm(nil), h.Alarms...)
	return c
}

var (
	errHeadUnparsable = errors.New("it can't be read")
	errHeadMAC        = errors.New("its MAC doesn't verify")
	errHeadVault      = errors.New("it belongs to another vault")
	errHeadVersion    = errors.New("it has an unknown format")
)

// encodeHead returns the meta value (and outside record) of h: canonical JSON
// {"head": h, "mac": MAC}.
func encodeHead(v *vault.Vault, h integrityHead) ([]byte, error) {
	body, err := canonical.Marshal(h)
	if err != nil {
		return nil, err
	}
	mac := v.AuditMAC(integrityHeadPurpose, body)
	if mac == "" {
		return nil, vault.ErrClosed
	}
	return canonical.Marshal(map[string]any{"head": json.RawMessage(body), "mac": mac})
}

// decodeHead verifies and parses a meta value or outside record.
func decodeHead(v *vault.Vault, raw []byte) (integrityHead, error) {
	var env struct {
		Head json.RawMessage `json:"head"`
		MAC  string          `json:"mac"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || len(env.Head) == 0 {
		return integrityHead{}, errHeadUnparsable
	}
	body, err := canonical.MarshalJSONRaw(env.Head)
	if err != nil {
		return integrityHead{}, errHeadUnparsable
	}
	if !v.VerifyAuditMAC(integrityHeadPurpose, body, env.MAC) {
		return integrityHead{}, errHeadMAC
	}
	var h integrityHead
	if err := json.Unmarshal(env.Head, &h); err != nil {
		return integrityHead{}, errHeadUnparsable
	}
	if h.V != integrityHeadVersion {
		return integrityHead{}, errHeadVersion
	}
	if h.Vault != v.Keyring().VaultID {
		return integrityHead{}, errHeadVault
	}
	return h, nil
}

func alarmID(kind, subject string) string {
	sum := sha256.Sum256([]byte(kind + "\n" + subject))
	return hex.EncodeToString(sum[:])[:16]
}

// droppableAlarm says whether GRAI can find the problem again later (an audit
// row without a valid MAC keeps failing the chain check), so the alarm may give
// way under the cap. Removed rows, a changed head or record and holds can't be
// found again. Protected-row alarms are kept too: there is at most one per
// kind and table, so they can't crowd others out, and a dropped one would be
// found and logged again at every check.
func droppableAlarm(kind string) bool {
	return kind == AlarmAuditRowsAdded || kind == AlarmAuditChain
}

// integrity is the store's integrity state. mu is held by WithTx for the whole
// transaction (GRAI has one writer); stateMu guards what readers see.
type integrity struct {
	v        *vault.Vault
	readOnly bool
	rec      *recorder
	now      func() time.Time

	mu  sync.Mutex
	cur *integStage

	stateMu   sync.RWMutex
	head      integrityHead
	headBytes []byte
	// reg is the registry of protected rows GRAI wrote last (registry.go).
	reg   map[string]regEntry
	ready bool
	// notProtected: a read-only open of a database GRAI hasn't protected yet.
	notProtected bool
	// startupDB is kept while the outside record couldn't be read at startup:
	// the comparison runs when it can be read, against the head found then.
	startupDB *startupHead
	// recordReadErr is the last runtime read failure of the outside record.
	recordReadErr string
}

type startupHead struct {
	head  integrityHead
	bytes []byte // nil: grai.db had no head
}

// integStage is a transaction's working copy of the head and its registry
// changes.
type integStage struct {
	in      *integrity
	head    integrityHead
	changed bool
	// sync: wait for the outside record before reporting success (M4.3).
	sync bool
	// sealOnly: the transaction only records a confirmed record write, so its
	// head isn't copied to the record again.
	sealOnly bool
	alarms   []IntegrityAlarm
	bytes    []byte
	// headSeen: the transaction already compared the head in grai.db with
	// GRAI's (CheckIntegrity).
	headSeen bool
	// resume: the recorder writes again (Accept ends the hold that paused it).
	resume bool

	// reg holds staged registry changes (nil: the row is gone); regRewrite
	// rewrites integrity_rows from the registry.
	reg        map[string]*regEntry
	regChanged bool
	regRewrite bool
	mergedReg  map[string]regEntry
	regFile    []byte
}

func (in *integrity) snapshot() integrityHead {
	in.stateMu.RLock()
	defer in.stateMu.RUnlock()
	return in.head.clone()
}

func (in *integrity) begin() *integStage {
	in.stateMu.RLock()
	defer in.stateMu.RUnlock()
	return &integStage{in: in, head: in.head.clone()}
}

// addAlarm opens an alarm unless the same one is open; it reports whether the
// alarm is new. Every new alarm gets a setup change row, also one the cap
// keeps out of the head.
func (st *integStage) addAlarm(kind, subject, text string, at int64) bool {
	return st.addScopedAlarm(kind, "", subject, text, at)
}

func (st *integStage) addScopedAlarm(kind, scope, subject, text string, at int64) bool {
	id := alarmID(kind, subject)
	for _, a := range st.head.Alarms {
		if a.ID == id {
			return false
		}
	}
	a := IntegrityAlarm{ID: id, Kind: kind, Scope: scope, Text: text, At: at}
	st.alarms = append(st.alarms, a)
	st.changed = true
	if len(st.head.Alarms) >= maxAlarms {
		dropped := false
		for i, old := range st.head.Alarms {
			if droppableAlarm(old.Kind) {
				st.head.Alarms = append(st.head.Alarms[:i:i], st.head.Alarms[i+1:]...)
				dropped = true
				break
			}
		}
		if !dropped && (droppableAlarm(kind) || len(st.head.Alarms) >= maxKeptAlarms) {
			st.head.AlarmsDropped++
			return true
		}
		if dropped {
			st.head.AlarmsDropped++
		}
	}
	st.head.Alarms = append(st.head.Alarms, a)
	return true
}

// replaceAlarm opens the alarm of a kind and scope (a table) for what GRAI
// finds now: unchanged when it is the open one, otherwise it takes the place of
// the earlier alarm of that kind and scope.
func (st *integStage) replaceAlarm(kind, scope, subject, text string, at int64) {
	id := alarmID(kind, scope+"\n"+subject)
	kept := st.head.Alarms[:0:0]
	for _, a := range st.head.Alarms {
		if a.ID == id {
			return
		}
		if a.Kind == kind && a.Scope == scope {
			continue
		}
		kept = append(kept, a)
	}
	st.head.Alarms = kept
	st.changed = true
	st.addScopedAlarm(kind, scope, scope+"\n"+subject, text, at)
}

// setHold sets the hold (a hold that is already set stays) and adds its alarm.
func (st *integStage) setHold(kind, text string, at int64) {
	if st.head.Hold == nil {
		st.head.Hold = &IntegrityHold{Kind: kind, Text: text, Since: at}
		st.changed = true
	}
	st.addAlarm(kind, text, text, at)
}

// stage returns the running transaction's integrity stage.
func (s *Store) stage() (*integStage, error) {
	if s.integ.cur == nil {
		return nil, errors.New("store: audit rows and protected rows are written only inside WithTx")
	}
	return s.integ.cur, nil
}

// WithTx executes fn inside a SQLite transaction, committing on nil error and
// rolling back otherwise. It is GRAI's only writer: it holds the integrity lock
// for the whole transaction, and before the commit it writes the new integrity
// head when fn changed audit rows (or alarms). After the commit the head goes to
// the outside record: in the background, or before WithTx returns when the
// transaction is security-relevant; then a failed record write returns a
// RecordNotSavedError although the transaction is committed.
//
// fn must not call WithTx, or read through the store's *sql.DB.
func (s *Store) WithTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	in := s.integ
	if in.readOnly {
		return ErrReadOnly
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	return s.withTxLocked(ctx, fn)
}

func (s *Store) withTxLocked(ctx context.Context, fn func(tx *sql.Tx) error) error {
	in := s.integ
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	st := in.begin()
	in.cur = st
	defer func() { in.cur = nil }()
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := s.flushStage(ctx, tx, st); err != nil {
		_ = tx.Rollback()
		return err
	}
	// Readers of protected rows hold stateMu while they read a row and look it
	// up in the registry, so the commit and the new registry are one step for
	// them: they never see a new row with the old registry.
	in.stateMu.Lock()
	if err := tx.Commit(); err != nil {
		in.stateMu.Unlock()
		return err
	}
	if st.changed {
		in.applyLocked(st)
	}
	in.stateMu.Unlock()
	if st.resume {
		in.rec.setPaused(false)
	}
	if !st.changed || st.sealOnly {
		return nil
	}
	if !st.sync {
		in.rec.offer(st.bytes, st.head.Seq, st.regFile)
		return nil
	}
	if err := in.rec.writeNow(st.bytes, st.head.Seq, st.regFile); err != nil {
		return err
	}
	return s.sealLocked(ctx)
}

// applyLocked publishes a committed stage; the caller holds stateMu.
func (in *integrity) applyLocked(st *integStage) {
	in.head = st.head
	in.headBytes = st.bytes
	if st.mergedReg != nil {
		in.reg = st.mergedReg
	}
}

// flushStage writes the new head, after checking that the head in grai.db is
// the one GRAI wrote and appending a setup change row for every new alarm.
func (s *Store) flushStage(ctx context.Context, tx *sql.Tx, st *integStage) error {
	in := s.integ
	if !st.changed {
		return nil
	}
	nowMs := s.now().UnixMilli()
	if in.headBytes != nil && !st.headSeen {
		dbBytes, err := readMetaBytes(ctx, tx, integrityHeadMetaKey)
		if err != nil {
			return err
		}
		if !bytes.Equal(dbBytes, in.headBytes) {
			s.headDiffers(st, dbBytes, nowMs)
		}
	}
	if len(st.alarms) > 0 {
		// An alarm is evidence: it reaches the outside record before WithTx returns.
		st.sync = true
	}
	for i := 0; i < len(st.alarms); i++ {
		a := st.alarms[i]
		if err := s.appendSetupChangeStaged(ctx, tx, st, &audit.SetupChangeRow{
			CreatedAtMs: nowMs,
			What:        "integrity-alarm",
			Subject:     truncateText(a.Text, 400),
			ChangeTo:    a.Kind,
			ByActor:     "grai",
		}); err != nil {
			return err
		}
	}
	st.head.Seq++
	st.head.At = nowMs
	if p := in.rec.confirmedPointer(); p != nil && (st.head.Confirmed == nil || p.Seq > st.head.Confirmed.Seq) {
		st.head.Confirmed = p
	}
	if st.regChanged || st.regRewrite {
		merged := st.merged()
		digest, tuples, err := registryDigest(merged)
		if err != nil {
			return err
		}
		if st.regRewrite {
			err = rewriteRegistryTable(ctx, tx, merged)
		} else {
			err = writeRegistryChanges(ctx, tx, st.reg)
		}
		if err != nil {
			return err
		}
		if st.regFile, err = encodeRegistryFile(s.vault.Keyring().VaultID, st.head.Seq, tuples); err != nil {
			return err
		}
		st.head.Rows = digest
		st.mergedReg = merged
	}
	b, err := encodeHead(s.vault, st.head)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO meta(key, value, updated_at) VALUES(?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		integrityHeadMetaKey, string(b), nowMs); err != nil {
		return err
	}
	st.bytes = b
	return nil
}

// headDiffers handles a head in grai.db that isn't the one GRAI wrote: a valid
// head further on was written by another GRAI process on this home (a second
// writer, S3), anything else was changed outside GRAI. GRAI goes on from its
// own head either way; grai.db can't steer it.
func (s *Store) headDiffers(st *integStage, dbBytes []byte, nowMs int64) {
	// The registry table goes back to GRAI's own with its head.
	st.regRewrite = true
	h, err := decodeHead(s.vault, dbBytes)
	if err == nil && h.Seq > st.head.Seq {
		st.setHold(HoldSecondWriter, fmt.Sprintf("Another copy of GRAI wrote to grai.db while this one ran (its record is at %d, this one's at %d).", h.Seq, st.head.Seq), nowMs)
		st.head.Seq = h.Seq
		return
	}
	st.addAlarm(AlarmHeadChanged, fmt.Sprintf("seq %d", st.head.Seq), "The integrity record in grai.db was changed outside GRAI; GRAI restored its own.", nowMs)
}

func readMetaBytes(ctx context.Context, q queryer, key string) ([]byte, error) {
	var val string
	err := q.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return []byte(val), nil
}

func truncateText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// auditTail reads the last row of an audit chain.
func auditTail(ctx context.Context, q queryer, table string) (audit.Position, error) {
	var p audit.Position
	err := q.QueryRowContext(ctx, `SELECT id, row_sha256 FROM `+table+` ORDER BY id DESC LIMIT 1`).Scan(&p.ID, &p.SHA)
	if errors.Is(err, sql.ErrNoRows) {
		return audit.Position{SHA: audit.Genesis}, nil
	}
	return p, err
}

func auditLabels(table string) (one, many string) {
	if table == audit.TableToolCalls {
		return "Agent call row", "Agent call rows"
	}
	return "Setup change row", "Setup change rows"
}

func headPosition(h *integrityHead, table string) *audit.Position {
	if table == audit.TableToolCalls {
		return &h.Audit.Tool
	}
	return &h.Audit.Setup
}

// checkAuditTail compares the last row of an audit chain with the head and
// raises alarms for rows added, removed or changed outside GRAI. It returns
// the actual tail, after which GRAI chains its next row: auditing never stops.
func (s *Store) checkAuditTail(ctx context.Context, q queryer, st *integStage, table string) (audit.Position, error) {
	tail, err := auditTail(ctx, q, table)
	if err != nil {
		return tail, err
	}
	want := *headPosition(&st.head, table)
	nowMs := s.now().UnixMilli()
	one, many := auditLabels(table)
	switch {
	case tail.ID > want.ID:
		st.addAlarm(AlarmAuditRowsAdded, fmt.Sprintf("%s %d-%d", table, want.ID+1, tail.ID),
			fmt.Sprintf("%s %s weren't written by GRAI.", many, idSpan(want.ID+1, tail.ID)), nowMs)
		if want.ID > 0 {
			var sha string
			err := q.QueryRowContext(ctx, `SELECT row_sha256 FROM `+table+` WHERE id = ?`, want.ID).Scan(&sha)
			if errors.Is(err, sql.ErrNoRows) {
				if err := s.alarmRemoved(ctx, q, st, table, want, nowMs); err != nil {
					return tail, err
				}
			} else if err != nil {
				return tail, err
			} else if sha != want.SHA {
				st.addAlarm(AlarmAuditRowChanged, fmt.Sprintf("%s %d %s", table, want.ID, sha),
					fmt.Sprintf("%s %d was changed after GRAI wrote it.", one, want.ID), nowMs)
			}
		}
	case tail.ID < want.ID:
		if err := s.alarmRemoved(ctx, q, st, table, want, nowMs); err != nil {
			return tail, err
		}
	case want.ID > 0 && tail.SHA != want.SHA:
		st.addAlarm(AlarmAuditRowChanged, fmt.Sprintf("%s %d %s", table, want.ID, tail.SHA),
			fmt.Sprintf("%s %d was changed after GRAI wrote it.", one, want.ID), nowMs)
	}
	return tail, nil
}

// alarmRemoved reports that the row GRAI wrote last is gone, naming the last
// row before it that is still there.
func (s *Store) alarmRemoved(ctx context.Context, q queryer, st *integStage, table string, want audit.Position, nowMs int64) error {
	var last sql.NullInt64
	if err := q.QueryRowContext(ctx, `SELECT MAX(id) FROM `+table+` WHERE id < ?`, want.ID).Scan(&last); err != nil {
		return err
	}
	_, many := auditLabels(table)
	st.addAlarm(AlarmAuditRowsRemoved, fmt.Sprintf("%s %d", table, want.ID),
		fmt.Sprintf("%s after %d were removed (GRAI's last record ended at row %d).", many, last.Int64, want.ID), nowMs)
	return nil
}

func idSpan(a, b int64) string {
	if a == b {
		return fmt.Sprintf("%d", a)
	}
	return fmt.Sprintf("%d-%d", a, b)
}

// IntegrityStatus describes GRAI's integrity state for status, doctor and the console.
type IntegrityStatus struct {
	// OK: no hold and no open alarm.
	OK            bool             `json:"ok"`
	NotProtected  bool             `json:"notProtected,omitempty"`
	ReadOnly      bool             `json:"readOnly,omitempty"`
	Seq           int64            `json:"seq"`
	Sealed        bool             `json:"sealed"`
	Origin        string           `json:"origin"`
	Hold          *IntegrityHold   `json:"hold,omitempty"`
	Alarms        []IntegrityAlarm `json:"alarms,omitempty"`
	AlarmsDropped int              `json:"alarmsDropped,omitempty"`
	Record        RecordStatus     `json:"record"`
	// RecordProblem is a warning about the outside record (a failed write or
	// read); it is not an alarm.
	RecordProblem string `json:"recordProblem,omitempty"`
}

// IntegrityStatus returns the trusted head's state.
func (s *Store) IntegrityStatus() IntegrityStatus {
	in := s.integ
	in.stateMu.RLock()
	h := in.head.clone()
	notProtected := in.notProtected
	readErr := in.recordReadErr
	in.stateMu.RUnlock()
	st := IntegrityStatus{
		NotProtected:  notProtected,
		ReadOnly:      in.readOnly,
		Seq:           h.Seq,
		Sealed:        h.Sealed,
		Origin:        h.Origin,
		Hold:          h.Hold,
		Alarms:        h.Alarms,
		AlarmsDropped: h.AlarmsDropped,
		Record:        in.rec.status(),
	}
	st.OK = !notProtected && h.Hold == nil && len(h.Alarms) == 0 && h.AlarmsDropped == 0
	switch {
	case st.Record.LastError != "":
		st.RecordProblem = fmt.Sprintf("GRAI couldn't write its outside record in %s since seq %d: %s", st.Record.Where, st.Record.Seq, st.Record.LastError)
	case readErr != "":
		st.RecordProblem = fmt.Sprintf("GRAI couldn't read its outside record in %s: %s", st.Record.Where, readErr)
	case !h.Sealed && !notProtected:
		st.RecordProblem = fmt.Sprintf("GRAI hasn't written its outside record in %s yet", st.Record.Where)
	}
	return st
}

// AuditBaseline returns the last rows accepted from an earlier version
// or acknowledged by the person. Every later row must have GRAI's MAC.
func (s *Store) AuditBaseline() audit.Heads {
	s.integ.stateMu.RLock()
	defer s.integ.stateMu.RUnlock()
	b := s.integ.head.Base
	return audit.Heads{Tool: b.Tool, Setup: b.Setup}
}

// IntegrityHold returns the hold, or nil.
func (s *Store) IntegrityHold() *IntegrityHold {
	h := s.integ.snapshot()
	return h.Hold
}

// sealLocked records a confirmed outside record write in the head: the first
// one marks the head sealed, after which a missing record is a problem.
func (s *Store) sealLocked(ctx context.Context) error {
	in := s.integ
	h := in.snapshot()
	p := in.rec.confirmedPointer()
	if h.Sealed || p == nil {
		return nil
	}
	return s.withTxLocked(ctx, func(*sql.Tx) error {
		st := in.cur
		st.head.Sealed = true
		st.sealOnly = true
		st.changed = true
		return nil
	})
}

// seal is sealLocked for the background recorder.
func (s *Store) seal() {
	in := s.integ
	if in.readOnly {
		return
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	_ = s.sealLocked(context.Background())
}
