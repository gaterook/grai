package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/vault"
)

func memHome(t *testing.T) (*testHome, *memRecords) {
	t.Helper()
	h := newTestHome(t)
	m := newMemRecords()
	h.records = m
	h.registry = &memRecords{whereText: "the test registry"}
	return h, m
}

func appendCall(t *testing.T, st *Store, callID string) audit.ToolCallRow {
	t.Helper()
	row := audit.ToolCallRow{CallID: callID, Phase: "received", ToolName: "sql_query", Decision: "auto"}
	if err := st.AppendToolCall(context.Background(), &row); err != nil {
		t.Fatalf("append %s: %v", callID, err)
	}
	return row
}

func appendSetup(t *testing.T, st *Store, what string) audit.SetupChangeRow {
	t.Helper()
	row := audit.SetupChangeRow{What: what, Subject: "orders-db", ChangeTo: "ask", ByActor: "person"}
	if err := st.AppendSetupChange(context.Background(), &row); err != nil {
		t.Fatalf("append %s: %v", what, err)
	}
	return row
}

func headOf(st *Store) integrityHead { return st.integ.snapshot() }

// waitRecorded waits until the background recorder has written the head.
func waitRecorded(t *testing.T, st *Store) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s := st.integ.rec.status(); !s.Pending && s.Seq == headOf(st).Seq {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("the recorder didn't catch up")
}

func hasAlarm(st *Store, kind string) bool {
	for _, a := range headOf(st).Alarms {
		if a.Kind == kind {
			return true
		}
	}
	return false
}

func holdKind(st *Store) string {
	if h := headOf(st).Hold; h != nil {
		return h.Kind
	}
	return ""
}

func chainReport(t *testing.T, st *Store) audit.VerifyReport {
	t.Helper()
	rep, err := st.VerifyAuditChain(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func reportHas(rep audit.VerifyReport, text string) bool {
	for _, p := range rep.Problems {
		if strings.Contains(p, text) {
			return true
		}
	}
	return false
}

// snapshotDB copies grai.db as it is now (VACUUM INTO), as a person or an
// attacker would keep a copy.
func snapshotDB(t *testing.T, st *Store) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "copy.db")
	rawExec(t, st, `VACUUM INTO ?`, dst)
	return dst
}

// restoreDB puts a copy back as grai.db while no store has it open.
func (h *testHome) restoreDB(t *testing.T, copyPath string) {
	t.Helper()
	db := filepath.Join(h.dir, "grai.db")
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(db + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(copyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(db, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func dropAuditTriggers(t *testing.T, st *Store) {
	t.Helper()
	for _, tr := range []string{"trg_audit_tool_calls_no_update", "trg_audit_tool_calls_no_delete",
		"trg_audit_setup_changes_no_update", "trg_audit_setup_changes_no_delete"} {
		rawExec(t, st, `DROP TRIGGER IF EXISTS `+tr)
	}
}

func TestFreshStoreIsSealedWithAMatchingRecord(t *testing.T) {
	h, rec := memHome(t)
	st := h.open(t)
	head := headOf(st)
	if !head.Sealed || head.Origin != "fresh" || head.Hold != nil || len(head.Alarms) != 0 {
		t.Fatalf("fresh head: %+v", head)
	}
	got, err := decodeHead(h.vault, rec.get())
	if err != nil || got.Seq == 0 {
		t.Fatalf("record: %+v %v", got, err)
	}
	if status := st.IntegrityStatus(); !status.OK || status.RecordProblem != "" {
		t.Fatalf("status: %+v", status)
	}
	if _, ok := lastSetupChange(t, st, "integrity-upgrade"); ok {
		t.Fatal("a fresh install logged an upgrade")
	}
}

func TestAppendWritesRowMACAndMovesHead(t *testing.T) {
	h, _ := memHome(t)
	st := h.open(t)
	before := headOf(st).Seq
	c1 := appendCall(t, st, "c1")
	c2 := appendCall(t, st, "c2")
	s1 := appendSetup(t, st, "tool-mode")
	head := headOf(st)
	if head.Seq != before+3 {
		t.Fatalf("seq %d, want %d", head.Seq, before+3)
	}
	if head.Audit.Tool != (audit.Position{ID: c2.ID, SHA: c2.RowSHA256}) || head.Audit.Setup != (audit.Position{ID: s1.ID, SHA: s1.RowSHA256}) {
		t.Fatalf("head positions %+v", head.Audit)
	}
	calls, _ := st.ListToolCalls(context.Background(), 0)
	for _, c := range calls {
		if !h.vault.VerifyAuditMAC(audit.RowMACPurpose, audit.RowMACData(audit.TableToolCalls, c.RowSHA256), c.RowMAC) {
			t.Fatalf("row %d has no valid MAC", c.ID)
		}
	}
	if c1.PrevSHA256 != audit.Genesis || c2.PrevSHA256 != c1.RowSHA256 {
		t.Fatal("rows aren't chained")
	}
	if rep := chainReport(t, st); !rep.OK || rep.ToolCallsChecked != 2 || rep.SetupChangesChecked != 1 {
		t.Fatalf("report: %+v", rep)
	}
	// A transaction without audit rows writes no head.
	if err := st.WithTx(context.Background(), func(*sql.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if headOf(st).Seq != head.Seq {
		t.Fatal("an empty transaction moved the head")
	}
}

// insertForeignCall adds a row the way another program would: right prev and
// hash, but no valid MAC.
func insertForeignCall(t *testing.T, st *Store, callID, mac string) int64 {
	t.Helper()
	tail, err := auditTail(context.Background(), st.DB(), audit.TableToolCalls)
	if err != nil {
		t.Fatal(err)
	}
	row := audit.ToolCallRow{CallID: callID, Phase: "received", CreatedAtMs: st.now().UnixMilli()}
	row.HourBucket = audit.HourBucket(row.CreatedAtMs)
	row.PrevSHA256 = tail.SHA
	row.RowSHA256, err = audit.HashToolCall(row.PrevSHA256, row)
	if err != nil {
		t.Fatal(err)
	}
	res := rawExec(t, st, `INSERT INTO audit_tool_calls(call_id, phase, created_at, hour_bucket, prev_sha256, row_sha256, row_mac)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, row.CallID, row.Phase, row.CreatedAtMs, row.HourBucket, row.PrevSHA256, row.RowSHA256, mac)
	id, _ := res.LastInsertId()
	return id
}

func TestForeignAuditRowIsFlagged(t *testing.T) {
	for name, mac := range map[string]string{"no MAC": "", "a random MAC": "bm90LWEtbWFj", "a MAC of another row": ""} {
		t.Run(name, func(t *testing.T) {
			h, _ := memHome(t)
			st := h.open(t)
			first := appendCall(t, st, "c1")
			if name == "a MAC of another row" {
				mac = first.RowMAC
			}
			foreign := insertForeignCall(t, st, "planted", mac)
			rep := chainReport(t, st)
			if rep.OK || !reportHas(rep, fmt.Sprintf("agent call row %d wasn't written by GRAI", foreign)) {
				t.Fatalf("foreign row not reported: %+v", rep)
			}
			appendCall(t, st, "c2")
			if !hasAlarm(st, AlarmAuditRowsAdded) {
				t.Fatalf("no alarm after the next append: %+v", headOf(st).Alarms)
			}
			if _, ok := lastSetupChange(t, st, "integrity-alarm"); !ok {
				t.Fatal("the alarm has no setup change row")
			}
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}
			st = h.open(t)
			if !hasAlarm(st, AlarmAuditRowsAdded) {
				t.Fatal("the alarm was lost on restart")
			}
			if rep := chainReport(t, st); rep.OK || len(rep.Alarms) == 0 {
				t.Fatalf("report after restart: %+v", rep)
			}
		})
	}
}

func TestTruncatedAuditRowsStayFlagged(t *testing.T) {
	h, _ := memHome(t)
	st := h.open(t)
	for i := 0; i < 4; i++ {
		appendCall(t, st, fmt.Sprintf("c%d", i))
	}
	dropAuditTriggers(t, st)
	rawExec(t, st, `DELETE FROM audit_tool_calls WHERE id > 2`)
	if rep := chainReport(t, st); rep.OK || !reportHas(rep, "agent call rows after 2 were removed or changed (GRAI's last record ended at row 4)") {
		t.Fatalf("truncation not reported: %+v", rep)
	}
	appendCall(t, st, "after")
	if !hasAlarm(st, AlarmAuditRowsRemoved) {
		t.Fatalf("no removal alarm: %+v", headOf(st).Alarms)
	}
	if rep := chainReport(t, st); rep.OK {
		t.Fatalf("report OK after a truncation: %+v", rep)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = h.open(t)
	if !hasAlarm(st, AlarmAuditRowsRemoved) || chainReport(t, st).OK {
		t.Fatal("the truncation was forgotten on restart")
	}
}

func TestRemovedRowsAreFoundAtStartup(t *testing.T) {
	h, _ := memHome(t)
	st := h.open(t)
	for i := 0; i < 3; i++ {
		appendCall(t, st, fmt.Sprintf("c%d", i))
	}
	dropAuditTriggers(t, st)
	rawExec(t, st, `DELETE FROM audit_tool_calls WHERE id = 3`)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = h.open(t)
	if !hasAlarm(st, AlarmAuditRowsRemoved) {
		t.Fatalf("startup didn't check the tails: %+v", headOf(st).Alarms)
	}
}

func TestRewrittenHistoryIsFlagged(t *testing.T) {
	h, _ := memHome(t)
	st := h.open(t)
	for i := 0; i < 4; i++ {
		appendCall(t, st, fmt.Sprintf("c%d", i))
	}
	dropAuditTriggers(t, st)
	// Change row 2 and recompute every later hash, as a writer without the key can.
	calls, _ := st.ListToolCalls(context.Background(), 0)
	prev := calls[0].RowSHA256
	for i := 1; i < len(calls); i++ {
		r := calls[i]
		if i == 1 {
			r.Decision = "auto-approved-by-attacker"
		}
		r.PrevSHA256 = prev
		sha, err := audit.HashToolCall(prev, r)
		if err != nil {
			t.Fatal(err)
		}
		rawExec(t, st, `UPDATE audit_tool_calls SET decision = ?, prev_sha256 = ?, row_sha256 = ? WHERE id = ?`, r.Decision, prev, sha, r.ID)
		prev = sha
	}
	rep := chainReport(t, st)
	for _, id := range []int64{2, 3, 4} {
		if !reportHas(rep, fmt.Sprintf("agent call row %d wasn't written by GRAI", id)) {
			t.Fatalf("row %d passes: %+v", id, rep)
		}
	}
}

// legacyHome builds the database of a release before GRAI protected its
// records: audit rows without MACs and a valid anchor of that release.
func legacyHome(t *testing.T, calls int) (*testHome, *memRecords) {
	t.Helper()
	h, rec := memHome(t)
	st := h.open(t)
	for i := 0; i < calls; i++ {
		appendCall(t, st, fmt.Sprintf("old%d", i))
	}
	appendSetup(t, st, "tool-mode")
	signLegacyAnchor(t, st, nil)
	h.asEarlierRelease(t, st)
	return h, rec
}

// Use the old writer's wire format independently of the upgrade reader.
func signLegacyAnchor(t *testing.T, st *Store, tamper func(map[string]any)) {
	t.Helper()
	calls, _ := st.ListToolCalls(context.Background(), 0)
	changes, _ := st.ListSetupChanges(context.Background(), 0)
	heads := map[string]any{"toolCall": 0, "toolCallSha": audit.Genesis, "setupChange": 0, "setupChangeSha": audit.Genesis}
	if n := len(calls); n > 0 {
		heads["toolCall"], heads["toolCallSha"] = calls[n-1].ID, calls[n-1].RowSHA256
	}
	if n := len(changes); n > 0 {
		heads["setupChange"], heads["setupChangeSha"] = changes[n-1].ID, changes[n-1].RowSHA256
	}
	from := map[string]any{"toolCall": 1, "toolCallSha": audit.Genesis, "setupChange": 1, "setupChangeSha": audit.Genesis}
	if tamper != nil {
		tamper(from)
	}
	anchor := map[string]any{"heads": heads, "verifiedFrom": from, "links": true, "at": st.now().UnixMilli()}
	payload, err := canonical.Marshal(anchor)
	if err != nil {
		t.Fatal(err)
	}
	anchor["mac"] = st.Vault().AuditHeadMAC(payload)
	b, _ := json.Marshal(anchor)
	rawExec(t, st, `INSERT OR REPLACE INTO meta(key, value, updated_at) VALUES (?, ?, 0)`, legacyAnchorMetaKey, string(b))
}

func TestUpgradePinsLegacyRowsAndSignsNewOnes(t *testing.T) {
	h, rec := legacyHome(t, 3)
	st := h.open(t)
	head := headOf(st)
	if head.Origin != "upgrade" || head.Base.Tool.ID != 3 || head.Base.Setup.ID != 1 || !head.Sealed {
		t.Fatalf("upgrade head: %+v", head)
	}
	if len(head.Alarms) != 0 || head.Hold != nil {
		t.Fatalf("a clean upgrade raised problems: %+v", head)
	}
	if _, err := st.GetMeta(context.Background(), legacyAnchorMetaKey); !errors.Is(err, ErrNotFound) {
		t.Fatal("the old anchor stayed")
	}
	if row, ok := lastSetupChange(t, st, "integrity-upgrade"); !ok || !strings.Contains(string(row.DetailsJSON), `"legacyAnchor":"valid"`) {
		t.Fatalf("upgrade row: %+v", row)
	}
	appendCall(t, st, "new")
	if rep := chainReport(t, st); !rep.OK {
		t.Fatalf("report after the upgrade: %+v", rep)
	}
	if got, err := decodeHead(h.vault, rec.get()); err != nil || got.Origin != "upgrade" {
		t.Fatalf("record after the upgrade: %+v %v", got, err)
	}
}

func TestBaselineProtectsLegacyRows(t *testing.T) {
	h, _ := legacyHome(t, 3)
	st := h.open(t)
	appendCall(t, st, "new")
	dropAuditTriggers(t, st)
	// Change legacy row 2 and fix the links up to the baseline; the row after
	// the baseline keeps its MAC but now follows another hash.
	calls, _ := st.ListToolCalls(context.Background(), 0)
	prev := calls[0].RowSHA256
	for i := 1; i < 3; i++ {
		r := calls[i]
		if i == 1 {
			r.Decision = "changed"
		}
		sha, _ := audit.HashToolCall(prev, r)
		rawExec(t, st, `UPDATE audit_tool_calls SET decision = ?, prev_sha256 = ?, row_sha256 = ? WHERE id = ?`, r.Decision, prev, sha, r.ID)
		prev = sha
	}
	rawExec(t, st, `UPDATE audit_tool_calls SET prev_sha256 = ? WHERE id = 4`, prev)
	rep := chainReport(t, st)
	if rep.OK || !reportHas(rep, "history from before GRAI protected its records was changed") {
		t.Fatalf("legacy change not reported: %+v", rep)
	}
}

func TestLegacyAnchorWithForgedVerifiedFrom(t *testing.T) {
	h, _ := memHome(t)
	st := h.open(t)
	for i := 0; i < 3; i++ {
		appendCall(t, st, fmt.Sprintf("old%d", i))
	}
	dropAuditTriggers(t, st)
	rawExec(t, st, `UPDATE audit_tool_calls SET decision = 'hidden' WHERE id = 1`)
	// The forged anchor claims verification started after the changed row,
	// and its MAC doesn't verify.
	signLegacyAnchor(t, st, func(from map[string]any) { from["toolCallSha"] = "f00d" })
	var raw string
	if err := st.DB().QueryRow(`SELECT value FROM meta WHERE key = ?`, legacyAnchorMetaKey).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	forged := strings.Replace(raw, `"toolCallSha":"f00d"`, `"toolCallSha":"forged"`, 1)
	rawExec(t, st, `UPDATE meta SET value = ? WHERE key = ?`, forged, legacyAnchorMetaKey)
	h.asEarlierRelease(t, st)

	st = h.open(t)
	var texts []string
	for _, al := range headOf(st).Alarms {
		if al.Kind == AlarmLegacyAudit {
			texts = append(texts, al.Text)
		}
	}
	joined := strings.Join(texts, "\n")
	if !strings.Contains(joined, "didn't verify") || !strings.Contains(joined, "agent call row 1 was changed") {
		t.Fatalf("legacy problems not kept as alarms: %q", joined)
	}
	if row, ok := lastSetupChange(t, st, "integrity-upgrade"); !ok || !strings.Contains(string(row.DetailsJSON), `"legacyAnchor":"invalid"`) {
		t.Fatalf("upgrade row: %+v", row)
	}
}

func TestDBHeadTamperWhileRunning(t *testing.T) {
	h, _ := memHome(t)
	st := h.open(t)
	appendCall(t, st, "c1")
	older := headOf(st)
	olderBytes, _ := readMetaBytes(context.Background(), st.DB(), integrityHeadMetaKey)
	appendCall(t, st, "c2")
	appendCall(t, st, "c3")
	dropAuditTriggers(t, st)
	// Put the older valid head back and remove the rows after it: the database
	// alone now looks consistent.
	rawExec(t, st, `UPDATE meta SET value = ? WHERE key = ?`, string(olderBytes), integrityHeadMetaKey)
	rawExec(t, st, `DELETE FROM audit_tool_calls WHERE id > ?`, older.Audit.Tool.ID)
	// The periodic integrity check finds both.
	if _, err := st.CheckIntegrity(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !hasAlarm(st, AlarmHeadChanged) || !hasAlarm(st, AlarmAuditRowsRemoved) {
		t.Fatalf("alarms: %+v", headOf(st).Alarms)
	}
	now, _ := readMetaBytes(context.Background(), st.DB(), integrityHeadMetaKey)
	if got, err := decodeHead(h.vault, now); err != nil || got.Seq <= older.Seq || got.Audit.Tool.ID != 3 {
		t.Fatalf("GRAI's head wasn't written back: %+v %v", got, err)
	}
}

func TestDBHeadTamperFoundByTheNextWrite(t *testing.T) {
	h, _ := memHome(t)
	st := h.open(t)
	appendCall(t, st, "c1")
	rawExec(t, st, `UPDATE meta SET value = 'garbage' WHERE key = ?`, integrityHeadMetaKey)
	appendCall(t, st, "c2")
	if !hasAlarm(st, AlarmHeadChanged) {
		t.Fatalf("no alarm: %+v", headOf(st).Alarms)
	}
}

func TestRollbackAcrossRestart(t *testing.T) {
	// restored: grai.db is put back from a copy taken before two audit rows.
	restored := func(t *testing.T) (*testHome, int64) {
		h, rec := memHome(t)
		st := h.open(t)
		appendCall(t, st, "c1")
		copyPath := snapshotDB(t, st)
		appendSetup(t, st, "tool-mode")
		appendCall(t, st, "c2")
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		h.restoreDB(t, copyPath)
		return h, mustDecode(t, h.vault, rec.get()).Seq
	}
	t.Run("without the recorded registry GRAI holds", func(t *testing.T) {
		h, _ := restored(t)
		h.regs().set(nil)
		st := h.open(t)
		if holdKind(st) != HoldRollback || !strings.Contains(headOf(st).Hold.Text, "older than GRAI's last record") {
			t.Fatalf("hold: %+v", headOf(st).Hold)
		}
		if st.IntegrityStatus().OK {
			t.Fatal("status OK under a hold")
		}
		// The hold stays across restarts.
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		st = h.open(t)
		if holdKind(st) != HoldRollback {
			t.Fatalf("hold lost: %+v", headOf(st).Hold)
		}
	})
	t.Run("the recorded registry localizes it", func(t *testing.T) {
		h, recSeq := restored(t)
		st := h.open(t)
		if holdKind(st) != "" {
			t.Fatalf("hold: %+v", headOf(st).Hold)
		}
		if !hasAlarm(st, HoldRollback) || !hasAlarm(st, AlarmAuditRowsRemoved) {
			t.Fatalf("alarms: %+v", headOf(st).Alarms)
		}
		// GRAI continues from its last record, not from the copy.
		if headOf(st).Seq <= recSeq {
			t.Fatalf("head %d, record was at %d", headOf(st).Seq, recSeq)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		st = h.open(t)
		if holdKind(st) != "" || !hasAlarm(st, HoldRollback) {
			t.Fatalf("after a restart: %+v", headOf(st))
		}
	})
}

func TestForkedDatabaseHolds(t *testing.T) {
	h, rec := memHome(t)
	st := h.open(t)
	appendCall(t, st, "c1")
	waitRecorded(t, st)
	copyPath := snapshotDB(t, st)
	copyRecord := rec.get()
	for i := 0; i < 3; i++ {
		appendSetup(t, st, fmt.Sprintf("real-%d", i))
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	realRecord := rec.get()
	realSeq := mustDecode(t, h.vault, realRecord).Seq

	// The copy runs on elsewhere (with its own record) until its counter is
	// past the real one, then comes back next to the real record.
	h.restoreDB(t, copyPath)
	forkRecords := newMemRecords()
	forkRecords.set(copyRecord)
	h.records = forkRecords
	st = h.open(t)
	if holdKind(st) != "" {
		t.Fatalf("the copy didn't start cleanly next to its own record: %+v", headOf(st).Hold)
	}
	for headOf(st).Seq <= realSeq+2 {
		appendCall(t, st, "fork")
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	h.records = rec
	st = h.open(t)
	if holdKind(st) != HoldRollback || !strings.Contains(headOf(st).Hold.Text, "went separate ways") {
		t.Fatalf("a fork with a higher counter was accepted: %+v", headOf(st).Hold)
	}
}

func mustDecode(t *testing.T, v *vault.Vault, b []byte) integrityHead {
	t.Helper()
	h, err := decodeHead(v, b)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestRecordMissing(t *testing.T) {
	t.Run("sealed", func(t *testing.T) {
		h, rec := memHome(t)
		st := h.open(t)
		appendCall(t, st, "c1")
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		rec.set(nil)
		st = h.open(t)
		if holdKind(st) != HoldRecordMissing {
			t.Fatalf("hold: %+v", headOf(st).Hold)
		}
	})
	t.Run("never written", func(t *testing.T) {
		h, rec := memHome(t)
		rec.failStores(errors.New("keychain locked"))
		st := h.open(t)
		if headOf(st).Sealed || st.IntegrityStatus().RecordProblem == "" {
			t.Fatalf("head sealed without a record: %+v", st.IntegrityStatus())
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		rec.failStores(nil)
		st = h.open(t)
		if holdKind(st) != "" || !headOf(st).Sealed || rec.get() == nil {
			t.Fatalf("first write not done at the next start: %+v", headOf(st))
		}
	})
}

func TestRecordLagIsAccepted(t *testing.T) {
	h, rec := memHome(t)
	st := h.open(t)
	appendCall(t, st, "c1")
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = h.open(t)
	// Record writes fail for the last transactions (the crash comes before the
	// record catches up).
	rec.failStores(errors.New("disk full"))
	appendCall(t, st, "c2")
	appendCall(t, st, "c3")
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	rec.failStores(nil)
	st = h.open(t)
	if holdKind(st) != "" || len(headOf(st).Alarms) != 0 {
		t.Fatalf("a lagging record caused a problem: %+v", headOf(st))
	}
	if got := mustDecode(t, h.vault, rec.get()); got.Seq != headOf(st).Seq {
		t.Fatalf("record not rewritten: %d != %d", got.Seq, headOf(st).Seq)
	}
}

func TestRecordInvalidHolds(t *testing.T) {
	h, rec := memHome(t)
	st := h.open(t)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	rec.set([]byte(`{"head":{"v":2,"seq":99},"mac":"AAAA"}`))
	st = h.open(t)
	if holdKind(st) != HoldRecordInvalid {
		t.Fatalf("hold: %+v", headOf(st).Hold)
	}
}

func TestUnreadableRecordHoldsUntilCompared(t *testing.T) {
	t.Run("matching", func(t *testing.T) {
		h, rec := memHome(t)
		st := h.open(t)
		appendCall(t, st, "c1")
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		rec.failLoads(vault.ErrKeystoreLocked)
		st = h.open(t)
		if holdKind(st) != HoldRecordUnavailable {
			t.Fatalf("an unreadable record was trusted: %+v", headOf(st).Hold)
		}
		stored := rec.stores
		appendCall(t, st, "c2")
		if rec.stores != stored {
			t.Fatal("the record was overwritten before the comparison")
		}
		rec.failLoads(nil)
		if _, err := st.CheckIntegrity(context.Background()); err != nil {
			t.Fatal(err)
		}
		if holdKind(st) != "" || hasAlarm(st, HoldRecordUnavailable) {
			t.Fatalf("hold not lifted after a passing comparison: %+v", headOf(st))
		}
	})
	t.Run("rolled back", func(t *testing.T) {
		h, rec := memHome(t)
		st := h.open(t)
		appendCall(t, st, "c1")
		copyPath := snapshotDB(t, st)
		appendSetup(t, st, "tool-mode")
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		h.restoreDB(t, copyPath)
		// The attacker locks the keychain so the startup comparison can't run.
		rec.failLoads(vault.ErrKeystoreLocked)
		st = h.open(t)
		if holdKind(st) != HoldRecordUnavailable {
			t.Fatalf("hold: %+v", headOf(st).Hold)
		}
		appendCall(t, st, "c2")
		appendCall(t, st, "c3")
		rec.failLoads(nil)
		if _, err := st.CheckIntegrity(context.Background()); err != nil {
			t.Fatal(err)
		}
		if holdKind(st) != HoldRollback {
			t.Fatalf("the deferred comparison missed the rollback: %+v", headOf(st).Hold)
		}
	})
}

func TestRecordAheadWhileRunningHolds(t *testing.T) {
	h, rec := memHome(t)
	st := h.open(t)
	appendCall(t, st, "c1")
	waitRecorded(t, st)
	// Another GRAI on a copy of this home writes a record further on.
	ahead := headOf(st)
	ahead.Seq += 5
	b, err := encodeHead(h.vault, ahead)
	if err != nil {
		t.Fatal(err)
	}
	rec.set(b)
	if _, err := st.CheckIntegrity(context.Background()); err != nil {
		t.Fatal(err)
	}
	if holdKind(st) != HoldRollback || !hasAlarm(st, AlarmRecordChanged) {
		t.Fatalf("hold: %+v", headOf(st))
	}
	appendCall(t, st, "c2")
	appendSetup(t, st, "tool-mode")
	if string(rec.get()) != string(b) {
		t.Fatal("the record that is evidence was overwritten")
	}
}

func TestChangedRecordWhileRunningIsRewritten(t *testing.T) {
	h, rec := memHome(t)
	st := h.open(t)
	appendCall(t, st, "c1")
	waitRecorded(t, st)
	rec.set([]byte("not a record"))
	if _, err := st.CheckIntegrity(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !hasAlarm(st, AlarmRecordChanged) || holdKind(st) != "" {
		t.Fatalf("alarms: %+v", headOf(st))
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if got := mustDecode(t, h.vault, rec.get()); got.Seq == 0 {
		t.Fatal("record not rewritten")
	}
}

func TestSecurityRelevantWriteWaitsForTheRecord(t *testing.T) {
	h, rec := memHome(t)
	st := h.open(t)
	stores := rec.stores
	appendSetup(t, st, "tool-mode")
	if rec.stores != stores+1 || mustDecode(t, h.vault, rec.get()).Seq != headOf(st).Seq {
		t.Fatal("a setup change returned before its record was written")
	}
	rec.failStores(errors.New("keychain locked"))
	row := audit.SetupChangeRow{What: "tool-mode", Subject: "orders-db", ChangeTo: "ask"}
	err := st.AppendSetupChange(context.Background(), &row)
	var notSaved *RecordNotSavedError
	if !errors.Is(err, ErrRecordNotSaved) || !errors.As(err, &notSaved) || !strings.Contains(err.Error(), "the test record") {
		t.Fatalf("failed record write not reported: %v", err)
	}
	if got, err := st.GetSetupChangeByID(context.Background(), row.ID); err != nil || got.What != "tool-mode" {
		t.Fatalf("the change itself must stay committed: %+v %v", got, err)
	}
	if p := st.IntegrityStatus().RecordProblem; !strings.Contains(p, "keychain locked") {
		t.Fatalf("status: %q", p)
	}
}

func TestAgentCallRowsGoToTheRecordInTheBackground(t *testing.T) {
	h, rec := memHome(t)
	st := h.open(t)
	appendCall(t, st, "c1")
	want := headOf(st).Seq
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if b := rec.get(); b != nil && mustDecode(t, h.vault, b).Seq == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the recorder never wrote the head")
}

func TestAlarmCapKeepsAlarmsThatCannotBeFoundAgain(t *testing.T) {
	st := &integStage{head: integrityHead{}}
	st.addAlarm(AlarmAuditRowsRemoved, "early", "rows removed", 1)
	for i := 0; i < 2*maxAlarms; i++ {
		st.addAlarm(AlarmAuditRowsAdded, fmt.Sprintf("added %d", i), "rows added", int64(i))
	}
	st.addAlarm(AlarmHeadChanged, "late", "head changed", 99)
	kinds := map[string]int{}
	for _, a := range st.head.Alarms {
		kinds[a.Kind]++
	}
	if kinds[AlarmAuditRowsRemoved] != 1 || kinds[AlarmHeadChanged] != 1 {
		t.Fatalf("an alarm that can't be found again was dropped: %v", kinds)
	}
	if len(st.head.Alarms) > maxAlarms || st.head.AlarmsDropped == 0 {
		t.Fatalf("cap: %d alarms, %d dropped", len(st.head.Alarms), st.head.AlarmsDropped)
	}
	if len(st.alarms) != 2*maxAlarms+2 {
		t.Fatalf("every new alarm needs its activity row: %d", len(st.alarms))
	}
	// Duplicates are not new.
	if st.addAlarm(AlarmHeadChanged, "late", "head changed", 100) {
		t.Fatal("a duplicate alarm counted as new")
	}
}

func TestSecondWriterHolds(t *testing.T) {
	h, _ := memHome(t)
	a := h.open(t)
	b, err := h.tryOpen()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	appendCall(t, b, "from-b")
	appendCall(t, b, "from-b-2")
	appendCall(t, a, "from-a")
	if holdKind(a) != HoldSecondWriter {
		t.Fatalf("a second writer went unnoticed: %+v", headOf(a))
	}
}

func TestReadOnlyOpenWritesNothing(t *testing.T) {
	h, rec := memHome(t)
	st := h.open(t)
	appendCall(t, st, "c1")
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(h.dir, "grai.db")
	before, _ := os.ReadFile(dbPath)
	recBefore := rec.get()
	// The record is further on: the read-only check sees the rollback but
	// writes no hold.
	ahead := mustDecode(t, h.vault, recBefore)
	ahead.Seq += 3
	aheadBytes, _ := encodeHead(h.vault, ahead)
	rec.set(aheadBytes)
	// Without the recorded registry GRAI can't tell what changed.
	h.regs().set(nil)
	regStores := h.regs().stores

	opts := h.options()
	opts.ReadOnly = true
	ro, err := OpenWithOptions(h.dir, h.vault, opts)
	if err != nil {
		t.Fatal(err)
	}
	if s := ro.IntegrityStatus(); s.Hold == nil || s.Hold.Kind != HoldRollback || !s.ReadOnly {
		t.Fatalf("read-only status: %+v", s)
	}
	if err := ro.WithTx(context.Background(), func(*sql.Tx) error { return nil }); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("WithTx on a read-only store: %v", err)
	}
	if err := ro.SetMeta(context.Background(), "x", "y"); err == nil {
		t.Fatal("a direct write succeeded on a read-only store")
	}
	if _, err := ro.ListToolCalls(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	if err := ro.Close(); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(dbPath)
	if string(before) != string(after) || string(rec.get()) != string(aheadBytes) || h.regs().stores != regStores {
		t.Fatal("a read-only open changed grai.db or the record")
	}
	if _, err := os.Stat(dbPath + "-wal"); err == nil {
		if fi, _ := os.Stat(dbPath + "-wal"); fi.Size() > 0 {
			t.Fatal("a read-only open wrote to the WAL")
		}
	}
}

func TestReadOnlyOpenOfAnUnprotectedHome(t *testing.T) {
	h, _ := legacyHome(t, 1)
	opts := h.options()
	opts.ReadOnly = true
	ro, err := OpenWithOptions(h.dir, h.vault, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if s := ro.IntegrityStatus(); !s.NotProtected || s.OK {
		t.Fatalf("status: %+v", s)
	}
	if _, err := ro.GetMeta(context.Background(), integrityHeadMetaKey); !errors.Is(err, ErrNotFound) {
		t.Fatal("the read-only open protected the database")
	}
	missing := t.TempDir()
	if _, err := OpenWithOptions(missing, h.vault, opts); err == nil {
		t.Fatal("a read-only open created grai.db")
	}
	if _, err := os.Stat(filepath.Join(missing, "grai.db")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("grai.db was created")
	}
}

func TestHeadMissingHolds(t *testing.T) {
	h, _ := memHome(t)
	st := h.open(t)
	appendCall(t, st, "c1")
	appendCall(t, st, "c2")
	rawExec(t, st, `DELETE FROM meta WHERE key = ?`, integrityHeadMetaKey)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = h.open(t)
	if holdKind(st) != HoldHeadMissing {
		t.Fatalf("hold: %+v", headOf(st).Hold)
	}
	if hasAlarm(st, AlarmAuditRowsAdded) {
		t.Fatal("GRAI's own rows after the record were reported as foreign")
	}
	if headOf(st).Audit.Tool.ID != 2 {
		t.Fatalf("head not moved over GRAI's own rows: %+v", headOf(st).Audit)
	}
}

func TestReplacedDatabaseHolds(t *testing.T) {
	h, rec := memHome(t)
	st := h.open(t)
	appendCall(t, st, "c1")
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	kept := rec.get()
	h.records = rec
	st = h.open(t)
	h.asEarlierRelease(t, st)
	rec.set(kept)
	st = h.open(t)
	if holdKind(st) != HoldReplaced {
		t.Fatalf("hold: %+v", headOf(st).Hold)
	}
}

func TestConcurrentWritersKeepHeadConsistent(t *testing.T) {
	h, _ := memHome(t)
	st := h.open(t)
	start := headOf(st).Seq
	var wg sync.WaitGroup
	const n = 20
	for i := 0; i < n; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			row := audit.ToolCallRow{CallID: fmt.Sprintf("c%d", i), Phase: "received"}
			if err := st.AppendToolCall(context.Background(), &row); err != nil {
				t.Error(err)
			}
		}(i)
		go func(i int) {
			defer wg.Done()
			row := audit.SetupChangeRow{What: "tool-mode", Subject: fmt.Sprintf("s%d", i)}
			if err := st.AppendSetupChange(context.Background(), &row); err != nil {
				t.Error(err)
			}
			_ = st.IntegrityStatus()
		}(i)
	}
	wg.Wait()
	head := headOf(st)
	if head.Seq != start+2*n || len(head.Alarms) != 0 {
		t.Fatalf("seq %d (want %d), alarms %+v", head.Seq, start+2*n, head.Alarms)
	}
	if rep := chainReport(t, st); !rep.OK {
		t.Fatalf("report: %+v", rep)
	}
}

func TestCompareRecordRules(t *testing.T) {
	p := func(seq int64, sha string) *recordPointer { return &recordPointer{Seq: seq, SHA: sha} }
	recBytes := []byte("record-7")
	cases := []struct {
		name string
		db   integrityHead
		rec  integrityHead
		want recordVerdict
	}{
		{"ahead", integrityHead{Seq: 5}, integrityHead{Seq: 7}, recordAhead},
		{"same seq, other bytes", integrityHead{Seq: 7}, integrityHead{Seq: 7}, recordForked},
		{"the confirmed record", integrityHead{Seq: 9, Confirmed: p(7, recordSHA(recBytes))}, integrityHead{Seq: 7}, recordTrusted},
		{"confirmed seq, other bytes", integrityHead{Seq: 9, Confirmed: p(7, "other")}, integrityHead{Seq: 7, Confirmed: p(3, "x")}, recordForked},
		{"written before its confirmation", integrityHead{Seq: 9, Confirmed: p(6, "a")}, integrityHead{Seq: 7, Confirmed: p(6, "a")}, recordTrusted},
		{"another line of heads", integrityHead{Seq: 9, Confirmed: p(6, "a")}, integrityHead{Seq: 7, Confirmed: p(6, "b")}, recordForked},
	}
	for _, c := range cases {
		if got := compareRecord(c.db, []byte("db"), c.rec, recBytes); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestForgedHeadsDoNotVerify(t *testing.T) {
	h, rec := memHome(t)
	st := h.open(t)
	appendCall(t, st, "c1")
	insertForeignCall(t, st, "planted", "")
	appendCall(t, st, "c2")
	if !hasAlarm(st, AlarmAuditRowsAdded) {
		t.Fatal("setup: no alarm")
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	// Without the key, a writer rewrites both copies of the head to clear the
	// alarm and keeps the old MAC.
	raw := rec.get()
	var env struct {
		Head map[string]any `json:"head"`
		MAC  string         `json:"mac"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	env.Head["alarms"] = []any{}
	forged, _ := json.Marshal(env)
	rec.set(forged)
	db, err := sql.Open("sqlite", filepath.Join(h.dir, "grai.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE meta SET value = ? WHERE key = ?`, string(forged), integrityHeadMetaKey); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	st = h.open(t)
	if holdKind(st) != HoldHeadMissing {
		t.Fatalf("a forged head was trusted: %+v", headOf(st))
	}
	if rep := chainReport(t, st); rep.OK {
		t.Fatalf("report OK with a forged head: %+v", rep)
	}
}

func TestFullChainCheckKeepsProblemsAsAlarms(t *testing.T) {
	h, _ := memHome(t)
	st := h.open(t)
	for i := 0; i < 3; i++ {
		appendCall(t, st, fmt.Sprintf("c%d", i))
	}
	dropAuditTriggers(t, st)
	// A middle row changes; the tails stay as GRAI wrote them.
	rawExec(t, st, `UPDATE audit_tool_calls SET decision = 'denied' WHERE id = 2`)
	if _, err := st.CheckIntegrity(context.Background()); err != nil || len(headOf(st).Alarms) != 0 {
		t.Fatalf("the cheap check can't see a middle row: %+v %v", headOf(st).Alarms, err)
	}
	rep, err := st.CheckAuditChain(context.Background())
	if err != nil || rep.OK {
		t.Fatalf("%+v %v", rep, err)
	}
	if !hasAlarm(st, AlarmAuditChain) || st.IntegrityStatus().OK {
		t.Fatalf("problems not kept: %+v", headOf(st).Alarms)
	}
	// Running it again adds nothing new.
	n := countSetupChanges(t, st, "integrity-alarm")
	if _, err := st.CheckAuditChain(context.Background()); err != nil || countSetupChanges(t, st, "integrity-alarm") != n {
		t.Fatalf("a repeated check logged the same problems again: %v", err)
	}
}
