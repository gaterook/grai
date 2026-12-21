package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/vault"
)

// testClock is a settable clock for stores under test.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func newTestClock() *testClock {
	return &testClock{t: time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)}
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func (c *testClock) set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

// testHome is a GRAI home with a file-mode vault (never the OS keystore) and a clock.
// Its outside record is the vault's file unless records is set, and its recorded
// registry the vault's file unless registry is set.
type testHome struct {
	dir      string
	vault    *vault.Vault
	clock    *testClock
	records  vault.RecordStore
	registry vault.RecordStore
}

func newTestHome(t *testing.T) *testHome {
	t.Helper()
	dir := t.TempDir()
	v, err := vault.OpenWithOptions(dir, vault.OpenOptions{DisableOSKeystore: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	return &testHome{dir: dir, vault: v, clock: newTestClock()}
}

// options are the store options of the home: its clock and record store, and
// no waiting between record reads or writes.
func (h *testHome) options() OpenOptions {
	return OpenOptions{Clock: h.clock.now, Records: h.records, Registry: h.registry, RecordReadTries: 1, RecordGap: time.Millisecond}
}

// regs is the home's recorded registry in memory (memHome).
func (h *testHome) regs() *memRecords { return h.registry.(*memRecords) }

// open opens a store on the home; the test closes it when it ends.
func (h *testHome) open(t *testing.T) *Store {
	t.Helper()
	st, err := h.tryOpen()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func (h *testHome) tryOpen() (*Store, error) {
	return OpenWithOptions(h.dir, h.vault, h.options())
}

// recordPath is the vault's file record of the home.
func (h *testHome) recordPath() string {
	return filepath.Join(h.dir, "vault", "integrity-record.json")
}

// asEarlierRelease turns the home into one of a release before GRAI protected
// its records: no integrity head, no outside record or recorded registry, no
// registry, no audit, grant or draft row MACs, no secret binding marker, and
// endpoints, connections and tool pairs signed for the purposes of that
// release. It closes st.
func (h *testHome) asEarlierRelease(t *testing.T, st *Store) {
	t.Helper()
	signAsEarlierRelease(t, st)
	for _, q := range []string{
		`DELETE FROM meta WHERE key IN ('integrity.head', 'secrets.aad')`,
		`DELETE FROM integrity_rows`,
		`DROP TRIGGER IF EXISTS trg_audit_tool_calls_no_update`,
		`DROP TRIGGER IF EXISTS trg_audit_setup_changes_no_update`,
		`UPDATE audit_tool_calls SET row_mac = ''`,
		`UPDATE audit_setup_changes SET row_mac = ''`,
		`UPDATE client_grants SET row_mac = ''`,
		`UPDATE connection_drafts SET row_mac = ''`,
	} {
		rawExec(t, st, q)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	h.removeRecord(t)
}

// signAsEarlierRelease signs the endpoints, connections and tool pairs with
// the purposes of a release before GRAI protected its records.
func signAsEarlierRelease(t *testing.T, st *Store) {
	t.Helper()
	ctx := context.Background()
	v := st.Vault()
	eps, err := st.ListEndpoints(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range eps {
		payload, _ := endpointMACPayload(e)
		rawExec(t, st, `UPDATE endpoints SET row_mac=? WHERE id=?`, v.RowMAC(purposeEndpointV1, payload), e.ID)
	}
	conns, err := st.ListConnections(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range conns {
		payload, _ := connectionMACPayload(c)
		rawExec(t, st, `UPDATE connections SET row_mac=? WHERE id=?`, v.RowMAC(purposeConnectionV1, payload), c.ID)
	}
	pairs, err := st.queryToolPairs(ctx, `SELECT `+toolPairCols+` FROM tool_pairs`)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pairs {
		payload, _ := toolPairMACPayload(p)
		rawExec(t, st, `UPDATE tool_pairs SET row_mac=? WHERE id=?`, v.RowMAC(purposeToolPairV1, payload), p.ID)
	}
}

// removeRecord removes the outside record and the recorded registry.
func (h *testHome) removeRecord(t *testing.T) {
	t.Helper()
	if m, ok := h.records.(*memRecords); ok {
		m.set(nil)
	} else if err := os.Remove(h.recordPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if m, ok := h.registry.(*memRecords); ok {
		m.set(nil)
	} else if err := os.Remove(filepath.Join(h.dir, "vault", "integrity-registry.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

// lastSetupChange returns the last setup change row of a kind.
func lastSetupChange(t *testing.T, st *Store, what string) (audit.SetupChangeRow, bool) {
	t.Helper()
	rows, err := st.ListSetupChanges(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := len(rows) - 1; i >= 0; i-- {
		if rows[i].What == what {
			return rows[i], true
		}
	}
	return audit.SetupChangeRow{}, false
}

func countSetupChanges(t *testing.T, st *Store, what string) int {
	t.Helper()
	rows, err := st.ListSetupChanges(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range rows {
		if r.What == what {
			n++
		}
	}
	return n
}

// memRecords is an outside record store in memory whose reads and writes can
// be made to fail.
type memRecords struct {
	mu       sync.Mutex
	data     []byte
	loadErr  error
	storeErr error
	// failNext loads fail with nextErr, then loads work again.
	failNext  int
	nextErr   error
	loads     int
	stores    int
	whereText string
}

func newMemRecords() *memRecords { return &memRecords{whereText: "the test record"} }

func (m *memRecords) Name() string  { return "memory" }
func (m *memRecords) Where() string { return m.whereText }

func (m *memRecords) Load() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loads++
	if m.loadErr != nil {
		return nil, m.loadErr
	}
	if m.failNext > 0 {
		m.failNext--
		return nil, m.nextErr
	}
	if m.data == nil {
		return nil, vault.ErrRecordNotFound
	}
	return append([]byte(nil), m.data...), nil
}

func (m *memRecords) Store(b []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stores++
	if m.storeErr != nil {
		return m.storeErr
	}
	m.data = append([]byte(nil), b...)
	return nil
}

func (m *memRecords) get() []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]byte(nil), m.data...)
}

func (m *memRecords) set(b []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if b == nil {
		m.data = nil
		return
	}
	m.data = append([]byte(nil), b...)
}

func (m *memRecords) failLoads(err error) {
	m.mu.Lock()
	m.loadErr = err
	m.mu.Unlock()
}

// failLoadsOnce makes the next n loads fail with err; later loads work.
func (m *memRecords) failLoadsOnce(n int, err error) {
	m.mu.Lock()
	m.loadErr, m.failNext, m.nextErr = nil, n, err
	m.mu.Unlock()
}

func (m *memRecords) failStores(err error) {
	m.mu.Lock()
	m.storeErr = err
	m.mu.Unlock()
}

func openTestStore(t *testing.T) (*Store, *testClock) {
	t.Helper()
	h := newTestHome(t)
	return h.open(t), h.clock
}

// vouchForSecret makes GRAI's registry in memory name a stored secret row as
// it is now, as if GRAI had written it, so that a test reaches the second
// check behind the registry: the binding of the ciphertext to its slot.
func vouchForSecret(t *testing.T, st *Store, table, ownerID, field string) {
	t.Helper()
	col, key := "connection_id", secretKey(ownerID, field)
	if table == "draft_secrets" {
		col, key = "draft_id", draftSecretKey(ownerID, field)
	}
	var version int
	var ct []byte
	if err := st.DB().QueryRowContext(context.Background(),
		`SELECT version, ciphertext FROM `+table+` WHERE `+col+` = ? AND field = ?`, ownerID, field).Scan(&version, &ct); err != nil {
		t.Fatal(err)
	}
	in := st.integ
	in.stateMu.Lock()
	reg := make(map[string]regEntry, len(in.reg)+1)
	for k, e := range in.reg {
		reg[k] = e
	}
	reg[key] = regEntry{Tag: secretTag(version, ct), Owner: secretOwner(ownerID)}
	in.reg = reg
	in.stateMu.Unlock()
}

// connOf reads a connection through the store, as callers of GetSecret do.
func connOf(t *testing.T, st *Store, id string) Connection {
	t.Helper()
	c, err := st.GetConnection(context.Background(), id)
	if err != nil {
		t.Fatalf("GetConnection(%s): %v", id, err)
	}
	return c
}

// rawExec changes grai.db behind the store's back, as another program would.
func rawExec(t *testing.T, st *Store, query string, args ...any) sql.Result {
	t.Helper()
	res, err := st.DB().ExecContext(context.Background(), query, args...)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return res
}
