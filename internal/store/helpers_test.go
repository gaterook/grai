package store

import (
	"context"
	"database/sql"
	"sync"
	"testing"
	"time"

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
type testHome struct {
	dir   string
	vault *vault.Vault
	clock *testClock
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

// open opens a store on the home; the test closes it when it ends.
func (h *testHome) open(t *testing.T) *Store {
	t.Helper()
	st, err := openWithClock(h.dir, h.vault, h.clock.now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func openTestStore(t *testing.T) (*Store, *testClock) {
	t.Helper()
	h := newTestHome(t)
	return h.open(t), h.clock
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
