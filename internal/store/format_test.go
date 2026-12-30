package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDataFormatFollowsMigrationsOnly(t *testing.T) {
	h := newTestHome(t)
	format := func() string {
		t.Helper()
		got, err := DataFormat(t.Context(), h.dir)
		if err != nil || len(got) != 64 {
			t.Fatalf("%q %v", got, err)
		}
		return got
	}
	if _, err := DataFormat(t.Context(), t.TempDir()); err == nil {
		t.Fatal("a home without data has a format")
	}
	s := h.open(t)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	want := format()

	// Use, a restart and a leftover write-ahead log change nothing.
	s = h.open(t)
	if err := s.SetMeta(t.Context(), "updates.automatic", "off"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertAuditSetupDetail(t.Context(), &AuditSetupDetail{ChangeID: "x", DetailJSON: `{}`}); err != nil {
		t.Fatal(err)
	}
	if got := format(); got != want {
		t.Fatal("use changed the format")
	}

	// Each kind of migration does.
	seen := map[string]string{want: "the original"}
	differs := func(name string) {
		t.Helper()
		got := format()
		if other, dup := seen[got]; dup {
			t.Fatalf("%s has the same format as %s", name, other)
		}
		seen[got] = name
	}
	for _, change := range []string{
		`INSERT INTO schema_migrations(version, applied_at) VALUES (99, 0)`,
		`CREATE TABLE next_release (id INTEGER)`,
		`ALTER TABLE endpoints ADD COLUMN next TEXT`,
		`CREATE INDEX next_index ON endpoints(name)`,
		`PRAGMA user_version = 7`,
		`UPDATE meta SET value = 'v3' WHERE key = 'secrets.aad'`,
		`UPDATE meta SET value = '{"head":{"v":3},"mac":""}' WHERE key = 'integrity.head'`,
	} {
		if _, err := s.DB().Exec(change); err != nil {
			t.Fatalf("%s: %v", change, err)
		}
		differs(change)
	}
	keyring := filepath.Join(h.dir, "vault", "keyring.json")
	b, err := os.ReadFile(keyring)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyring, append(b, ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	differs("another keyring")
	if err := os.WriteFile(filepath.Join(h.dir, "vault", "keyring.pending"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	differs("an unfinished move of the key")
}
