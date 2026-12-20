package vault

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestAuditMACBindsPurposeAndData(t *testing.T) {
	v, err := OpenWithOptions(t.TempDir(), OpenOptions{DisableOSKeystore: true})
	if err != nil {
		t.Fatal(err)
	}
	mac := v.AuditMAC("audit-row/v2", []byte("audit_tool_calls\nabc"))
	if !v.VerifyAuditMAC("audit-row/v2", []byte("audit_tool_calls\nabc"), mac) {
		t.Fatal("own MAC rejected")
	}
	if v.VerifyAuditMAC("integrity-head/v2", []byte("audit_tool_calls\nabc"), mac) ||
		v.VerifyAuditMAC("audit-row/v2", []byte("audit_setup_changes\nabc"), mac) ||
		v.VerifyAuditMAC("audit-row/v2", []byte("audit_tool_calls\nabc"), "") {
		t.Fatal("MAC accepted for another purpose or payload")
	}
	// The audit key is not the row key.
	if v.VerifyRowMAC("audit-row/v2", []byte("audit_tool_calls\nabc"), mac) {
		t.Fatal("audit MAC verifies under the row key")
	}
	other, err := OpenWithOptions(t.TempDir(), OpenOptions{DisableOSKeystore: true})
	if err != nil {
		t.Fatal(err)
	}
	if other.VerifyAuditMAC("audit-row/v2", []byte("audit_tool_calls\nabc"), mac) {
		t.Fatal("MAC of another vault accepted")
	}
	v.Close()
	if v.AuditMAC("audit-row/v2", nil) != "" || v.VerifyAuditMAC("audit-row/v2", []byte("audit_tool_calls\nabc"), mac) {
		t.Fatal("closed vault still signs or verifies")
	}
}

func TestFileIntegrityRecord(t *testing.T) {
	home := t.TempDir()
	v, err := OpenWithOptions(home, OpenOptions{DisableOSKeystore: true})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	rs := v.IntegrityRecord()
	if rs.Name() != ProtectionFile || rs.Where() != "vault/integrity-record.json" {
		t.Fatalf("%s %s", rs.Name(), rs.Where())
	}
	if _, err := rs.Load(); !errors.Is(err, ErrRecordNotFound) {
		t.Fatalf("missing record: %v", err)
	}
	if err := rs.Store([]byte(`{"head":{},"mac":"x"}`)); err != nil {
		t.Fatal(err)
	}
	if b, err := rs.Load(); err != nil || string(b) != `{"head":{},"mac":"x"}` {
		t.Fatalf("%q %v", b, err)
	}
	path := filepath.Join(home, "vault", "integrity-record.json")
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("record mode: %v %v", fi.Mode(), err)
		}
		// A link in its place is refused, not followed.
		target := filepath.Join(t.TempDir(), "elsewhere.json")
		if err := os.WriteFile(target, []byte("planted"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		if b, err := rs.Load(); err == nil || errors.Is(err, ErrRecordNotFound) {
			t.Fatalf("a linked record was read: %q %v", b, err)
		}
	}
	if err := rs.Store(make([]byte, MaxRecordBytes+1)); err == nil {
		t.Fatal("an oversized record was written")
	}
}

func TestReadOnlyOpenWritesNothing(t *testing.T) {
	missing := t.TempDir()
	if _, err := OpenWithOptions(missing, OpenOptions{ReadOnly: true}); !errors.Is(err, ErrNoVault) {
		t.Fatalf("read-only open of a home without a vault: %v", err)
	}
	if _, err := os.Stat(filepath.Join(missing, "vault")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a read-only open created the vault directory")
	}

	home := t.TempDir()
	v, err := OpenWithOptions(home, OpenOptions{DisableOSKeystore: true})
	if err != nil {
		t.Fatal(err)
	}
	id := v.Keyring().VaultID
	v.Close()
	keyringPath := filepath.Join(home, "vault", "keyring.json")
	before, _ := os.ReadFile(keyringPath)

	// A keystore is available: a normal open would move the key into it.
	p := newMemProtectorForTest()
	ro, err := OpenWithOptions(home, OpenOptions{ReadOnly: true, Protector: p})
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if ro.Keyring().VaultID != id || ro.Protection() != ProtectionFile {
		t.Fatalf("read-only open: %+v", ro.Keyring())
	}
	after, _ := os.ReadFile(keyringPath)
	if string(before) != string(after) || len(p.keys) != 0 {
		t.Fatal("a read-only open moved the key")
	}
	if _, err := os.Stat(filepath.Join(home, "vault", "master.key")); err != nil {
		t.Fatalf("the key file went: %v", err)
	}
}

type memProtectorForTest struct{ keys map[string][]byte }

func newMemProtectorForTest() *memProtectorForTest {
	return &memProtectorForTest{keys: map[string][]byte{}}
}

func (m *memProtectorForTest) Name() string              { return ProtectionMacOSKeychain }
func (m *memProtectorForTest) Available() (bool, string) { return true, "test keystore" }
func (m *memProtectorForTest) Store(_, account string, key []byte) error {
	m.keys[account] = append([]byte(nil), key...)
	return nil
}
func (m *memProtectorForTest) Load(_, account string) ([]byte, error) {
	k, ok := m.keys[account]
	if !ok {
		return nil, ErrKeystoreNotFound
	}
	return append([]byte(nil), k...), nil
}
func (m *memProtectorForTest) Delete(_, account string) error {
	delete(m.keys, account)
	return nil
}
