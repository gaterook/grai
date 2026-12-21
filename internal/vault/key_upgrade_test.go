package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/platform"
)

func upgradeHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	if err := platform.EnsureOwnerDir(home); err != nil {
		t.Fatal(err)
	}
	return home
}

// Inject failures at the boundaries of the two create-only writes.
type interruptedMove struct {
	*fakeKeyProtector
	duplicateRecord  bool
	loseVerification string
	blockedAccount   string
}

func (p *interruptedMove) AddItem(account, label string, data []byte) error {
	if p.duplicateRecord && label == recordLabel {
		// Even if the item is readable and identical, the add failed.
		p.keys[account] = bytes.Clone(data)
	}
	err := p.fakeKeyProtector.AddItem(account, label, data)
	if err == nil && label == p.loseVerification {
		p.blockedAccount = account
	}
	return err
}
func (p *interruptedMove) LoadItem(account string) ([]byte, error) {
	if account == p.blockedAccount {
		return nil, ErrKeystoreLocked
	}
	return p.fakeKeyProtector.LoadItem(account)
}

func legacyVault(t *testing.T, backend string) (string, *fakeKeyProtector, KeyringMeta) {
	t.Helper()
	t.Setenv(KeystoreEnvVar, "")
	home := upgradeHome(t)
	dir := filepath.Join(home, "vault")
	if err := ensureSecureDir(home, dir); err != nil {
		t.Fatal(err)
	}
	p := newFakeKeyProtector(backend, true, "")
	id := "0123456789abcdef0123456789abcdef"
	meta := KeyringMeta{FormatVersion: 1, VaultID: id, Generation: 4, Mode: ProtectionFile, KeyProtection: backend, KeyAccount: DefaultKeyAccount(id), CreatedAt: time.Unix(1700000000, 0).UTC()}
	if err := p.Store(id, meta.KeyAccount, bytes.Repeat([]byte{0x1f}, MasterKeyBytes)); err != nil {
		t.Fatal(err)
	}
	if err := writeKeyringMeta(filepath.Join(dir, "keyring.json"), meta); err != nil {
		t.Fatal(err)
	}
	if err := fileRecord(dir).Store([]byte("legacy record")); err != nil {
		t.Fatal(err)
	}
	return home, p, meta
}

func TestLegacyOSKeyMovesOnlyAfterReadback(t *testing.T) {
	for _, backend := range []string{ProtectionLinuxSecretService, ProtectionMacOSKeychain} {
		t.Run(backend, func(t *testing.T) {
			home, p, old := legacyVault(t, backend)
			dir := filepath.Join(home, "vault")
			path := filepath.Join(dir, "keyring.json")
			v, err := OpenWithOptions(home, OpenOptions{Protector: p, ReadOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			mac, err := v.GenerationMAC()
			if err != nil {
				t.Fatal(err)
			}
			v.Close()
			if len(p.keys) != 1 || v.Keyring().FormatVersion != 1 {
				t.Fatal("read-only open upgraded a legacy vault")
			}
			// Interrupt after the key was stored, before keyring.json.
			move := &interruptedMove{fakeKeyProtector: p, loseVerification: keyLabel}
			if _, err := OpenWithOptions(home, OpenOptions{Protector: move}); !errors.Is(err, ErrKeystoreLocked) {
				t.Fatalf("lost readback: %v", err)
			}
			if got, err := readKeyringMeta(path); err != nil || got != old || p.keys[old.KeyAccount] == nil || len(p.keys) != 3 {
				t.Fatalf("lost old state: %+v %v", got, err)
			}
			if _, err := fileRecord(dir).Load(); err != nil {
				t.Fatal("old record removed too early")
			}
			// Resume using the matching old key. Interrupt just before the
			// old service can delete it, then finish on the third open.
			p.deleteErr = ErrKeystoreAccessDenied
			if _, err := OpenWithOptions(home, OpenOptions{Protector: p}); !errors.Is(err, ErrKeystoreAccessDenied) {
				t.Fatalf("interrupted cleanup: %v", err)
			}
			current, err := readKeyringMeta(path)
			if err != nil || current.FormatVersion != 2 || current.KeyAccount == old.KeyAccount || p.keys[old.KeyAccount] == nil {
				t.Fatalf("missing durable v2 metadata: %+v %v", current, err)
			}
			p.deleteErr = nil
			v, err = OpenWithOptions(home, OpenOptions{Protector: p, DisableOSKeystore: true})
			if err != nil {
				t.Fatal(err)
			}
			defer v.Close()
			if !v.VerifyGenerationMAC(mac) || v.Keyring() != current || p.keys[old.KeyAccount] != nil || len(p.keys) != 2 {
				t.Fatal("migration changed the key or left a legacy key")
			}
			if b, err := v.IntegrityRecord().Load(); err != nil || string(b) != "legacy record" {
				t.Fatalf("record not moved: %q %v", b, err)
			}
			if _, err := fileRecord(dir).Load(); !errors.Is(err, ErrRecordNotFound) {
				t.Fatal("old record still present")
			}
			if err := writeKeyringMeta(path, old); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenWithOptions(home, OpenOptions{Protector: p}); err == nil {
				t.Fatal("v1 metadata reopened after the move")
			}
		})
	}
}

func TestNeverAdoptPreexistingRecord(t *testing.T) {
	for _, duplicate := range []bool{true, false} {
		home, p, old := legacyVault(t, ProtectionMacOSKeychain)
		move := &interruptedMove{fakeKeyProtector: p, duplicateRecord: duplicate, loseVerification: recordLabel}
		want := ErrKeystoreLocked
		if duplicate {
			want = ErrDuplicateItem
		}
		if _, err := OpenWithOptions(home, OpenOptions{Protector: move}); !errors.Is(err, want) {
			t.Fatalf("record creation: %v", err)
		}
		if got, err := readKeyringMeta(filepath.Join(home, "vault", "keyring.json")); err != nil || got != old || p.keys[old.KeyAccount] == nil {
			t.Fatalf("keyring changed: %+v %v", got, err)
		}
		var claimed string
		for account := range p.keys {
			if strings.HasPrefix(account, "record-") {
				claimed = account
			}
		}
		if claimed == "" {
			t.Fatal("unconfirmed item was deleted")
		}
		before := bytes.Clone(p.keys[claimed])
		v, err := OpenWithOptions(home, OpenOptions{Protector: p})
		if err != nil {
			t.Fatal(err)
		}
		if err := v.IntegrityRecord().Store([]byte("new record")); err != nil {
			t.Fatal(err)
		}
		v.Close()
		if !bytes.Equal(before, p.keys[claimed]) {
			t.Fatal("existing account was reused")
		}
	}
}

func TestOSRecordBindingAndUpdate(t *testing.T) {
	t.Setenv(KeystoreEnvVar, "")
	p := newFakeKeyProtector(ProtectionLinuxSecretService, true, "")
	home := upgradeHome(t)
	v, err := OpenWithOptions(home, OpenOptions{Protector: p})
	if err != nil {
		t.Fatal(err)
	}
	r := v.IntegrityRecord()
	if _, err := r.Load(); !errors.Is(err, ErrRecordNotFound) || r.Name() != p.Name() {
		t.Fatalf("fresh record: %s %v", r.Name(), err)
	}
	data := bytes.Repeat([]byte("X"), MaxRecordBytes)
	if err := r.Store(data); err != nil {
		t.Fatal(err)
	}
	if err := r.Store(append(data, 1)); err == nil {
		t.Fatal("oversized record accepted")
	}
	if got, err := r.Load(); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("round trip: %v", err)
	}
	account, err := recordAccount(v.meta, v.masterKey)
	if err != nil {
		t.Fatal(err)
	}
	other, err := recordAccount(v.meta, bytes.Repeat([]byte("K"), MasterKeyBytes))
	if err != nil || other == account {
		t.Fatal("record account is independent of the key")
	}
	original := p.keys[account]
	v.Close()
	if _, err := r.Load(); !errors.Is(err, ErrClosed) {
		t.Fatal("closed vault read the record")
	}
	ro, err := OpenWithOptions(home, OpenOptions{Protector: p, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := ro.IntegrityRecord().Store([]byte("change")); err == nil {
		t.Fatal("read-only open changed the record")
	}
	ro.Close()
	v, err = OpenWithOptions(home, OpenOptions{Protector: p})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	r = v.IntegrityRecord()
	p.loadErr = ErrKeystoreLocked
	if err := r.Store([]byte("change")); !errors.Is(err, ErrKeystoreLocked) {
		t.Fatal(err)
	}
	p.loadErr = nil
	if !bytes.Equal(p.keys[account], original) {
		t.Fatal("locked record changed")
	}
	p.keys[account] = []byte("foreign item")
	if _, err := r.Load(); !errors.Is(err, errRecordIdentity) {
		t.Fatal("untrusted item accepted")
	}
	if err := r.Store(data); err == nil || string(p.keys[account]) != "foreign item" {
		t.Fatal("foreign item adopted")
	}
	delete(p.keys, account)
	if _, err := r.Load(); err == nil || errors.Is(err, ErrRecordNotFound) {
		t.Fatal("deleted item mistaken for a fresh vault")
	}
	if err := r.Store(data); err == nil || p.keys[account] != nil {
		t.Fatal("deleted item was silently recreated")
	}
}

func TestVaultRefusesSubstitutionAndRelocation(t *testing.T) {
	t.Setenv(KeystoreEnvVar, "")
	p := newFakeKeyProtector(ProtectionMacOSKeychain, true, "")
	home := upgradeHome(t)
	dir := filepath.Join(home, "vault")
	path := filepath.Join(dir, "keyring.json")
	v, err := OpenWithOptions(home, OpenOptions{Protector: p})
	if err != nil {
		t.Fatal(err)
	}
	meta := v.Keyring()
	v.Close()
	copyHome := upgradeHome(t)
	copyDir := filepath.Join(copyHome, "vault")
	if err := ensureSecureDir(copyHome, copyDir); err != nil {
		t.Fatal(err)
	}
	if err := writeKeyringMeta(filepath.Join(copyDir, "keyring.json"), meta); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWithOptions(copyHome, OpenOptions{Protector: p}); err == nil {
		t.Fatal("copied home opened")
	}
	if err := deleteMasterKey(copyHome, p); err == nil || len(p.keys) != 2 {
		t.Fatal("copied home purged the original")
	}
	opts := OpenOptions{Protector: p, DisableOSKeystore: true}
	for _, change := range []func(*KeyringMeta){
		func(m *KeyringMeta) { m.VaultID = strings.Repeat("a", 32) },
		func(m *KeyringMeta) { m.Generation++ },
		func(m *KeyringMeta) { m.KeyAccount = "other" },
		func(m *KeyringMeta) { m.RecordSalt = strings.Repeat("0", 32) },
		func(m *KeyringMeta) { m.IdentityMAC = "" },
	} {
		bad := meta
		change(&bad)
		if err := writeKeyringMeta(path, bad); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenWithOptions(home, opts); !errors.Is(err, ErrVaultIdentity) {
			t.Fatalf("keyring substitution: %v", err)
		}
		if err := deleteMasterKey(home, p); err == nil || len(p.keys) != 2 {
			t.Fatal("foreign metadata allowed purge")
		}
	}
	// Even a valid, independently created file vault cannot supersede the
	// home binding, including when automatic migration is disabled.
	file, err := OpenWithOptions(upgradeHome(t), opts)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := NewFileKeyProtector(dir).Store("", "", file.masterKey); err != nil {
		t.Fatal(err)
	}
	replacement := file.Keyring()
	for _, version := range []int{2, 1} {
		if version == 1 {
			replacement.FormatVersion = 1
			replacement.IdentityMAC = ""
		}
		if err := writeKeyringMeta(path, replacement); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenWithOptions(home, opts); !errors.Is(err, ErrVaultIdentity) {
			t.Fatalf("v%d file vault superseded OS key: %v", version, err)
		}
	}
	if len(p.keys) != 2 {
		t.Fatal("substitution changed the original keys")
	}
}

func TestNewVaultResumesOnlyCommittedCreation(t *testing.T) {
	t.Setenv(KeystoreEnvVar, "")
	home := upgradeHome(t)
	dir := filepath.Join(home, "vault")
	p := newFakeKeyProtector(ProtectionMacOSKeychain, true, "")
	move := &interruptedMove{fakeKeyProtector: p, loseVerification: keyLabel}
	if _, err := OpenWithOptions(home, OpenOptions{Protector: move}); !errors.Is(err, ErrKeystoreLocked) {
		t.Fatalf("lost readback: %v", err)
	}
	pending := filepath.Join(dir, pendingKeyring)
	want, err := readKeyringMeta(pending)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "master.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("fell back to a file key after failure")
	}
	bad := want
	bad.Generation++
	if err := writeKeyringMeta(pending, bad); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWithOptions(home, OpenOptions{Protector: p}); !errors.Is(err, ErrVaultIdentity) {
		t.Fatal("accepted a different pending keyring")
	}
	if err := writeKeyringMeta(pending, want); err != nil {
		t.Fatal(err)
	}
	v, err := OpenWithOptions(home, OpenOptions{Protector: p})
	if err != nil {
		t.Fatal(err)
	}
	v.Close()
	if v.Keyring() != want || len(p.keys) != 2 {
		t.Fatal("retry created another key")
	}
	if _, err := os.Stat(pending); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("pending keyring left behind")
	}
	if err := os.Remove(filepath.Join(dir, "keyring.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWithOptions(home, OpenOptions{Protector: p}); !errors.Is(err, ErrVaultIdentity) {
		t.Fatal("adopted a key without a pending keyring")
	}
}

func TestLocalVaultChecksSignedMetadataBeforeMovingKey(t *testing.T) {
	t.Setenv(KeystoreEnvVar, "")
	home := upgradeHome(t)
	dir := filepath.Join(home, "vault")
	p := newFakeKeyProtector(ProtectionLinuxSecretService, false, "headless")
	v, err := OpenWithOptions(home, OpenOptions{Protector: p})
	if err != nil {
		t.Fatal(err)
	}
	meta := v.Keyring()
	v.Close()
	if meta.FormatVersion != 2 || meta.IdentityMAC == "" {
		t.Fatal("missing signed metadata")
	}
	meta.Generation++
	if err := writeKeyringMeta(filepath.Join(dir, "keyring.json"), meta); err != nil {
		t.Fatal(err)
	}
	p.avail = true
	if _, err := OpenWithOptions(home, OpenOptions{Protector: p}); !errors.Is(err, ErrVaultIdentity) || len(p.keys) != 0 {
		t.Fatalf("signed local keyring accepted after change: %v", err)
	}
}

func TestPurgeInterruptedCreation(t *testing.T) {
	t.Setenv(KeystoreEnvVar, "")
	home := upgradeHome(t)
	p := newFakeKeyProtector(ProtectionMacOSKeychain, true, "")
	move := &interruptedMove{fakeKeyProtector: p, loseVerification: keyLabel}
	if _, err := OpenWithOptions(home, OpenOptions{Protector: move}); !errors.Is(err, ErrKeystoreLocked) {
		t.Fatalf("lost readback: %v", err)
	}
	if len(p.keys) != 2 {
		t.Fatal("expected both external items")
	}
	for range 2 {
		if err := deleteMasterKey(home, p); err != nil {
			t.Fatal(err)
		}
	}
	if len(p.keys) != 0 {
		t.Fatal("expected purge to remove the interrupted creation")
	}
	if _, err := os.Stat(filepath.Join(home, "vault", pendingKeyring)); err != nil {
		t.Fatal("purge removed local metadata")
	}
}

func TestPurgeCannotStrandInterruptedUpgrade(t *testing.T) {
	home, p, old := legacyVault(t, ProtectionMacOSKeychain)
	move := &interruptedMove{fakeKeyProtector: p, loseVerification: keyLabel}
	if _, err := OpenWithOptions(home, OpenOptions{Protector: move}); !errors.Is(err, ErrKeystoreLocked) {
		t.Fatalf("lost readback: %v", err)
	}
	if err := deleteMasterKey(home, p); err == nil || len(p.keys) != 3 || p.keys[old.KeyAccount] == nil {
		t.Fatal("partial purge before migration completed")
	}
	v, err := OpenWithOptions(home, OpenOptions{Protector: p})
	if err != nil {
		t.Fatal(err)
	}
	v.Close()
	if err := deleteMasterKey(home, p); err != nil || len(p.keys) != 0 {
		t.Fatalf("purge after resumed upgrade: %v", err)
	}
}
