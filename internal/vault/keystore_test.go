package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/platform"
)

type fakeKeyProtector struct {
	mu        sync.Mutex
	name      string
	avail     bool
	reason    string
	storeErr  error
	loadErr   error
	deleteErr error
	keys      map[string][]byte
}

func newFakeKeyProtector(name string, avail bool, reason string) *fakeKeyProtector {
	return &fakeKeyProtector{
		name:   name,
		avail:  avail,
		reason: reason,
		keys:   make(map[string][]byte),
	}
}

func (f *fakeKeyProtector) Name() string { return f.name }

func (f *fakeKeyProtector) Available() (bool, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.avail, f.reason
}

func (f *fakeKeyProtector) Store(_, account string, key []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.storeErr != nil {
		return f.storeErr
	}
	cp := make([]byte, len(key))
	copy(cp, key)
	f.keys[account] = cp
	return nil
}

func (f *fakeKeyProtector) Load(_, account string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.loadErr != nil {
		return nil, f.loadErr
	}
	k, ok := f.keys[account]
	if !ok {
		return nil, ErrKeystoreNotFound
	}
	cp := make([]byte, len(k))
	copy(cp, k)
	return cp, nil
}

func (f *fakeKeyProtector) Delete(_, account string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deleteErr != nil {
		return f.deleteErr
	}
	delete(f.keys, account)
	return nil
}

func TestDeleteMasterKeyScopesExternalCleanupToVault(t *testing.T) {
	for _, backend := range []string{ProtectionMacOSKeychain, ProtectionLinuxSecretService} {
		t.Run(backend, func(t *testing.T) {
			t.Setenv(KeystoreEnvVar, "")
			home := t.TempDir()
			if err := platform.EnsureOwnerDir(home); err != nil {
				t.Fatal(err)
			}
			p := newFakeKeyProtector(backend, true, "")
			v, err := OpenWithOptions(home, OpenOptions{Protector: p})
			if err != nil {
				t.Fatal(err)
			}
			meta := v.Keyring()
			v.Close()
			path := filepath.Join(home, "vault", "keyring.json")
			other := DefaultKeyAccount(strings.Repeat("a", 32))
			p.keys[other] = make([]byte, MasterKeyBytes)
			wrong := meta
			wrong.KeyAccount = other
			if err := writeKeyringMeta(path, wrong); err != nil {
				t.Fatal(err)
			}
			if err := deleteMasterKey(home, p); err == nil || len(p.keys) != 3 {
				t.Fatalf("unrelated account was accepted: %v", err)
			}
			if err := writeKeyringMeta(path, meta); err != nil {
				t.Fatal(err)
			}
			p.avail = false
			if err := deleteMasterKey(home, p); !errors.Is(err, ErrKeystoreUnavailable) || len(p.keys) != 3 {
				t.Fatalf("expected unavailable store to be preserved: %v", err)
			}
			p.avail = true
			p.deleteErr = ErrKeystoreLocked
			if err := deleteMasterKey(home, p); !errors.Is(err, ErrKeystoreLocked) || len(p.keys) != 3 {
				t.Fatalf("expected locked key to be preserved: %v", err)
			}
			p.deleteErr = nil
			for range 2 {
				if err := deleteMasterKey(home, p); err != nil {
					t.Fatal(err)
				}
			}
			if len(p.keys) != 1 || p.keys[other] == nil {
				t.Fatal("expected only the unrelated key to remain")
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("keyring removed before local purge: %v", err)
			}
		})
	}
}

func TestDeleteMasterKeySkipsMissingAndLocalKeys(t *testing.T) {
	home := filepath.Join(t.TempDir(), "missing")
	if err := DeleteMasterKey(home); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(home); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected vault initialization")
	}
	if err := platform.EnsureOwnerDir(home); err != nil {
		t.Fatal(err)
	}
	v, err := OpenWithOptions(home, OpenOptions{DisableOSKeystore: true})
	if err != nil {
		t.Fatal(err)
	}
	meta := v.Keyring()
	v.Close()
	for _, mode := range []string{"", ProtectionFile, ProtectionWindowsDPAPI} {
		meta.KeyProtection = mode
		if err := writeKeyringMeta(filepath.Join(home, "vault", "keyring.json"), meta); err != nil {
			t.Fatal(err)
		}
		if err := DeleteMasterKey(home); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(home, "vault", "master.key")); err != nil {
			t.Fatalf("local key removed for %q: %v", mode, err)
		}
	}
}

func TestOSKeystoreCreateAndReopenWithoutPlaintextFile(t *testing.T) {
	t.Setenv(KeystoreEnvVar, "")
	home := t.TempDir()
	fake := newFakeKeyProtector(ProtectionMacOSKeychain, true, "Developer ID test")

	v, err := OpenWithOptions(home, OpenOptions{Protector: fake})
	if err != nil {
		t.Fatalf("OpenWithOptions: %v", err)
	}
	defer v.Close()

	if v.Protection() != ProtectionMacOSKeychain {
		t.Fatalf("Protection = %q, want %q", v.Protection(), ProtectionMacOSKeychain)
	}
	if v.FallbackReason() != "" {
		t.Fatalf("expected empty FallbackReason, got %q", v.FallbackReason())
	}
	if !strings.Contains(v.StatusDescription(), "macOS Keychain") {
		t.Fatalf("unexpected StatusDescription: %q", v.StatusDescription())
	}

	// Plaintext master.key must NOT exist on disk.
	if _, err := os.Lstat(filepath.Join(home, "vault", "master.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected master.key to not exist, stat err=%v", err)
	}

	kr := v.Keyring()
	if kr.Mode != ProtectionFile {
		t.Fatalf("keyring Mode must stay %q for GenerationMAC compatibility, got %q", ProtectionFile, kr.Mode)
	}
	account, err := homeAccount(filepath.Join(home, "vault"))
	if err != nil {
		t.Fatal(err)
	}
	if kr.KeyProtection != ProtectionMacOSKeychain || kr.KeyAccount != account {
		t.Fatalf("unexpected keyring protection metadata: %+v", kr)
	}

	ct, err := v.EncryptSecretFor(ConnectionSecret("cn_db"), "/credentials/password", 1, []byte("top-secret"))
	if err != nil {
		t.Fatal(err)
	}
	genMAC, err := v.GenerationMAC()
	if err != nil {
		t.Fatal(err)
	}

	// Reopen with same fake keystore and verify decryption + GenerationMAC.
	v2, err := OpenWithOptions(home, OpenOptions{Protector: fake})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer v2.Close()

	if !v2.VerifyGenerationMAC(genMAC) {
		t.Fatal("reopened OS-protected vault failed GenerationMAC check")
	}
	pt, err := v2.DecryptSecretFor(ConnectionSecret("cn_db"), "/credentials/password", 1, ct)
	if err != nil {
		t.Fatalf("DecryptSecretFor: %v", err)
	}
	if string(pt) != "top-secret" {
		t.Fatalf("got %q, want %q", pt, "top-secret")
	}
}

func TestAutoFallbackOnInitialCreationWhenOSKeystoreUnavailable(t *testing.T) {
	t.Setenv(KeystoreEnvVar, "")
	home := t.TempDir()
	fake := newFakeKeyProtector(ProtectionLinuxSecretService, false, "headless session without D-Bus")

	v, err := OpenWithOptions(home, OpenOptions{Protector: fake})
	if err != nil {
		t.Fatalf("OpenWithOptions: %v", err)
	}
	defer v.Close()

	if v.Protection() != ProtectionFile {
		t.Fatalf("Protection = %q, want %q", v.Protection(), ProtectionFile)
	}
	if !strings.Contains(v.FallbackReason(), "headless session") {
		t.Fatalf("expected fallback reason, got %q", v.FallbackReason())
	}
	if _, err := os.Lstat(filepath.Join(home, "vault", "master.key")); err != nil {
		t.Fatalf("expected master.key to exist in fallback mode, got %v", err)
	}
}

func TestLegacyPlaintextVaultSeamlessMigrationPreservesGenerationMAC(t *testing.T) {
	t.Setenv(KeystoreEnvVar, "")
	home := t.TempDir()
	vaultDir := filepath.Join(home, "vault")
	if err := os.MkdirAll(vaultDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Simulate an existing v0.6.0 vault (keyring.json without keyProtection + plaintext master.key).
	rawKey := bytes.Repeat([]byte{0x42}, MasterKeyBytes)
	if err := os.WriteFile(filepath.Join(vaultDir, "master.key"), rawKey, 0o600); err != nil {
		t.Fatal(err)
	}
	legacyMeta := map[string]any{
		"formatVersion": 1,
		"vaultId":       "0123456789abcdef0123456789abcdef",
		"generation":    1,
		"mode":          "file",
		"createdAt":     time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339Nano),
	}
	metaBytes, _ := json.MarshalIndent(legacyMeta, "", "  ")
	if err := os.WriteFile(filepath.Join(vaultDir, "keyring.json"), metaBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// Open first with OS keystore disabled to capture original GenerationMAC and ciphertext.
	vLegacy, err := OpenWithOptions(home, OpenOptions{DisableOSKeystore: true})
	if err != nil {
		t.Fatalf("open legacy: %v", err)
	}
	origMAC, err := vLegacy.GenerationMAC()
	if err != nil {
		t.Fatal(err)
	}
	origCT, err := vLegacy.EncryptSecretFor(ConnectionSecret("cn_legacy"), "/auth/token", 1, []byte("legacy-secret-value"))
	if err != nil {
		t.Fatal(err)
	}
	vLegacy.Close()

	// Reopen with available OS keystore: must migrate seamlessly and wipe master.key.
	fake := newFakeKeyProtector(ProtectionWindowsDPAPI, true, "Windows DPAPI test")
	vUpgraded, err := OpenWithOptions(home, OpenOptions{Protector: fake})
	if err != nil {
		t.Fatalf("open upgraded: %v", err)
	}
	defer vUpgraded.Close()

	if vUpgraded.Protection() != ProtectionWindowsDPAPI {
		t.Fatalf("Protection = %q, want %q", vUpgraded.Protection(), ProtectionWindowsDPAPI)
	}
	if !vUpgraded.VerifyGenerationMAC(origMAC) {
		t.Fatal("migrated vault MUST preserve legacy GenerationMAC for existing grai.db compatibility")
	}
	pt, err := vUpgraded.DecryptSecretFor(ConnectionSecret("cn_legacy"), "/auth/token", 1, origCT)
	if err != nil || string(pt) != "legacy-secret-value" {
		t.Fatalf("failed to decrypt legacy secret after migration: pt=%q err=%v", pt, err)
	}

	// Legacy plaintext master.key must be wiped and removed.
	if _, err := os.Lstat(filepath.Join(vaultDir, "master.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected legacy master.key to be removed after migration, stat err=%v", err)
	}
}

func TestOSProtectedVaultFailsClosedNeverDowngrades(t *testing.T) {
	t.Setenv(KeystoreEnvVar, "")
	home := t.TempDir()
	fake := newFakeKeyProtector(ProtectionMacOSKeychain, true, "Developer ID test")

	v, err := OpenWithOptions(home, OpenOptions{Protector: fake})
	if err != nil {
		t.Fatalf("initial open: %v", err)
	}
	v.Close()

	// Even if GRAI_KEYSTORE=file is set, an existing OS-protected vault MUST NOT downgrade.
	t.Setenv(KeystoreEnvVar, ProtectionFile)

	// 1. Locked keystore -> fail closed with ErrKeystoreLocked.
	fake.loadErr = ErrKeystoreLocked
	if _, err := OpenWithOptions(home, OpenOptions{Protector: fake}); !errors.Is(err, ErrKeystoreLocked) {
		t.Fatalf("expected ErrKeystoreLocked, got %v", err)
	}

	// 2. Access denied -> fail closed with ErrKeystoreAccessDenied.
	fake.loadErr = ErrKeystoreAccessDenied
	if _, err := OpenWithOptions(home, OpenOptions{Protector: fake}); !errors.Is(err, ErrKeystoreAccessDenied) {
		t.Fatalf("expected ErrKeystoreAccessDenied, got %v", err)
	}

	// 3. Mismatched backend -> fail closed with ErrKeystoreUnavailable.
	otherFake := newFakeKeyProtector(ProtectionLinuxSecretService, true, "wrong platform")
	if _, err := OpenWithOptions(home, OpenOptions{Protector: otherFake}); !errors.Is(err, ErrKeystoreUnavailable) {
		t.Fatalf("expected ErrKeystoreUnavailable on backend mismatch, got %v", err)
	}

	// Verify master.key was NEVER silently created during any failure.
	if _, err := os.Lstat(filepath.Join(home, "vault", "master.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fail-closed vault must never create fallback master.key, stat err=%v", err)
	}

	// 4. Once keystore unlocks, reopening succeeds even while GRAI_KEYSTORE=file is set.
	fake.loadErr = nil
	v2, err := OpenWithOptions(home, OpenOptions{Protector: fake})
	if err != nil {
		t.Fatalf("reopen after unlock failed: %v", err)
	}
	defer v2.Close()
	if v2.Protection() != ProtectionMacOSKeychain {
		t.Fatalf("Protection = %q, want %q", v2.Protection(), ProtectionMacOSKeychain)
	}
}

func TestStalePlaintextMasterKeyCleanedUpAfterCrashRecovery(t *testing.T) {
	t.Setenv(KeystoreEnvVar, "")
	home := t.TempDir()
	fake := newFakeKeyProtector(ProtectionMacOSKeychain, true, "Developer ID test")

	v, err := OpenWithOptions(home, OpenOptions{Protector: fake})
	if err != nil {
		t.Fatal(err)
	}
	rawKey := bytes.Clone(v.masterKey)
	v.Close()

	// Simulate crash right after writing upgraded keyring.json before deleting master.key.
	stalePath := filepath.Join(home, "vault", "master.key")
	if err := os.WriteFile(stalePath, rawKey, 0o600); err != nil {
		t.Fatal(err)
	}

	v2, err := OpenWithOptions(home, OpenOptions{Protector: fake})
	if err != nil {
		t.Fatalf("reopen with stale master.key: %v", err)
	}
	defer v2.Close()

	if _, err := os.Lstat(stalePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected stale matching master.key to be wiped and removed, stat err=%v", err)
	}
}

func TestEnvOptOutAppliesToNewVaultOnly(t *testing.T) {
	t.Setenv(KeystoreEnvVar, ProtectionFile)
	home := t.TempDir()
	fake := newFakeKeyProtector(ProtectionWindowsDPAPI, true, "Windows DPAPI test")

	v, err := OpenWithOptions(home, OpenOptions{Protector: fake})
	if err != nil {
		t.Fatalf("OpenWithOptions: %v", err)
	}
	defer v.Close()

	if v.Protection() != ProtectionFile {
		t.Fatalf("Protection = %q, want %q when GRAI_KEYSTORE=file", v.Protection(), ProtectionFile)
	}
	if !strings.Contains(v.FallbackReason(), KeystoreEnvVar) {
		t.Fatalf("expected env opt-out reason, got %q", v.FallbackReason())
	}
}

func (f *fakeKeyProtector) AddItem(account, label string, data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.storeErr != nil {
		return f.storeErr
	}
	if _, ok := f.keys[account]; ok {
		return ErrDuplicateItem
	}
	f.keys[account] = bytes.Clone(data)
	return nil
}

func (f *fakeKeyProtector) UpdateItem(account string, data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.storeErr != nil {
		return f.storeErr
	}
	if _, ok := f.keys[account]; !ok {
		return ErrKeystoreNotFound
	}
	f.keys[account] = bytes.Clone(data)
	return nil
}
func (f *fakeKeyProtector) LoadItem(account string) ([]byte, error) { return f.Load("", account) }
func (f *fakeKeyProtector) DeleteItem(account string) error         { return f.Delete("", account) }
