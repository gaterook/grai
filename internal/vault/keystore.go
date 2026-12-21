package vault

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/platform"
)

const (
	// ProtectionFile indicates the master key is stored in a hardened owner-only local file.
	ProtectionFile = "file"
	// ProtectionWindowsDPAPI indicates the master key is wrapped with Windows DPAPI (CRYPTPROTECT_UI_FORBIDDEN).
	ProtectionWindowsDPAPI = "windows-dpapi"
	// ProtectionMacOSKeychain indicates the master key is stored in the macOS login keychain with Developer ID ACL isolation.
	ProtectionMacOSKeychain = "macos-keychain"
	// ProtectionLinuxSecretService indicates the master key is stored in an unlocked Freedesktop Secret Service collection.
	ProtectionLinuxSecretService = "linux-secret-service"

	// KeystoreEnvVar allows explicitly opting out of OS keystore on initial vault creation
	// by setting GRAI_KEYSTORE=file. It NEVER downgrades an already OS-protected vault.
	KeystoreEnvVar = "GRAI_KEYSTORE"

	// KeychainService is the stable service name used for macOS Keychain and Linux Secret Service entries.
	KeychainService = "com.gaterook.grai.vault"

	// ExpectedMacOSSigningID is the stable Apple Developer ID signing identifier required
	// for prompt-free Keychain ACL persistence across GRAI updates and client copies.
	ExpectedMacOSSigningID = "com.gaterook.grai"
)

var (
	// ErrKeystoreUnavailable indicates the OS keystore backend is not available in the current environment
	// (e.g. headless Linux without D-Bus Secret Service or an unsigned/ad-hoc macOS development build).
	ErrKeystoreUnavailable = errors.New("vault: OS keystore is unavailable")
	// ErrKeystoreLocked indicates the OS keystore exists but is currently locked (e.g. SSH session or auto-locked keychain).
	ErrKeystoreLocked = errors.New("vault: OS keystore is locked")
	// ErrKeystoreAccessDenied indicates the OS keystore denied access without prompting (e.g. signing identity mismatch).
	ErrKeystoreAccessDenied = errors.New("vault: OS keystore access denied")
	// ErrKeystoreNotFound indicates the expected key entry does not exist in the OS keystore.
	ErrKeystoreNotFound = errors.New("vault: master key entry not found in OS keystore")

	keyAccountPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	vaultIDPattern    = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// KeyProtector persists and loads the 32-byte vault master key in a storage backend.
type KeyProtector interface {
	// Name returns the stable backend identifier persisted in keyring.json (e.g. "macos-keychain").
	Name() string
	// Available reports whether this backend can store and load keys right now without
	// prompting for a password, biometrics, or elevated privileges, along with a diagnostic reason.
	Available() (bool, string)
	// Store persists a 32-byte master key under (vaultID, account).
	Store(vaultID, account string, key []byte) error
	// Load retrieves the 32-byte master key stored under (vaultID, account).
	Load(vaultID, account string) ([]byte, error)
	// Delete removes a stored entry if present (missing entries are not an error).
	Delete(vaultID, account string) error
}

// OpenOptions configures Vault opening and key-protection selection.
type OpenOptions struct {
	// Protector overrides the platform's default OS KeyProtector (for tests or custom providers).
	// When nil, NewDefaultOSKeyProtector(vaultDir) is used.
	Protector KeyProtector
	// DisableOSKeystore forces hardened file storage when creating a new vault or prevents
	// automatic migration of an existing file vault. It NEVER downgrades an existing vault
	// whose keyring.json already records an OS keystore backend.
	DisableOSKeystore bool
	// Clock overrides time.Now for deterministic tests.
	Clock func() time.Time
	// ReadOnly opens an existing vault without writing anything: no new vault,
	// no move of the key to the OS keystore and no clean-up of an old key file.
	// A home without a vault fails with ErrNoVault.
	ReadOnly bool
}

// DefaultKeyAccount returns the per-vault account for DPAPI and the legacy
// OS service. The v2 service uses an independent per-home account.
func DefaultKeyAccount(vaultID string) string {
	return "vault-" + vaultID
}

// DeleteMasterKey removes the external keystore entry during an explicit purge.
// It never opens or migrates the vault. The caller removes the local files
// (including file and DPAPI keys) only after this succeeds.
func DeleteMasterKey(home string) error {
	return deleteMasterKey(home, NewDefaultOSKeyProtector(filepath.Join(home, "vault")))
}

func deleteMasterKey(home string, protector KeyProtector) error {
	if strings.TrimSpace(home) == "" {
		return errors.New("vault: empty home directory")
	}
	dir := filepath.Join(home, "vault")
	path := filepath.Join(dir, "keyring.json")
	exists, err := checkNoSymlinkFile(path)
	if err != nil {
		return err
	}
	pendingPath := filepath.Join(dir, pendingKeyring)
	pending, err := checkNoSymlinkFile(pendingPath)
	if err != nil || !exists && !pending {
		return err
	}
	if !exists {
		path = pendingPath
	}
	for _, parent := range []string{home, dir} {
		if err := platform.CheckOwnerOnly(parent, true); err != nil {
			return err
		}
	}
	meta, err := readKeyringMeta(path)
	if err != nil {
		return err
	}
	if pending {
		if meta.FormatVersion != FormatVersion || !external(meta.KeyProtection) {
			return errors.New("vault: finish the interrupted vault upgrade at the original home before purging")
		}
		if exists {
			next, err := readKeyringMeta(pendingPath)
			if err != nil || next.IdentityMAC != meta.IdentityMAC {
				return ErrVaultIdentity
			}
		}
	}
	switch meta.KeyProtection {
	case "", ProtectionFile, ProtectionWindowsDPAPI:
		return nil
	case ProtectionMacOSKeychain, ProtectionLinuxSecretService:
		// Only an account generated for this vault may be deleted.
		if meta.FormatVersion == 1 && meta.KeyAccount != DefaultKeyAccount(meta.VaultID) {
			return errors.New("vault: refusing to delete an invalid keyring.json account")
		}
	default:
		return fmt.Errorf("%w: unknown protection %q", ErrKeystoreUnavailable, meta.KeyProtection)
	}
	if protector.Name() != meta.KeyProtection {
		return fmt.Errorf("%w: purge requires %s", ErrKeystoreUnavailable, meta.KeyProtection)
	}
	if ok, reason := protector.Available(); !ok {
		return fmt.Errorf("%w: cannot delete %s key: %s", ErrKeystoreUnavailable, meta.KeyProtection, reason)
	}
	if meta.FormatVersion == FormatVersion {
		items, ok := protector.(ItemProtector)
		if !ok {
			return ErrKeystoreUnavailable
		}
		account, err := homeAccount(dir)
		if err != nil {
			return err
		}
		if account != meta.KeyAccount {
			return ErrVaultIdentity
		}
		key, err := loadKeyItem(items, account)
		if errors.Is(err, ErrKeystoreNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		defer ZeroBytes(key.master)
		if key.meta.IdentityMAC != meta.IdentityMAC {
			return ErrVaultIdentity
		}
		key.meta = meta
		if err := key.verify(); err != nil {
			return err
		}
		if err := key.removeLegacyKey(); err != nil {
			return err
		}
		record, err := recordAccount(meta, key.master)
		if err != nil {
			return err
		}
		if err := items.DeleteItem(record); err != nil && !errors.Is(err, ErrKeystoreNotFound) {
			return err
		}
		if err := items.DeleteItem(account); err != nil && !errors.Is(err, ErrKeystoreNotFound) {
			return err
		}
		return nil
	}
	if err := protector.Delete(meta.VaultID, meta.KeyAccount); err != nil && !errors.Is(err, ErrKeystoreNotFound) {
		return fmt.Errorf("vault: delete %s key: %w", meta.KeyProtection, err)
	}
	return nil
}

func isValidKeyAccount(account string) bool {
	return keyAccountPattern.MatchString(account)
}

func envDisablesOSKeystore() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv(KeystoreEnvVar)), ProtectionFile)
}

// FormatProtectionStatus builds a clear human-readable vault status string for CLI, doctor, and UI.
func FormatProtectionStatus(protection, fallbackReason string) string {
	switch protection {
	case ProtectionMacOSKeychain:
		return "macOS Keychain (Developer ID, no unlock prompt)"
	case ProtectionWindowsDPAPI:
		return "Windows DPAPI (owner-only, no unlock prompt)"
	case ProtectionLinuxSecretService:
		return "Linux Secret Service (unlocked session, no unlock prompt)"
	case "", ProtectionFile:
		if strings.TrimSpace(fallbackReason) != "" {
			return fmt.Sprintf("Local key file (owner-only fallback: %s)", fallbackReason)
		}
		return "Local key file active (no unlock prompt)"
	default:
		return fmt.Sprintf("OS keystore active (%s, no unlock prompt)", protection)
	}
}
