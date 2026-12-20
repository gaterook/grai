// Package vault implements GRAI's local vault and cryptographic primitives.
//
// Design:
//   - Zero-prompt master key protection: on supported platforms a random 256-bit
//     master key is stored in the OS keystore without password, Touch ID, Windows
//     Hello, or root prompts (Windows DPAPI, Developer-ID-signed macOS Keychain
//     with user interaction disabled, or unlocked Linux Secret Service), falling
//     back automatically on initial creation to a hardened owner-only file
//     <home>/vault/master.key (0600 + O_NOFOLLOW/UID check on Unix; owner-only
//     NTFS DACL on Windows) when no OS keystore is available.
//   - Metadata lives in <home>/vault/keyring.json (formatVersion, vaultId,
//     generation, mode="file", keyProtection, keyAccount) so SQLite can MAC-track
//     keyring generation to detect rollback while preserving full backward
//     compatibility across key-protection upgrades.
//   - Purpose-scoped 256-bit subkeys are derived via HKDF-SHA256 for secrets
//     (XChaCha20-Poly1305 whose AAD binds the owner, field and version), row MACs
//     (HMAC-SHA256), the audit head (HMAC-SHA256) and handles (XChaCha20-Poly1305
//     sealed opaque handles, max 8192B payload).
//   - An ephemeral ECDH P-256 keypair per daemon session decrypts browser widget
//     secret submissions (ECDH P-256 + HKDF-SHA256 + AES-256-GCM bound to a
//     one-time form ticket AAD).
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/platform"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	// MasterKeyBytes is the master key length (256 bits).
	MasterKeyBytes = 32
	// FormatVersion is the current keyring.json format version.
	FormatVersion = 1
	// MaxHandlePayloadBytes caps the plaintext payload of sealed handles.
	MaxHandlePayloadBytes = 8192
	// MaxHandleStringLen caps the encoded handle length accepted by OpenHandle.
	MaxHandleStringLen = 16384
	// MaxHandleTTL caps the lifetime of any sealed handle.
	MaxHandleTTL = 24 * time.Hour

	// WidgetSecretAlg is the canonical WebCrypto algorithm identifier emitted by ui/screens/transport.js.
	WidgetSecretAlg = "ECDH-P256-HKDF-AES256GCM"
	// WidgetSecretSalt is the canonical HKDF-SHA256 salt used by ui/screens/transport.js.
	WidgetSecretSalt = "grai-widget-secret-v1"
)

var (
	ErrSymlink           = errors.New("vault: symlink is not allowed")
	ErrBadPermissions    = errors.New("vault: insecure file or directory permissions")
	ErrClosed            = errors.New("vault: vault is closed")
	ErrInvalidKey        = errors.New("vault: invalid master key")
	ErrDecryptFailed     = errors.New("vault: decryption or authentication failed")
	ErrInvalidHandle     = errors.New("vault: invalid or expired handle")
	ErrHandlePayloadSize = errors.New("vault: handle payload exceeds 8192 bytes")
	ErrInvalidPurpose    = errors.New("vault: invalid handle purpose")
	// ErrNoVault is returned by a read-only open of a home without a vault.
	ErrNoVault = errors.New("vault: this home has no vault yet: GRAI must start once")

	purposePattern = regexp.MustCompile(`^[a-z][a-z0-9.-]{0,47}$`)
)

// KeyringMeta is persisted in <home>/vault/keyring.json.
type KeyringMeta struct {
	FormatVersion int       `json:"formatVersion"`
	VaultID       string    `json:"vaultId"`
	Generation    int64     `json:"generation"`
	Mode          string    `json:"mode"`
	KeyProtection string    `json:"keyProtection,omitempty"`
	KeyAccount    string    `json:"keyAccount,omitempty"`
	CreatedAt     time.Time `json:"createdAt"`
}

// WidgetEnvelope carries a browser/client-encrypted secret submission for a one-time form ticket.
//
// Canonical WebCrypto JWK format (emitted by ui/screens/transport.js):
//
//	{"alg":"ECDH-P256-HKDF-AES256GCM","epk":{"kty":"EC","crv":"P-256","x":"...","y":"..."},"iv":"...","ct":"...","ticket":"...","field":"..."}
//
// Legacy raw/SPKI format (ephemeralPubKey/salt/nonce/ciphertext) is also accepted for backward compatibility.
type WidgetEnvelope struct {
	// Canonical WebCrypto JWK wire fields (ui/screens/transport.js):
	Alg    string            `json:"alg,omitempty"`
	EPK    map[string]string `json:"epk,omitempty"`
	IV     string            `json:"iv,omitempty"`
	CT     string            `json:"ct,omitempty"`
	Ticket string            `json:"ticket,omitempty"`
	Field  string            `json:"field,omitempty"`

	// Legacy raw SEC1 / SPKI wire fields:
	EphemeralPubKey string `json:"ephemeralPubKey,omitempty"`
	Salt            string `json:"salt,omitempty"`
	Nonce           string `json:"nonce,omitempty"`
	Ciphertext      string `json:"ciphertext,omitempty"`
}

// Vault holds the unlocked master key, derived subkeys, and session ECDH keypair.
// Safe for concurrent use until Close() is called.
type Vault struct {
	mu             sync.RWMutex
	dir            string
	meta           KeyringMeta
	fallbackReason string
	masterKey      []byte
	secretKey      []byte
	rowMACKey      []byte
	auditHeadKey   []byte
	handleKey      []byte
	ecdhPriv       *ecdh.PrivateKey
	now            func() time.Time
	closed         bool
}

// ZeroBytes overwrites b with zeros so secrets do not linger in heap memory.
func ZeroBytes(b []byte) {
	if len(b) == 0 {
		return
	}
	clear(b)
	runtime.KeepAlive(b)
}

// Open opens or initializes a local vault under filepath.Join(homeDir, "vault").
// When a zero-prompt OS keystore is available on the platform, new vaults store
// the master key there and legacy plaintext file vaults automatically migrate on
// open. When no OS keystore is available on initial creation, GRAI falls back to
// a hardened owner-only master.key file (0600 on Unix; owner-only NTFS DACL on Windows).
// Existing OS-protected vaults fail closed and never silently downgrade.
func Open(homeDir string) (*Vault, error) {
	return OpenWithOptions(homeDir, OpenOptions{})
}

func openWithClock(homeDir string, clock func() time.Time) (*Vault, error) {
	return OpenWithOptions(homeDir, OpenOptions{Clock: clock})
}

// OpenWithOptions opens or initializes a vault with explicit protector and clock options.
func OpenWithOptions(homeDir string, opts OpenOptions) (*Vault, error) {
	if strings.TrimSpace(homeDir) == "" {
		return nil, errors.New("vault: empty home directory")
	}
	clock := opts.Clock
	if clock == nil {
		clock = time.Now
	}

	vaultDir := filepath.Join(homeDir, "vault")
	if opts.ReadOnly {
		if _, err := os.Lstat(vaultDir); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrNoVault, err)
		}
	}
	if err := ensureSecureDir(homeDir, vaultDir); err != nil {
		return nil, err
	}

	keyPath := filepath.Join(vaultDir, "master.key")
	metaPath := filepath.Join(vaultDir, "keyring.json")

	keyExists, err := checkNoSymlinkFile(keyPath)
	if err != nil {
		return nil, err
	}
	metaExists, err := checkNoSymlinkFile(metaPath)
	if err != nil {
		return nil, err
	}

	osProtector := opts.Protector
	if osProtector == nil {
		osProtector = NewDefaultOSKeyProtector(vaultDir)
	}
	fileProtector := NewFileKeyProtector(vaultDir)
	envOptOut := envDisablesOSKeystore()
	disableOS := opts.DisableOSKeystore || envOptOut

	var (
		masterKey      []byte
		meta           KeyringMeta
		fallbackReason string
	)

	if !keyExists && !metaExists && opts.ReadOnly {
		return nil, ErrNoVault
	}
	if !keyExists && !metaExists {
		masterKey = make([]byte, MasterKeyBytes)
		if _, err := io.ReadFull(rand.Reader, masterKey); err != nil {
			return nil, fmt.Errorf("vault: generate master key: %w", err)
		}
		vaultID, err := randomHex(16)
		if err != nil {
			ZeroBytes(masterKey)
			return nil, fmt.Errorf("vault: generate vault id: %w", err)
		}
		createdAt := clock().UTC().Truncate(time.Millisecond)

		storedInOS := false
		if !disableOS && osProtector != nil {
			avail, reason := osProtector.Available()
			if avail {
				account := DefaultKeyAccount(vaultID)
				if err := storeAndVerifyKey(osProtector, vaultID, account, masterKey); err == nil {
					meta = KeyringMeta{
						FormatVersion: FormatVersion,
						VaultID:       vaultID,
						Generation:    1,
						Mode:          ProtectionFile,
						KeyProtection: osProtector.Name(),
						KeyAccount:    account,
						CreatedAt:     createdAt,
					}
					if werr := writeKeyringMeta(metaPath, meta); werr != nil {
						_ = osProtector.Delete(vaultID, account)
						ZeroBytes(masterKey)
						return nil, fmt.Errorf("vault: write keyring.json: %w", werr)
					}
					storedInOS = true
				} else {
					_ = osProtector.Delete(vaultID, account)
					if isInitialFallbackEligible(err) {
						fallbackReason = err.Error()
					} else {
						ZeroBytes(masterKey)
						return nil, fmt.Errorf("vault: store master key in %s: %w", osProtector.Name(), err)
					}
				}
			} else {
				fallbackReason = reason
			}
		} else if envOptOut {
			fallbackReason = "disabled via " + KeystoreEnvVar + "=file"
		}

		if !storedInOS {
			meta = KeyringMeta{
				FormatVersion: FormatVersion,
				VaultID:       vaultID,
				Generation:    1,
				Mode:          ProtectionFile,
				KeyProtection: ProtectionFile,
				CreatedAt:     createdAt,
			}
			if err := fileProtector.Store(vaultID, "", masterKey); err != nil {
				ZeroBytes(masterKey)
				return nil, fmt.Errorf("vault: write master.key: %w", err)
			}
			if err := writeKeyringMeta(metaPath, meta); err != nil {
				ZeroBytes(masterKey)
				return nil, fmt.Errorf("vault: write keyring.json: %w", err)
			}
		}
	} else if metaExists {
		meta, err = readKeyringMeta(metaPath)
		if err != nil {
			return nil, err
		}

		prot := strings.TrimSpace(meta.KeyProtection)
		if prot == "" {
			prot = ProtectionFile
		}

		if prot == ProtectionFile {
			if !keyExists {
				return nil, errors.New("vault: inconsistent state (only one of master.key or keyring.json exists)")
			}
			masterKey, err = fileProtector.Load(meta.VaultID, "")
			if err != nil {
				return nil, err
			}
			meta.KeyProtection = ProtectionFile

			// Seamlessly upgrade legacy/file vault to OS keystore when available.
			if opts.ReadOnly {
				// A read-only open moves nothing.
			} else if !disableOS && osProtector != nil {
				avail, reason := osProtector.Available()
				if avail {
					account := DefaultKeyAccount(meta.VaultID)
					if err := storeAndVerifyKey(osProtector, meta.VaultID, account, masterKey); err == nil {
						upgraded := meta
						upgraded.KeyProtection = osProtector.Name()
						upgraded.KeyAccount = account
						if werr := writeKeyringMeta(metaPath, upgraded); werr == nil {
							meta = upgraded
							_ = fileProtector.Delete(meta.VaultID, "")
						} else {
							_ = osProtector.Delete(meta.VaultID, account)
							fallbackReason = "failed to persist upgraded keyring.json"
						}
					} else {
						_ = osProtector.Delete(meta.VaultID, account)
						fallbackReason = err.Error()
					}
				} else {
					fallbackReason = reason
				}
			} else if envOptOut {
				fallbackReason = "disabled via " + KeystoreEnvVar + "=file"
			}
		} else {
			// Existing OS-protected vault: strictly fail closed, never downgrade.
			if !isValidKeyAccount(meta.KeyAccount) {
				return nil, errors.New("vault: invalid keyring.json keyAccount metadata")
			}
			if osProtector == nil || osProtector.Name() != prot {
				return nil, fmt.Errorf("%w: vault requires %q protection, which is not available on this platform/build", ErrKeystoreUnavailable, prot)
			}
			masterKey, err = osProtector.Load(meta.VaultID, meta.KeyAccount)
			if err != nil {
				return nil, fmt.Errorf("vault: load master key from %s: %w", prot, err)
			}
			if len(masterKey) != MasterKeyBytes {
				ZeroBytes(masterKey)
				return nil, fmt.Errorf("%w: got %d bytes from %s, want %d", ErrInvalidKey, len(masterKey), prot, MasterKeyBytes)
			}
			// Complete cleanup if a previous migration crashed after writing keyring.json
			// but before wiping the old plaintext master.key.
			if keyExists && !opts.ReadOnly {
				if stale, serr := fileProtector.Load(meta.VaultID, ""); serr == nil {
					if subtle.ConstantTimeCompare(stale, masterKey) == 1 {
						_ = fileProtector.Delete(meta.VaultID, "")
					}
					ZeroBytes(stale)
				}
			}
		}
	} else {
		return nil, errors.New("vault: inconsistent state (only one of master.key or keyring.json exists)")
	}

	ecdhPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		ZeroBytes(masterKey)
		return nil, fmt.Errorf("vault: generate session ECDH key: %w", err)
	}

	v := &Vault{
		dir:            vaultDir,
		meta:           meta,
		fallbackReason: fallbackReason,
		masterKey:      masterKey,
		ecdhPriv:       ecdhPriv,
		now:            clock,
	}
	if err := v.deriveSubkeys(); err != nil {
		v.Close()
		return nil, err
	}
	return v, nil
}

func storeAndVerifyKey(p KeyProtector, vaultID, account string, key []byte) error {
	if err := p.Store(vaultID, account, key); err != nil {
		return err
	}
	got, err := p.Load(vaultID, account)
	if err != nil {
		return fmt.Errorf("verify stored key: %w", err)
	}
	defer ZeroBytes(got)
	if len(got) != len(key) || subtle.ConstantTimeCompare(got, key) != 1 {
		return fmt.Errorf("%w: readback mismatch from %s", ErrInvalidKey, p.Name())
	}
	return nil
}

func isInitialFallbackEligible(err error) bool {
	return errors.Is(err, ErrKeystoreUnavailable) ||
		errors.Is(err, ErrKeystoreLocked) ||
		errors.Is(err, ErrKeystoreAccessDenied)
}

func readKeyringMeta(metaPath string) (KeyringMeta, error) {
	var meta KeyringMeta
	raw, err := readFileNoFollow(metaPath, maxVaultMetaFileBytes)
	if err != nil {
		return meta, fmt.Errorf("vault: read keyring.json: %w", err)
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return meta, fmt.Errorf("vault: parse keyring.json: %w", err)
	}
	if meta.FormatVersion != FormatVersion || meta.VaultID == "" || meta.Generation < 1 || meta.Mode != ProtectionFile {
		return meta, errors.New("vault: invalid keyring.json metadata")
	}
	return meta, nil
}

func writeKeyringMeta(metaPath string, meta KeyringMeta) error {
	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	metaBytes = append(metaBytes, '\n')
	return atomicWriteFile(metaPath, metaBytes, 0o600)
}

func (v *Vault) deriveSubkeys() error {
	salt := []byte(v.meta.VaultID)
	var err error
	if v.secretKey, err = deriveHKDF(v.masterKey, salt, "grai/v1/secrets", 32); err != nil {
		return err
	}
	if v.rowMACKey, err = deriveHKDF(v.masterKey, salt, "grai/v1/row-mac", 32); err != nil {
		return err
	}
	if v.auditHeadKey, err = deriveHKDF(v.masterKey, salt, "grai/v1/audit-head", 32); err != nil {
		return err
	}
	if v.handleKey, err = deriveHKDF(v.masterKey, salt, "grai/v1/handles", 32); err != nil {
		return err
	}
	return nil
}

func deriveHKDF(secret, salt []byte, info string, length int) ([]byte, error) {
	r := hkdf.New(sha256.New, secret, salt, []byte(info))
	out := make([]byte, length)
	if _, err := io.ReadFull(r, out); err != nil {
		ZeroBytes(out)
		return nil, fmt.Errorf("vault: hkdf %s: %w", info, err)
	}
	return out, nil
}

// Close zeroes all sensitive key material held in memory.
func (v *Vault) Close() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return
	}
	v.closed = true
	ZeroBytes(v.masterKey)
	ZeroBytes(v.secretKey)
	ZeroBytes(v.rowMACKey)
	ZeroBytes(v.auditHeadKey)
	ZeroBytes(v.handleKey)
	v.masterKey = nil
	v.secretKey = nil
	v.rowMACKey = nil
	v.auditHeadKey = nil
	v.handleKey = nil
	v.ecdhPriv = nil
}

// Closed reports whether Close has run. A closed vault holds no keys, and every
// operation that needs one fails or reports a mismatch.
func (v *Vault) Closed() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.closed
}

// Dir returns the vault directory path (<home>/vault).
func (v *Vault) Dir() string {
	return v.dir
}

// Keyring returns a copy of the vault's keyring metadata.
func (v *Vault) Keyring() KeyringMeta {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.meta
}

// Protection returns the active master key protection backend identifier
// (e.g. "macos-keychain", "windows-dpapi", "linux-secret-service", or "file").
func (v *Vault) Protection() string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if strings.TrimSpace(v.meta.KeyProtection) == "" {
		return ProtectionFile
	}
	return v.meta.KeyProtection
}

// FallbackReason returns the diagnostic reason why hardened file fallback is in use,
// or an empty string when an OS keystore backend is active.
func (v *Vault) FallbackReason() string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.fallbackReason
}

// StatusDescription returns a concise user-facing description of the active vault protection.
func (v *Vault) StatusDescription() string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	prot := strings.TrimSpace(v.meta.KeyProtection)
	if prot == "" {
		prot = ProtectionFile
	}
	return FormatProtectionStatus(prot, v.fallbackReason)
}

// GenerationMAC computes a MAC over (vaultId, generation) for rollback detection in SQLite meta.
func (v *Vault) GenerationMAC() (string, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.closed {
		return "", ErrClosed
	}
	payload, err := canonical.Marshal(map[string]any{
		"vaultId":    v.meta.VaultID,
		"generation": v.meta.Generation,
		"mode":       v.meta.Mode,
	})
	if err != nil {
		return "", err
	}
	return computeMAC(v.rowMACKey, "keyring-generation", payload), nil
}

// VerifyGenerationMAC checks whether mac matches the current keyring generation.
func (v *Vault) VerifyGenerationMAC(mac string) bool {
	expected, err := v.GenerationMAC()
	if err != nil || mac == "" {
		return false
	}
	return hmac.Equal([]byte(expected), []byte(mac))
}

// SecretOwner names the row a secret belongs to. Its kind is SecretOwnerConnection
// or SecretOwnerDraft and its ID is the connection's or draft's id.
type SecretOwner struct {
	Kind string
	ID   string
}

// Secret owner kinds.
const (
	SecretOwnerConnection = "connection"
	SecretOwnerDraft      = "draft"
)

// ConnectionSecret names a secret of a saved connection.
func ConnectionSecret(connectionID string) SecretOwner {
	return SecretOwner{Kind: SecretOwnerConnection, ID: connectionID}
}

// DraftSecret names a secret of a connection draft.
func DraftSecret(draftID string) SecretOwner {
	return SecretOwner{Kind: SecretOwnerDraft, ID: draftID}
}

// secretAAD binds a ciphertext to its owner, its field and its version, so it opens
// only in the slot it was written for: copied to another connection, draft or field,
// it fails to decrypt.
func secretAAD(o SecretOwner, field string, version int) ([]byte, error) {
	if (o.Kind != SecretOwnerConnection && o.Kind != SecretOwnerDraft) || o.ID == "" || field == "" || version < 1 {
		return nil, errors.New("vault: a secret needs an owner kind, an owner id, a field and a version >= 1")
	}
	return canonical.Marshal(map[string]any{
		"t":  "secret/v2",
		"o":  o.Kind,
		"id": o.ID,
		"f":  field,
		"v":  version,
	})
}

// legacySecretAAD is the AAD of releases before secrets were bound to their owner and
// field: "secret:<row id>:v<version>". Only the one-time re-encryption reads it.
func legacySecretAAD(rowID string, version int) ([]byte, error) {
	if rowID == "" || version < 1 {
		return nil, errors.New("vault: secret id must be non-empty and version >= 1")
	}
	return []byte(fmt.Sprintf("secret:%s:v%d", rowID, version)), nil
}

// EncryptSecretFor encrypts plaintext with XChaCha20-Poly1305 under the derived
// secrets key for the slot (owner, field, version). Returned bytes are nonce (24
// bytes) || ciphertext || poly1305 tag (16 bytes).
func (v *Vault) EncryptSecretFor(o SecretOwner, field string, version int, plaintext []byte) ([]byte, error) {
	aad, err := secretAAD(o, field, version)
	if err != nil {
		return nil, err
	}
	return v.sealSecret(aad, plaintext)
}

// DecryptSecretFor opens a ciphertext written by EncryptSecretFor for the same owner,
// field and version. A ciphertext of any other slot fails with ErrDecryptFailed.
func (v *Vault) DecryptSecretFor(o SecretOwner, field string, version int, ciphertext []byte) ([]byte, error) {
	aad, err := secretAAD(o, field, version)
	if err != nil {
		return nil, err
	}
	return v.openSecret(aad, ciphertext)
}

// DecryptLegacySecret opens a ciphertext written before secrets were bound to their
// owner and field, under the row id it was written with. Only the one-time
// re-encryption uses it.
func (v *Vault) DecryptLegacySecret(rowID string, version int, ciphertext []byte) ([]byte, error) {
	aad, err := legacySecretAAD(rowID, version)
	if err != nil {
		return nil, err
	}
	return v.openSecret(aad, ciphertext)
}

// EncryptLegacySecret writes a ciphertext in the format of releases before secrets
// were bound to their owner and field. GRAI itself never writes this format; tests
// use it to build databases of earlier releases for the one-time re-encryption.
func (v *Vault) EncryptLegacySecret(rowID string, version int, plaintext []byte) ([]byte, error) {
	aad, err := legacySecretAAD(rowID, version)
	if err != nil {
		return nil, err
	}
	return v.sealSecret(aad, plaintext)
}

func (v *Vault) sealSecret(aad, plaintext []byte) ([]byte, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.closed {
		return nil, ErrClosed
	}
	aead, err := chacha20poly1305.NewX(v.secretKey)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("vault: nonce: %w", err)
	}
	out := make([]byte, len(nonce), len(nonce)+len(plaintext)+aead.Overhead())
	copy(out, nonce)
	return aead.Seal(out, nonce, plaintext, aad), nil
}

func (v *Vault) openSecret(aad, ciphertext []byte) ([]byte, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.closed {
		return nil, ErrClosed
	}
	aead, err := chacha20poly1305.NewX(v.secretKey)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < aead.NonceSize()+aead.Overhead() {
		return nil, ErrDecryptFailed
	}
	nonce := ciphertext[:aead.NonceSize()]
	body := ciphertext[aead.NonceSize():]
	plaintext, err := aead.Open(nil, nonce, body, aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plaintext, nil
}

// RowMAC computes a base64url-encoded HMAC-SHA256 over (purpose, canonicalBytes)
// under the derived row-mac subkey.
func (v *Vault) RowMAC(purpose string, canonicalBytes []byte) string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.closed {
		return ""
	}
	return computeMAC(v.rowMACKey, purpose, canonicalBytes)
}

// VerifyRowMAC performs constant-time verification of a RowMAC value.
func (v *Vault) VerifyRowMAC(purpose string, canonicalBytes []byte, mac string) bool {
	if mac == "" {
		return false
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.closed {
		return false
	}
	expected := computeMAC(v.rowMACKey, purpose, canonicalBytes)
	return hmac.Equal([]byte(expected), []byte(mac))
}

// AuditHeadMAC computes a base64url-encoded HMAC-SHA256 over canonical audit anchor bytes
// under the derived audit-head subkey.
func (v *Vault) AuditHeadMAC(canonicalBytes []byte) string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.closed {
		return ""
	}
	return computeMAC(v.auditHeadKey, "audit-head/v1", canonicalBytes)
}

// VerifyAuditHeadMAC performs constant-time verification of an AuditHeadMAC value.
func (v *Vault) VerifyAuditHeadMAC(canonicalBytes []byte, mac string) bool {
	if mac == "" {
		return false
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.closed {
		return false
	}
	expected := computeMAC(v.auditHeadKey, "audit-head/v1", canonicalBytes)
	return hmac.Equal([]byte(expected), []byte(mac))
}

// AuditMAC computes a base64url-encoded HMAC-SHA256 over (purpose, data) under the
// audit subkey: the MACs of audit rows and of GRAI's integrity head.
func (v *Vault) AuditMAC(purpose string, data []byte) string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.closed {
		return ""
	}
	return computeMAC(v.auditHeadKey, purpose, data)
}

// VerifyAuditMAC performs constant-time verification of an AuditMAC value.
func (v *Vault) VerifyAuditMAC(purpose string, data []byte, mac string) bool {
	if mac == "" {
		return false
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.closed {
		return false
	}
	expected := computeMAC(v.auditHeadKey, purpose, data)
	return hmac.Equal([]byte(expected), []byte(mac))
}

func computeMAC(key []byte, purpose string, data []byte) string {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(purpose))
	h.Write([]byte{'\n'})
	h.Write(data)
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

type handleHeader struct {
	Purpose string `json:"p"`
	ConnID  string `json:"c,omitempty"`
	Expiry  int64  `json:"x"`
}

// SealHandle seals payload (up to 8192 bytes) into an authenticated opaque handle
// bound to (purpose, connID) with an expiry capped at MaxHandleTTL (24h).
// Wire format: base64url(headerJSON) + "." + base64url(nonce || ciphertext || tag).
// Because headerJSON starts with '{"', its base64url starts with "eyJ", compatible
// with Masker's gateway handle exemption.
func (v *Vault) SealHandle(purpose, connID string, payload []byte, ttl ...time.Duration) (string, error) {
	if !purposePattern.MatchString(purpose) {
		return "", fmt.Errorf("%w: %q", ErrInvalidPurpose, purpose)
	}
	if len(payload) > MaxHandlePayloadBytes {
		return "", fmt.Errorf("%w: %d bytes", ErrHandlePayloadSize, len(payload))
	}
	life := MaxHandleTTL
	if len(ttl) > 0 && ttl[0] > 0 && ttl[0] < MaxHandleTTL {
		life = ttl[0]
	}

	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.closed {
		return "", ErrClosed
	}

	hdrBytes, err := json.Marshal(handleHeader{
		Purpose: purpose,
		ConnID:  connID,
		Expiry:  v.now().Add(life).Unix(),
	})
	if err != nil {
		return "", err
	}

	aead, err := chacha20poly1305.NewX(v.handleKey)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("vault: handle nonce: %w", err)
	}
	sealed := make([]byte, len(nonce), len(nonce)+len(payload)+aead.Overhead())
	copy(sealed, nonce)
	sealed = aead.Seal(sealed, nonce, payload, hdrBytes)

	return base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// OpenHandle verifies and decrypts a handle sealed by SealHandle, checking
// purpose, connID, and expiration.
func (v *Vault) OpenHandle(purpose, connID, handle string) ([]byte, error) {
	if !purposePattern.MatchString(purpose) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidPurpose, purpose)
	}
	if handle == "" || len(handle) > MaxHandleStringLen {
		return nil, ErrInvalidHandle
	}
	dot := strings.IndexByte(handle, '.')
	if dot <= 0 || dot != strings.LastIndexByte(handle, '.') {
		return nil, ErrInvalidHandle
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(handle[:dot])
	if err != nil {
		return nil, ErrInvalidHandle
	}
	sealed, err := base64.RawURLEncoding.DecodeString(handle[dot+1:])
	if err != nil {
		return nil, ErrInvalidHandle
	}

	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.closed {
		return nil, ErrClosed
	}

	aead, err := chacha20poly1305.NewX(v.handleKey)
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize()+aead.Overhead() {
		return nil, ErrInvalidHandle
	}
	payload, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], hdrBytes)
	if err != nil {
		return nil, ErrInvalidHandle
	}

	var hdr handleHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		ZeroBytes(payload)
		return nil, ErrInvalidHandle
	}
	if hdr.Purpose != purpose || hdr.ConnID != connID || hdr.Expiry < v.now().Unix() {
		ZeroBytes(payload)
		return nil, ErrInvalidHandle
	}
	return payload, nil
}

// SessionECDHPublicKey returns the daemon session's ephemeral P-256 public key.
func (v *Vault) SessionECDHPublicKey() (*ecdh.PublicKey, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.closed || v.ecdhPriv == nil {
		return nil, ErrClosed
	}
	return v.ecdhPriv.PublicKey(), nil
}

// WidgetPublicKeySPKI returns the session ECDH P-256 public key encoded as
// base64url SPKI DER, ready for browser WebCrypto importKey("spki", ...).
func (v *Vault) WidgetPublicKeySPKI() (string, error) {
	pub, err := v.SessionECDHPublicKey()
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(der), nil
}

// WidgetPublicKeyRaw returns the 65-byte uncompressed P-256 point encoded as base64url.
func (v *Vault) WidgetPublicKeyRaw() (string, error) {
	pub, err := v.SessionECDHPublicKey()
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(pub.Bytes()), nil
}

// WidgetPublicKeyJWK returns the daemon session's ephemeral ECDH P-256 public key
// as a WebCrypto-compatible JWK map ({kty:"EC", crv:"P-256", x, y}) with
// 32-byte big-endian base64url-no-padding coordinates, matching ui/screens/transport.js.
// Returns nil if the vault is closed.
func (v *Vault) WidgetPublicKeyJWK() map[string]string {
	pub, err := v.SessionECDHPublicKey()
	if err != nil {
		return nil
	}
	return publicKeyToJWK(pub)
}

func publicKeyToJWK(pub *ecdh.PublicKey) map[string]string {
	raw := pub.Bytes()
	if len(raw) != 65 || raw[0] != 0x04 {
		return nil
	}
	return map[string]string{
		"kty": "EC",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(raw[1:33]),
		"y":   base64.RawURLEncoding.EncodeToString(raw[33:65]),
	}
}

// EncryptWidgetEnvelopeJWK encrypts plaintext into the exact canonical WebCrypto JWK
// wire format emitted by ui/screens/transport.js:
//   - ECDH P-256 ephemeral keypair -> 32-byte shared secret
//   - HKDF-SHA256: salt="grai-widget-secret-v1", info="ticket:<ticketID>:field:<fieldName>" -> 32B AES-256 key
//   - AES-256-GCM: 12-byte random IV, AAD="grai-v1:<ticketID>:<fieldName>", 16-byte tag
func EncryptWidgetEnvelopeJWK(serverJWK map[string]string, ticketID, fieldName string, plaintext []byte) (WidgetEnvelope, error) {
	if ticketID == "" || fieldName == "" {
		return WidgetEnvelope{}, errors.New("vault: ticketID and fieldName are required")
	}
	serverPub, err := parseP256PublicKeyJWK(serverJWK)
	if err != nil {
		return WidgetEnvelope{}, err
	}
	clientPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return WidgetEnvelope{}, err
	}
	shared, err := clientPriv.ECDH(serverPub)
	if err != nil {
		return WidgetEnvelope{}, err
	}
	defer ZeroBytes(shared)

	aesKey, err := deriveHKDF(shared, []byte(WidgetSecretSalt), widgetJWKInfo(ticketID, fieldName), 32)
	if err != nil {
		return WidgetEnvelope{}, err
	}
	defer ZeroBytes(aesKey)

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return WidgetEnvelope{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return WidgetEnvelope{}, err
	}
	iv := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return WidgetEnvelope{}, err
	}
	ct := gcm.Seal(nil, iv, plaintext, widgetJWKAAD(ticketID, fieldName))

	return WidgetEnvelope{
		Alg:    WidgetSecretAlg,
		EPK:    publicKeyToJWK(clientPriv.PublicKey()),
		IV:     base64.RawURLEncoding.EncodeToString(iv),
		CT:     base64.RawURLEncoding.EncodeToString(ct),
		Ticket: ticketID,
		Field:  fieldName,
	}, nil
}

// EncryptWidgetEnvelope encrypts plaintext for serverPubKey using ephemeral ECDH P-256,
// HKDF-SHA256, and AES-256-GCM bound to ticketID as AAD (legacy SEC1 format).
func EncryptWidgetEnvelope(serverPubKey *ecdh.PublicKey, ticketID string, plaintext []byte) (WidgetEnvelope, error) {
	if serverPubKey == nil || ticketID == "" {
		return WidgetEnvelope{}, errors.New("vault: server public key and ticketID required")
	}
	clientPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return WidgetEnvelope{}, err
	}
	shared, err := clientPriv.ECDH(serverPubKey)
	if err != nil {
		return WidgetEnvelope{}, err
	}
	defer ZeroBytes(shared)

	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return WidgetEnvelope{}, err
	}
	aesKey, err := deriveHKDF(shared, salt, widgetEnvelopeInfo(ticketID), 32)
	if err != nil {
		return WidgetEnvelope{}, err
	}
	defer ZeroBytes(aesKey)

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return WidgetEnvelope{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return WidgetEnvelope{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return WidgetEnvelope{}, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, widgetEnvelopeAAD(ticketID))

	return WidgetEnvelope{
		EphemeralPubKey: base64.RawURLEncoding.EncodeToString(clientPriv.PublicKey().Bytes()),
		Salt:            base64.RawURLEncoding.EncodeToString(salt),
		Nonce:           base64.RawURLEncoding.EncodeToString(nonce),
		Ciphertext:      base64.RawURLEncoding.EncodeToString(ct),
	}, nil
}

// DecryptWidgetEnvelope decrypts a WidgetEnvelope encrypted to the daemon's
// ephemeral ECDH P-256 keypair, verifying binding to one-time ticketID (and field
// for canonical WebCrypto JWK envelopes) via HKDF info and GCM AAD.
func (v *Vault) DecryptWidgetEnvelope(ticketID string, env WidgetEnvelope) ([]byte, error) {
	if ticketID == "" {
		return nil, errors.New("vault: ticketID required")
	}
	if len(env.EPK) > 0 || env.Alg != "" || env.IV != "" || env.CT != "" {
		return v.decryptWidgetEnvelopeJWK(ticketID, "", env)
	}
	return v.decryptWidgetEnvelopeLegacy(ticketID, env)
}

// DecryptWidgetFieldEnvelope decrypts a canonical WebCrypto JWK WidgetEnvelope and
// enforces that env.Field strictly equals expectedField.
func (v *Vault) DecryptWidgetFieldEnvelope(ticketID, expectedField string, env WidgetEnvelope) ([]byte, error) {
	if ticketID == "" || expectedField == "" {
		return nil, errors.New("vault: ticketID and expectedField required")
	}
	return v.decryptWidgetEnvelopeJWK(ticketID, expectedField, env)
}

func (v *Vault) decryptWidgetEnvelopeJWK(ticketID, expectedField string, env WidgetEnvelope) ([]byte, error) {
	if env.Alg != WidgetSecretAlg {
		return nil, fmt.Errorf("%w: unsupported envelope algorithm %q", ErrDecryptFailed, env.Alg)
	}
	if env.Ticket != "" && env.Ticket != ticketID {
		return nil, fmt.Errorf("%w: envelope ticket mismatch", ErrDecryptFailed)
	}
	field := env.Field
	if field == "" {
		field = expectedField
	}
	if field == "" || (expectedField != "" && field != expectedField) {
		return nil, fmt.Errorf("%w: envelope field mismatch", ErrDecryptFailed)
	}
	peerPub, err := parseP256PublicKeyJWK(env.EPK)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecryptFailed, err)
	}
	iv, err := decodeFlexB64(env.IV)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid iv", ErrDecryptFailed)
	}
	ct, err := decodeFlexB64(env.CT)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ct", ErrDecryptFailed)
	}

	v.mu.RLock()
	if v.closed || v.ecdhPriv == nil {
		v.mu.RUnlock()
		return nil, ErrClosed
	}
	priv := v.ecdhPriv
	v.mu.RUnlock()

	shared, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	defer ZeroBytes(shared)

	aesKey, err := deriveHKDF(shared, []byte(WidgetSecretSalt), widgetJWKInfo(ticketID, field), 32)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	defer ZeroBytes(aesKey)

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	if len(iv) != gcm.NonceSize() || len(ct) < gcm.Overhead() {
		return nil, ErrDecryptFailed
	}
	plaintext, err := gcm.Open(nil, iv, ct, widgetJWKAAD(ticketID, field))
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plaintext, nil
}

func (v *Vault) decryptWidgetEnvelopeLegacy(ticketID string, env WidgetEnvelope) ([]byte, error) {
	pubBytes, err := decodeFlexB64(env.EphemeralPubKey)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ephemeral public key encoding", ErrDecryptFailed)
	}
	peerPub, err := parseP256PublicKey(pubBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecryptFailed, err)
	}
	var salt []byte
	if env.Salt != "" {
		salt, err = decodeFlexB64(env.Salt)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid salt", ErrDecryptFailed)
		}
	}
	nonce, err := decodeFlexB64(env.Nonce)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid nonce", ErrDecryptFailed)
	}
	ct, err := decodeFlexB64(env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ciphertext", ErrDecryptFailed)
	}

	v.mu.RLock()
	if v.closed || v.ecdhPriv == nil {
		v.mu.RUnlock()
		return nil, ErrClosed
	}
	priv := v.ecdhPriv
	v.mu.RUnlock()

	shared, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	defer ZeroBytes(shared)

	aesKey, err := deriveHKDF(shared, salt, widgetEnvelopeInfo(ticketID), 32)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	defer ZeroBytes(aesKey)

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	if len(nonce) != gcm.NonceSize() || len(ct) < gcm.Overhead() {
		return nil, ErrDecryptFailed
	}
	plaintext, err := gcm.Open(nil, nonce, ct, widgetEnvelopeAAD(ticketID))
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plaintext, nil
}

func widgetJWKInfo(ticketID, field string) string {
	return "ticket:" + ticketID + ":field:" + field
}

func widgetJWKAAD(ticketID, field string) []byte {
	return []byte("grai-v1:" + ticketID + ":" + field)
}

func widgetEnvelopeInfo(ticketID string) string {
	return "grai-widget-envelope-v1:" + ticketID
}

func widgetEnvelopeAAD(ticketID string) []byte {
	return []byte("widget-ticket:" + ticketID)
}

func parseP256PublicKeyJWK(jwk map[string]string) (*ecdh.PublicKey, error) {
	if len(jwk) == 0 {
		return nil, errors.New("missing P-256 JWK")
	}
	if jwk["kty"] != "EC" || jwk["crv"] != "P-256" {
		return nil, errors.New("JWK must have kty=EC and crv=P-256")
	}
	if _, hasPriv := jwk["d"]; hasPriv {
		return nil, errors.New("public JWK must not contain private component d")
	}
	xBytes, err := decodeFlexB64(jwk["x"])
	if err != nil || len(xBytes) != 32 {
		return nil, errors.New("invalid P-256 JWK x coordinate")
	}
	yBytes, err := decodeFlexB64(jwk["y"])
	if err != nil || len(yBytes) != 32 {
		return nil, errors.New("invalid P-256 JWK y coordinate")
	}
	var point [65]byte
	point[0] = 0x04
	copy(point[1:33], xBytes)
	copy(point[33:65], yBytes)
	return ecdh.P256().NewPublicKey(point[:])
}

func parseP256PublicKey(raw []byte) (*ecdh.PublicKey, error) {
	if len(raw) == 65 && raw[0] == 0x04 {
		return ecdh.P256().NewPublicKey(raw)
	}
	parsed, err := x509.ParsePKIXPublicKey(raw)
	if err != nil {
		return nil, errors.New("unsupported P-256 public key format")
	}
	type ecdhConverter interface {
		ECDH() (*ecdh.PublicKey, error)
	}
	if c, ok := parsed.(ecdhConverter); ok {
		pub, err := c.ECDH()
		if err != nil {
			return nil, err
		}
		if pub.Curve() != ecdh.P256() {
			return nil, errors.New("public key is not P-256")
		}
		return pub, nil
	}
	return nil, errors.New("not an ECDSA/ECDH P-256 public key")
}

func decodeFlexB64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if strings.ContainsAny(s, "-_") {
		return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	}
	if strings.Contains(s, "=") {
		return base64.StdEncoding.DecodeString(s)
	}
	return base64.RawStdEncoding.DecodeString(s)
}

func ensureSecureDir(homeDir, vaultDir string) error {
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		return fmt.Errorf("vault: create home dir: %w", err)
	}
	if info, err := os.Lstat(homeDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrSymlink, homeDir)
		}
	}
	info, err := os.Lstat(vaultDir)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(vaultDir, 0o700); err != nil {
			return fmt.Errorf("vault: create vault dir: %w", err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(vaultDir, 0o700); err != nil {
				return fmt.Errorf("vault: chmod vault dir: %w", err)
			}
		} else {
			if err := platform.SetOwnerOnlyACL(vaultDir, true); err != nil {
				return fmt.Errorf("vault: set owner-only ACL on %s: %w", vaultDir, err)
			}
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("vault: stat vault dir: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s", ErrSymlink, vaultDir)
	}
	if !info.IsDir() {
		return fmt.Errorf("vault: %s is not a directory", vaultDir)
	}
	if runtime.GOOS != "windows" {
		if info.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("%w: %s has mode %04o (expected 0700)", ErrBadPermissions, vaultDir, info.Mode().Perm())
		}
		if err := checkUnixOwner(vaultDir, info); err != nil {
			return err
		}
	} else {
		if err := platform.CheckOwnerOnly(vaultDir, true); err != nil {
			if errors.Is(err, platform.ErrSymlink) {
				return fmt.Errorf("%w: %s", ErrSymlink, vaultDir)
			}
			return fmt.Errorf("%w: %v", ErrBadPermissions, err)
		}
	}
	return nil
}

func checkNoSymlinkFile(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("vault: stat %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("%w: %s", ErrSymlink, path)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("vault: %s is not a regular file", path)
	}
	if runtime.GOOS != "windows" {
		if info.Mode().Perm()&0o077 != 0 {
			return false, fmt.Errorf("%w: %s has mode %04o (expected 0600)", ErrBadPermissions, path, info.Mode().Perm())
		}
		if err := checkUnixOwner(path, info); err != nil {
			return false, err
		}
	} else {
		if err := platform.CheckOwnerOnly(path, false); err != nil {
			if errors.Is(err, platform.ErrSymlink) {
				return false, fmt.Errorf("%w: %s", ErrSymlink, path)
			}
			return false, fmt.Errorf("%w: %v", ErrBadPermissions, err)
		}
	}
	return true, nil
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(perm); err != nil {
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		if err := platform.SetOwnerOnlyACL(tmpName, false); err != nil {
			return err
		}
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		if err := platform.SetOwnerOnlyACL(path, false); err != nil {
			return err
		}
	}
	success = true
	return nil
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
