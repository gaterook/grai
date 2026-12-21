package vault

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ErrVaultIdentity cannot be waived by accepting a database. The vault must
// establish its own identity before the store gets a key.
var ErrVaultIdentity = errors.New("vault: the keyring does not match the key stored for this GRAI home. Restore the original vault folder")

type openedKey struct {
	master   []byte
	meta     KeyringMeta
	items    ItemProtector
	fallback string
}

func external(name string) bool {
	return name == ProtectionMacOSKeychain || name == ProtectionLinuxSecretService
}

// Derive the key lookup independently of keyring.json. A different vault id,
// file mode or a copied directory cannot select another home's key. Resolve
// aliases such as /var on macOS to the same absolute path.
func homeAccount(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	path, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(path))
	return "home-" + hex.EncodeToString(sum[:]), nil
}

// Keep the historical generation MAC stable for existing databases. This
// additional tag covers every field, including the protection and account.
func identityMAC(meta KeyringMeta, key []byte) (string, error) {
	meta.IdentityMAC = ""
	raw, err := json.Marshal(meta)
	if err != nil {
		return "", err
	}
	return computeMAC(key, "grai/v2/keyring", raw), nil
}

func (k *openedKey) sign() error {
	k.meta.FormatVersion = FormatVersion
	tag, err := identityMAC(k.meta, k.master)
	k.meta.IdentityMAC = tag
	return err
}

func (k *openedKey) verify() error {
	if len(k.master) != MasterKeyBytes {
		return ErrInvalidKey
	}
	if k.meta.FormatVersion == 1 {
		if k.meta.IdentityMAC != "" || k.meta.RecordSalt != "" || k.meta.LegacyService {
			return ErrVaultIdentity
		}
		return nil
	}
	tag, err := identityMAC(k.meta, k.master)
	if err != nil || !hmac.Equal([]byte(k.meta.IdentityMAC), []byte(tag)) {
		return ErrVaultIdentity
	}
	return nil
}

// keyItem is kept in the v2 service. The metadata beside the key is the
// authoritative copy, including during a crash between adding the item and
// publishing keyring.json.
type keyItem struct {
	Meta   KeyringMeta
	Master []byte
}

func loadKeyItem(p ItemProtector, account string) (*openedKey, error) {
	b, err := p.LoadItem(account)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(b)
	var item keyItem
	if len(b) > maxVaultMetaFileBytes || json.Unmarshal(b, &item) != nil || item.Meta.KeyAccount != account ||
		item.Meta.FormatVersion != FormatVersion || item.Meta.KeyProtection != p.Name() ||
		!vaultIDPattern.MatchString(item.Meta.VaultID) || !vaultIDPattern.MatchString(item.Meta.RecordSalt) {
		ZeroBytes(item.Master)
		return nil, ErrVaultIdentity
	}
	k := &openedKey{master: item.Master, meta: item.Meta, items: p}
	if err := k.verify(); err != nil {
		ZeroBytes(k.master)
		return nil, err
	}
	return k, nil
}

const pendingKeyring = "keyring.pending"

func openKey(dir string, hasFile, hasMeta bool, opts OpenOptions, clock func() time.Time, p KeyProtector) (_ *openedKey, err error) {
	path := filepath.Join(dir, "keyring.json")
	file := NewFileKeyProtector(dir)
	k := &openedKey{}
	defer func() {
		if err != nil {
			ZeroBytes(k.master)
		}
	}()
	if !hasMeta {
		if opts.ReadOnly {
			return nil, ErrNoVault
		}
		if hasFile {
			return nil, ErrVaultIdentity
		}
	} else {
		k.meta, err = readKeyringMeta(path)
		if err != nil {
			return nil, err
		}
	}
	protection := k.meta.KeyProtection
	if protection == "" && k.meta.FormatVersion == 1 {
		protection = ProtectionFile
	}
	if hasMeta && protection != ProtectionFile && protection != p.Name() {
		return nil, fmt.Errorf("%w: vault requires %q protection", ErrKeystoreUnavailable, protection)
	}

	// Even if file storage was explicitly requested, check for an existing
	// OS binding before accepting a different keyring or creating a new vault.
	items, _ := p.(ItemProtector)
	disabled := opts.DisableOSKeystore || envDisablesOSKeystore()
	var active *openedKey
	available, reason := p.Available()
	if !available && external(protection) {
		return nil, fmt.Errorf("%w: %s", ErrKeystoreUnavailable, reason)
	}
	if items != nil && external(p.Name()) && available {
		account, err := homeAccount(dir)
		if err != nil {
			return nil, err
		}
		active, err = loadKeyItem(items, account)
		if err != nil && !errors.Is(err, ErrKeystoreNotFound) {
			return nil, err
		}
		if active != nil {
			defer func() { ZeroBytes(active.master) }()
		}
	}

	// Before publication, the pending keyring identifies the item we tried
	// to create. Require it on retries, even for a fresh vault with no old
	// key. A different home item is never evidence of an interrupted move.
	pendingPath := filepath.Join(dir, pendingKeyring)
	pending, err := checkNoSymlinkFile(pendingPath)
	if err != nil {
		return nil, err
	}
	published := external(protection) && k.meta.FormatVersion == FormatVersion
	if !published && active != nil {
		if !pending {
			return nil, ErrVaultIdentity
		}
		want, err := readKeyringMeta(pendingPath)
		if err != nil {
			return nil, err
		}
		if want.IdentityMAC != active.meta.IdentityMAC {
			return nil, ErrVaultIdentity
		}
		check := openedKey{meta: want, master: active.master}
		if err := check.verify(); err != nil {
			return nil, err
		}
		if !hasMeta {
			k.meta = want
			protection = k.meta.KeyProtection
		}
	} else if pending && !published && (items == nil || !available || disabled && !external(protection)) {
		return nil, ErrKeystoreUnavailable
	}

	if external(protection) && k.meta.FormatVersion == FormatVersion {
		if active == nil {
			return nil, ErrKeystoreNotFound
		}
		if !hmac.Equal([]byte(k.meta.IdentityMAC), []byte(active.meta.IdentityMAC)) {
			return nil, ErrVaultIdentity
		}
		k.master, k.items = active.master, items
		active.master = nil
		if err := k.verify(); err != nil {
			return nil, err
		}
		if !hasMeta {
			if err := writeKeyringMeta(path, k.meta); err != nil {
				return nil, err
			}
		}
	} else {
		if err := k.loadOriginal(protection, clock, p, file); err != nil {
			return nil, err
		}
		if active != nil {
			// Resume only an interrupted migration of this very key.
			if k.meta.VaultID != active.meta.VaultID || k.meta.Generation != active.meta.Generation ||
				!hmac.Equal(k.master, active.master) || active.meta.LegacyService != external(protection) {
				return nil, ErrVaultIdentity
			}
			k.meta, k.items = active.meta, items
		}
		if opts.ReadOnly {
			return k, nil
		}
		if err := k.upgrade(dir, !hasMeta, p, disabled, available, reason); err != nil {
			return nil, err
		}
	}
	if opts.ReadOnly {
		return k, nil
	}
	if k.items != nil {
		if pending || !published {
			if err := os.Remove(pendingPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		}
		if err := k.finishMove(dir); err != nil {
			return nil, err
		}
	}
	if hasFile && k.meta.KeyProtection != ProtectionFile {
		stale, err := file.Load(k.meta.VaultID, "")
		if err != nil {
			return nil, err
		}
		defer ZeroBytes(stale)
		if hmac.Equal(k.master, stale) {
			if err := file.Delete(k.meta.VaultID, ""); err != nil {
				return nil, err
			}
		}
	}
	return k, nil
}

func (k *openedKey) loadOriginal(protection string, clock func() time.Time, p KeyProtector, file *FileKeyProtector) error {
	if k.meta.FormatVersion == 0 {
		id, err := randomHex(16)
		if err != nil {
			return err
		}
		k.meta = KeyringMeta{VaultID: id, Generation: 1, Mode: ProtectionFile, KeyProtection: ProtectionFile, CreatedAt: clock().UTC().Truncate(time.Millisecond)}
		k.master = make([]byte, MasterKeyBytes)
		_, err = rand.Read(k.master)
		return err
	}
	if protection == ProtectionFile {
		if k.meta.KeyAccount != "" {
			return ErrVaultIdentity
		}
		p = file
	} else if k.meta.KeyAccount != DefaultKeyAccount(k.meta.VaultID) {
		return ErrVaultIdentity
	}
	var err error
	k.master, err = p.Load(k.meta.VaultID, k.meta.KeyAccount)
	if err != nil {
		return err
	}
	if err := k.verify(); err != nil {
		return err
	}
	k.meta.KeyProtection = protection
	return nil
}

func (k *openedKey) upgrade(dir string, fresh bool, p KeyProtector, disabled, available bool, reason string) error {
	protection := k.meta.KeyProtection
	changed := k.meta.FormatVersion != FormatVersion || k.items != nil
	if k.items == nil && (external(protection) || protection == ProtectionFile && !disabled) {
		switch {
		case !available:
			k.fallback = reason
		case external(p.Name()):
			items, _ := p.(ItemProtector)
			if items == nil {
				return ErrKeystoreUnavailable
			}
			if err := k.moveToService(dir, items, external(protection)); err != nil {
				return err
			}
			changed = true
		case p.Name() == ProtectionWindowsDPAPI:
			account := DefaultKeyAccount(k.meta.VaultID)
			if err := storeAndVerifyKey(p, k.meta.VaultID, account, k.master); err != nil {
				if !isInitialFallbackEligible(err) {
					return err
				}
				k.fallback = err.Error()
			} else {
				k.meta.KeyProtection, k.meta.KeyAccount = p.Name(), account
				changed = true
			}
		}
	} else if k.meta.KeyProtection == ProtectionFile && envDisablesOSKeystore() {
		k.fallback = "disabled via " + KeystoreEnvVar + "=file"
	}
	if fresh && k.meta.KeyProtection == ProtectionFile {
		if err := NewFileKeyProtector(dir).Store(k.meta.VaultID, "", k.master); err != nil {
			return err
		}
	}
	if changed {
		if err := k.sign(); err != nil {
			return err
		}
		if err := writeKeyringMeta(filepath.Join(dir, "keyring.json"), k.meta); err != nil {
			return err
		}
	}
	return nil
}

// Publish an authenticated initial record before the key. A unique record
// salt means a failed attempt never reuses an item from a previous attempt.
// No old material is removed until the new key has been read back and the
// authenticated keyring is durable.
func (k *openedKey) moveToService(dir string, p ItemProtector, legacy bool) error {
	account, err := homeAccount(dir)
	if err != nil {
		return err
	}
	salt, err := randomHex(16)
	if err != nil {
		return err
	}
	k.meta.KeyProtection, k.meta.KeyAccount = p.Name(), account
	k.meta.LegacyService, k.meta.RecordSalt = legacy, salt
	k.items = p
	if err := k.sign(); err != nil {
		return err
	}
	original, err := fileRecord(dir).Load()
	if err != nil && !errors.Is(err, ErrRecordNotFound) {
		return err
	}
	record, err := recordAccount(k.meta, k.master)
	if err != nil {
		return err
	}
	value, err := wrapRecord(k.meta, k.master, original)
	if err != nil {
		return err
	}
	if err := addVerified(p, record, recordLabel, value); err != nil {
		return err
	}
	if err := writeKeyringMeta(filepath.Join(dir, pendingKeyring), k.meta); err != nil {
		return err
	}
	data, err := json.Marshal(keyItem{k.meta, k.master})
	if err != nil {
		return err
	}
	defer ZeroBytes(data)
	return addVerified(p, account, keyLabel, data)
}

func addVerified(p ItemProtector, account, label string, data []byte) error {
	if err := p.AddItem(account, label, data); err != nil {
		return err
	}
	return verifyItem(p, account, data)
}

func verifyItem(p ItemProtector, account string, data []byte) error {
	got, err := p.LoadItem(account)
	if err != nil {
		return err
	}
	defer ZeroBytes(got)
	if !hmac.Equal(got, data) {
		return ErrVaultIdentity
	}
	return nil
}

func (k *openedKey) removeLegacyKey() error {
	if k.meta.LegacyService {
		old := DefaultKeyAccount(k.meta.VaultID)
		key, err := k.items.Load(k.meta.VaultID, old)
		if err == nil {
			defer ZeroBytes(key)
			if !hmac.Equal(k.master, key) {
				return ErrVaultIdentity
			}
			if err := k.items.Delete(k.meta.VaultID, old); err != nil {
				return err
			}
		} else if !errors.Is(err, ErrKeystoreNotFound) {
			return err
		}
	}
	return nil
}

func (k *openedKey) finishMove(dir string) error {
	if err := k.removeLegacyKey(); err != nil {
		return err
	}
	// Only remove the original if the new service still has the same
	// authenticated record. A subsequent file cannot replace the OS copy.
	original, err := fileRecord(dir).Load()
	if err != nil {
		return nil
	}
	account, err := recordAccount(k.meta, k.master)
	if err != nil {
		return err
	}
	data, err := readItemRecord(k.items, k.meta, k.master, account)
	if err != nil || data == nil || !hmac.Equal(original, data) {
		return nil
	}
	if err := os.Remove(filepath.Join(dir, integrityRecordFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
