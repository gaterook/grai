package vault

import (
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// The account is unpredictable before migration. Bind the item itself to
// the signed keyring too, so replacing an item cannot turn it into an update
// target. Only the authenticated null value represents an unsealed vault.
func recordAccount(meta KeyringMeta, master []byte) (string, error) {
	key, err := deriveHKDF(master, []byte(meta.VaultID+":"+meta.RecordSalt), "grai/v1/record-account", 32)
	if err != nil {
		return "", err
	}
	defer ZeroBytes(key)
	return "record-" + hex.EncodeToString(key), nil
}

type recordEnvelope struct {
	Data []byte
	MAC  string
}

func wrapRecord(meta KeyringMeta, master, data []byte) ([]byte, error) {
	if len(data) > MaxRecordBytes {
		return nil, fmt.Errorf("vault: integrity record exceeds %d bytes", MaxRecordBytes)
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	return json.Marshal(recordEnvelope{Data: data, MAC: computeMAC(master, "grai/v2/record/"+meta.IdentityMAC, raw)})
}

var errRecordIdentity = errors.New("vault: the OS integrity record does not match this vault")

func readItemRecord(p ItemProtector, meta KeyringMeta, master []byte, account string) ([]byte, error) {
	item, err := p.LoadItem(account)
	if errors.Is(err, ErrKeystoreNotFound) {
		// A deleted item does not authorize a second first seal.
		return nil, errors.New("vault: the OS integrity record was removed")
	}
	if err != nil {
		return nil, err
	}
	var envelope recordEnvelope
	if len(item) > maxItemBytes || json.Unmarshal(item, &envelope) != nil {
		return nil, errRecordIdentity
	}
	expected, err := wrapRecord(meta, master, envelope.Data)
	if err != nil || !hmac.Equal(item, expected) {
		return nil, errRecordIdentity
	}
	return envelope.Data, nil
}

type itemRecordStore struct{ v *Vault }

func (s *itemRecordStore) Name() string { return s.v.items.Name() }
func (s *itemRecordStore) Where() string {
	if s.Name() == ProtectionMacOSKeychain {
		return "macOS Keychain"
	}
	return "Linux Secret Service"
}

func (s *itemRecordStore) Load() ([]byte, error) {
	v := s.v
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.closed {
		return nil, ErrClosed
	}
	account, err := recordAccount(v.meta, v.masterKey)
	if err != nil {
		return nil, err
	}
	data, err := readItemRecord(v.items, v.meta, v.masterKey, account)
	if err == nil && data == nil {
		return nil, ErrRecordNotFound
	}
	return data, err
}

func (s *itemRecordStore) Store(data []byte) error {
	v := s.v
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.closed {
		return ErrClosed
	}
	if v.readOnly || data == nil {
		return errors.New("vault: cannot write this integrity record")
	}
	account, err := recordAccount(v.meta, v.masterKey)
	if err != nil {
		return err
	}
	item, err := wrapRecord(v.meta, v.masterKey, data)
	if err != nil {
		return err
	}
	if _, err := readItemRecord(v.items, v.meta, v.masterKey, account); err != nil {
		return err
	}
	if err := v.items.UpdateItem(account, item); err != nil {
		return err
	}
	return verifyItem(v.items, account, item)
}
