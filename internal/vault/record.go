package vault

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// RecordStore keeps GRAI's integrity record outside grai.db: a copy of GRAI's
// integrity head, so that a grai.db restored from an older copy, or replaced,
// is noticed when GRAI starts.
type RecordStore interface {
	// Name is the backend, for status lines: "file".
	Name() string
	// Where names the place for messages, for example "vault/integrity-record.json".
	Where() string
	// Load returns the record, or ErrRecordNotFound when there is none.
	Load() ([]byte, error)
	// Store replaces the record.
	Store(data []byte) error
}

// ErrRecordNotFound is returned by RecordStore.Load when there is no record.
var ErrRecordNotFound = errors.New("vault: integrity record not found")

// MaxRecordBytes caps the size of an integrity record.
const MaxRecordBytes = 64 * 1024

// MaxRegistryBytes caps the size of the recorded registry of protected rows.
const MaxRegistryBytes = 32 << 20

const (
	integrityRecordFile   = "integrity-record.json"
	integrityRegistryFile = "integrity-registry.json"
)

// IntegrityRecord returns the store of GRAI's integrity record: the owner-only
// file <home>/vault/integrity-record.json, written atomically and read without
// following links.
func (v *Vault) IntegrityRecord() RecordStore {
	return fileRecordStore{path: filepath.Join(v.dir, integrityRecordFile), name: integrityRecordFile, limit: MaxRecordBytes}
}

// IntegrityRegistry returns the store of the recorded registry: the list of
// protected rows GRAI wrote, whose digest the integrity record holds. It is the
// owner-only file <home>/vault/integrity-registry.json. With it GRAI can tell
// which rows a grai.db restored from an older copy changed.
func (v *Vault) IntegrityRegistry() RecordStore {
	return fileRecordStore{path: filepath.Join(v.dir, integrityRegistryFile), name: integrityRegistryFile, limit: MaxRegistryBytes}
}

type fileRecordStore struct {
	path, name string
	limit      int64
}

func (f fileRecordStore) Name() string  { return ProtectionFile }
func (f fileRecordStore) Where() string { return "vault/" + f.name }

func (f fileRecordStore) Load() ([]byte, error) {
	if _, err := os.Lstat(f.path); errors.Is(err, os.ErrNotExist) {
		return nil, ErrRecordNotFound
	}
	b, err := readFileNoFollow(f.path, f.limit)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrRecordNotFound
	}
	return b, err
}

func (f fileRecordStore) Store(data []byte) error {
	if int64(len(data)) > f.limit {
		return fmt.Errorf("vault: %s of %d bytes exceeds %d", f.name, len(data), f.limit)
	}
	return atomicWriteFile(f.path, data, 0o600)
}
