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

const integrityRecordFile = "integrity-record.json"

// IntegrityRecord returns the store of GRAI's integrity record: the owner-only
// file <home>/vault/integrity-record.json, written atomically and read without
// following links.
func (v *Vault) IntegrityRecord() RecordStore {
	return fileRecordStore{path: filepath.Join(v.dir, integrityRecordFile)}
}

type fileRecordStore struct{ path string }

func (f fileRecordStore) Name() string  { return ProtectionFile }
func (f fileRecordStore) Where() string { return "vault/" + integrityRecordFile }

func (f fileRecordStore) Load() ([]byte, error) {
	if _, err := os.Lstat(f.path); errors.Is(err, os.ErrNotExist) {
		return nil, ErrRecordNotFound
	}
	b, err := readFileNoFollow(f.path, MaxRecordBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrRecordNotFound
	}
	return b, err
}

func (f fileRecordStore) Store(data []byte) error {
	if len(data) > MaxRecordBytes {
		return fmt.Errorf("vault: integrity record of %d bytes exceeds %d", len(data), MaxRecordBytes)
	}
	return atomicWriteFile(f.path, data, 0o600)
}
