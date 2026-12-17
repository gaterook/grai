package vault

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// FileKeyProtector stores the 32-byte master key in <vaultDir>/master.key with
// owner-only permissions (0600 + O_NOFOLLOW + UID check on Unix, owner-only NTFS DACL on Windows).
type FileKeyProtector struct {
	vaultDir string
}

// NewFileKeyProtector returns a hardened file-backed KeyProtector for vaultDir.
func NewFileKeyProtector(vaultDir string) *FileKeyProtector {
	return &FileKeyProtector{vaultDir: vaultDir}
}

func (p *FileKeyProtector) keyPath() string {
	return filepath.Join(p.vaultDir, "master.key")
}

func (p *FileKeyProtector) Name() string {
	return ProtectionFile
}

func (p *FileKeyProtector) Available() (bool, string) {
	return true, "owner-only local file"
}

func (p *FileKeyProtector) Store(_, _ string, key []byte) error {
	if len(key) != MasterKeyBytes {
		return fmt.Errorf("%w: got %d bytes, want %d", ErrInvalidKey, len(key), MasterKeyBytes)
	}
	return atomicWriteFile(p.keyPath(), key, 0o600)
}

func (p *FileKeyProtector) Load(_, _ string) ([]byte, error) {
	data, err := readFileNoFollow(p.keyPath(), MasterKeyBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrKeystoreNotFound, p.keyPath())
		}
		return nil, fmt.Errorf("vault: read master.key: %w", err)
	}
	if len(data) != MasterKeyBytes {
		ZeroBytes(data)
		return nil, fmt.Errorf("%w: got %d bytes, want %d", ErrInvalidKey, len(data), MasterKeyBytes)
	}
	return data, nil
}

func (p *FileKeyProtector) Delete(_, _ string) error {
	return secureRemoveFile(p.keyPath())
}
