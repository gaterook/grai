//go:build windows

package vault

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/gaterook/grai/internal/platform"
)

const maxVaultMetaFileBytes = 64 * 1024

// readFileNoFollow verifies path is a regular non-reparse file with an owner-only NTFS DACL
// and reads its contents (capped at maxBytes).
func readFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	if err := platform.CheckOwnerOnly(path, false); err != nil {
		if errors.Is(err, platform.ErrSymlink) {
			return nil, fmt.Errorf("%w: %s", ErrSymlink, path)
		}
		if errors.Is(err, platform.ErrBadPermissions) || errors.Is(err, platform.ErrWrongOwner) {
			return nil, fmt.Errorf("%w: %v", ErrBadPermissions, err)
		}
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("vault: stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("vault: %s is not a regular file", path)
	}
	limit := maxBytes
	if limit <= 0 {
		limit = maxVaultMetaFileBytes
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("vault: %s exceeds maximum size (%d bytes)", path, limit)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		ZeroBytes(data)
		return nil, fmt.Errorf("vault: %s exceeds maximum size (%d bytes)", path, limit)
	}
	return data, nil
}

func checkUnixOwner(_ string, _ os.FileInfo) error {
	return nil
}

// secureRemoveFile overwrites a regular non-reparse file with zeros, syncs it, and removes it.
func secureRemoveFile(path string) error {
	if err := platform.CheckOwnerOnly(path, false); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if errors.Is(err, platform.ErrSymlink) {
			return fmt.Errorf("%w: %s", ErrSymlink, path)
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info, serr := f.Stat(); serr == nil && info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= 1024*1024 {
		zeros := make([]byte, info.Size())
		_, _ = f.WriteAt(zeros, 0)
		_ = f.Sync()
	}
	_ = f.Close()
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
