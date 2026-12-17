//go:build unix

package vault

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

const maxVaultMetaFileBytes = 64 * 1024

// readFileNoFollow opens path with O_NOFOLLOW, verifies it is a regular owner-only file
// owned by the current effective UID, and reads its bytes (capped at maxBytes).
func readFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: %s", ErrSymlink, path)
		}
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
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: %s has mode %04o (expected 0600)", ErrBadPermissions, path, info.Mode().Perm())
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if int(st.Uid) != os.Geteuid() {
			return nil, fmt.Errorf("%w: %s owned by uid %d (current euid %d)", ErrBadPermissions, path, st.Uid, os.Geteuid())
		}
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return nil, fmt.Errorf("vault: %s exceeds maximum size (%d bytes)", path, maxBytes)
	}

	limit := maxBytes
	if limit <= 0 {
		limit = maxVaultMetaFileBytes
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

func checkUnixOwner(path string, info os.FileInfo) error {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if int(st.Uid) != os.Geteuid() {
			return fmt.Errorf("%w: %s owned by uid %d (current euid %d)", ErrBadPermissions, path, st.Uid, os.Geteuid())
		}
	}
	return nil
}

// secureRemoveFile overwrites a regular non-symlink file with zeros, fsyncs it, and removes it.
func secureRemoveFile(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("%w: %s", ErrSymlink, path)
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
