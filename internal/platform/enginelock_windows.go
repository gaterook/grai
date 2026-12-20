//go:build windows

package platform

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// engineLockOffsetHigh places the engine lock on the byte at offset 2^32.
// Windows byte-range locks also block reads of the locked range, and the
// holder record at offset 0 must stay readable while the lock is held.
const engineLockOffsetHigh = 1

// openLockFile opens a lock file that is not a link or other reparse point.
// With create it opens for writing and creates a missing file; otherwise it
// opens an existing file for reading, and a missing file keeps matching
// os.ErrNotExist. Go opens handles that child processes do not inherit.
func openLockFile(path string, create bool) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil && isReparseOrSymlink(path, info) {
		return nil, fmt.Errorf("%w: %s", ErrSymlink, path)
	}
	flags := os.O_RDONLY
	if create {
		flags = os.O_RDWR | os.O_CREATE
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %s", ErrNotRegularFile, path)
	}
	return f, nil
}

// tryLockRange takes an exclusive lock on one byte of f at the given offset
// without blocking.
func tryLockRange(f *os.File, offsetHigh uint32) (bool, error) {
	ol := windows.Overlapped{OffsetHigh: offsetHigh}
	err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ol)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, windows.ERROR_LOCK_VIOLATION), errors.Is(err, windows.ERROR_IO_PENDING):
		return false, nil
	default:
		return false, err
	}
}

func unlockRange(f *os.File, offsetHigh uint32) error {
	ol := windows.Overlapped{OffsetHigh: offsetHigh}
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &ol)
}

func tryLockEngine(f *os.File) (bool, error) { return tryLockRange(f, engineLockOffsetHigh) }

func unlockEngine(f *os.File) error { return unlockRange(f, engineLockOffsetHigh) }

// The start and bind locks keep the byte at offset 0 that earlier GRAI
// releases lock, so old and new clients still exclude each other.
func tryLockStart(f *os.File) (bool, error) { return tryLockRange(f, 0) }

func unlockStart(f *os.File) error { return unlockRange(f, 0) }
