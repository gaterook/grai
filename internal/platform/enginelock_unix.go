//go:build unix

package platform

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// openLockFile opens a lock file owned by this user without following a link.
// With create it opens for writing and creates a missing file (0600);
// otherwise it opens an existing file for reading, and a missing file keeps
// matching os.ErrNotExist. O_NONBLOCK keeps a FIFO planted at the path from
// blocking the open; it changes nothing for the regular file that is required.
func openLockFile(path string, create bool) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", ErrSymlink, path)
	}
	flags := os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if create {
		flags = os.O_RDWR | os.O_CREATE | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK) {
			return nil, fmt.Errorf("%w: %s", ErrSymlink, path)
		}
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
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %s owned by uid %d", ErrWrongOwner, path, st.Uid)
	}
	return f, nil
}

// tryFlock takes an exclusive flock on f without blocking. flock locks belong
// to the open file, so two opens in one process exclude each other too, and
// the kernel releases the lock when the last descriptor of that open closes.
func tryFlock(f *os.File) (bool, error) {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		switch {
		case err == nil:
			return true, nil
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.EWOULDBLOCK):
			return false, nil
		default:
			return false, err
		}
	}
}

func tryLockEngine(f *os.File) (bool, error) { return tryFlock(f) }

func unlockEngine(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }

func tryLockStart(f *os.File) (bool, error) { return tryFlock(f) }

func unlockStart(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }
