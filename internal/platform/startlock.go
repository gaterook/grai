package platform

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// AcquireStartLock acquires the exclusive daemon start lock
// (<home>/run/daemon.lock), waiting for as long as another process holds it.
func AcquireStartLock(home string) (io.Closer, error) {
	return AcquireStartLockContext(context.Background(), home)
}

// AcquireStartLockContext acquires the daemon start lock and stops waiting
// when ctx ends; the error then wraps ctx.Err(). The lock is polled rather
// than taken with a blocking call, so a caller's deadline always applies.
func AcquireStartLockContext(ctx context.Context, home string) (io.Closer, error) {
	return acquireFileLock(ctx, home, LockPath(home))
}

// AcquireBindLock acquires the exclusive daemon bind lock
// (<home>/run/daemon-bind.lock), waiting for as long as another process holds it.
func AcquireBindLock(home string) (io.Closer, error) {
	return acquireFileLock(context.Background(), home, BindLockPath(home))
}

// UpdateLockPath returns the lock that one update at a time holds
// (<home>/run/update.lock).
func UpdateLockPath(home string) string { return filepath.Join(RunDir(home), "update.lock") }

// AcquireUpdateLock waits until no other process installs an update.
func AcquireUpdateLock(ctx context.Context, home string) (io.Closer, error) {
	return acquireFileLock(ctx, home, UpdateLockPath(home))
}

// ErrLockBusy means that another process holds the lock.
var ErrLockBusy = errLockBusy

// TryUpdateLock takes the update lock and fails with ErrLockBusy when it is
// held.
func TryUpdateLock(home string) (io.Closer, error) {
	return tryFileLock(home, UpdateLockPath(home))
}

func tryFileLock(home, lockPath string) (io.Closer, error) {
	if err := EnsureOwnerDir(RunDir(home)); err != nil {
		return nil, err
	}
	f, err := openLockFile(lockPath, true)
	if err != nil {
		return nil, fmt.Errorf("platform: open lock file %s: %w", lockPath, err)
	}
	ok, err := tryLockStart(f)
	if err == nil && !ok {
		err = ErrLockBusy
	}
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("platform: lock %s: %w", lockPath, err)
	}
	return &fileLock{f: f}, nil
}

// fileLock is a held start, bind or update lock.
type fileLock struct {
	mu sync.Mutex
	f  *os.File
}

func (l *fileLock) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	f := l.f
	l.f = nil
	_ = unlockStart(f)
	return f.Close()
}

func acquireFileLock(ctx context.Context, home, lockPath string) (io.Closer, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := EnsureOwnerDir(RunDir(home)); err != nil {
		return nil, err
	}
	f, err := openLockFile(lockPath, true)
	if err != nil {
		return nil, fmt.Errorf("platform: open lock file %s: %w", lockPath, err)
	}
	if err := pollLock(ctx, waitForever, func() (bool, error) { return tryLockStart(f) }, nil); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("platform: lock %s: %w", lockPath, err)
	}
	return &fileLock{f: f}, nil
}
