package packages

import (
	"context"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// Windows can keep a worker's image mapped briefly after the daemon has
// released its lock. Retry only the same regular file while cleanup owns the
// package lock. A replacement belongs to someone else.
func removeWorker(ctx context.Context, root *os.Root, path string) error {
	before, err := root.Lstat(path)
	if err != nil {
		return err
	}
	if !before.Mode().IsRegular() {
		return os.ErrInvalid
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		err = root.Remove(path)
		if (!errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION)) || time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(40 * time.Millisecond):
		}
		current, statErr := root.Lstat(path)
		if statErr != nil || !current.Mode().IsRegular() || !os.SameFile(before, current) {
			return err
		}
	}
}
