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
	return retryLocked(ctx, false, func() (os.FileInfo, error) { return root.Lstat(path) },
		func() error { return root.Remove(path) })
}

// The JRE was just probed with java.exe -version. Windows may keep its
// libraries mapped briefly, preventing a rename of the staging directory.
func publishJava(ctx context.Context, stage, dst string) error {
	return retryLocked(ctx, true, func() (os.FileInfo, error) { return os.Lstat(stage) },
		func() error { return os.Rename(stage, dst) })
}

func retryLocked(ctx context.Context, directory bool, stat func() (os.FileInfo, error), apply func() error) error {
	before, err := stat()
	if err != nil {
		return err
	}
	if directory && !before.IsDir() || !directory && !before.Mode().IsRegular() {
		return os.ErrInvalid
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err = apply()
		if (!errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION)) || time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(40 * time.Millisecond):
		}
		current, statErr := stat()
		if statErr != nil || before.Mode().Type() != current.Mode().Type() || !os.SameFile(before, current) {
			return err
		}
	}
}
