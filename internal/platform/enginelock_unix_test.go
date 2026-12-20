//go:build unix

package platform

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestEngineLockRefusesALink(t *testing.T) {
	home := shortTempDir(t)
	if err := EnsureOwnerDir(RunDir(home)); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(home, "elsewhere")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{EngineLockPath(home), LockPath(home)} {
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	if lock, err := AcquireEngineLock(t.Context(), home, EngineLockOptions{Role: "daemon"}); !errors.Is(err, ErrSymlink) {
		if err == nil {
			_ = lock.Close()
		}
		t.Fatalf("AcquireEngineLock through a link: err = %v, want ErrSymlink", err)
	}
	if _, _, err := EngineLockHolder(home); !errors.Is(err, ErrSymlink) {
		t.Fatalf("EngineLockHolder through a link: err = %v, want ErrSymlink", err)
	}
	if lock, err := AcquireStartLockContext(t.Context(), home); !errors.Is(err, ErrSymlink) {
		if err == nil {
			_ = lock.Close()
		}
		t.Fatalf("AcquireStartLockContext through a link: err = %v, want ErrSymlink", err)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "keep" {
		t.Fatalf("the link target changed: %q %v", got, err)
	}
}

// A FIFO at the lock path is refused at once instead of blocking the open.
func TestEngineLockRefusesAFIFO(t *testing.T) {
	home := shortTempDir(t)
	if err := EnsureOwnerDir(RunDir(home)); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(EngineLockPath(home), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	// One open at a time: a second open of the FIFO would unblock the first.
	for name, open := range map[string]func() error{
		"EngineLockHolder": func() error {
			_, _, err := EngineLockHolder(home)
			return err
		},
		"AcquireEngineLock": func() error {
			lock, err := AcquireEngineLock(t.Context(), home, EngineLockOptions{})
			if err == nil {
				_ = lock.Close()
			}
			return err
		},
	} {
		done := make(chan error, 1)
		go func() { done <- open() }()
		select {
		case err := <-done:
			if !errors.Is(err, ErrNotRegularFile) {
				t.Fatalf("%s: err = %v, want ErrNotRegularFile", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s blocked on a FIFO", name)
		}
	}
}
