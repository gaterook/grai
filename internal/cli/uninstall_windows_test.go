//go:build windows

package cli

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExecutableRemovalRollback(t *testing.T) {
	for _, reinstall := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "grai.exe")
		if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
			t.Fatal(err)
		}
		startErr := errors.New("cannot start cleanup")
		var staged string
		err := stageExecutableRemoval(path, func(tmp string) error {
			staged = tmp
			if reinstall {
				if err := os.WriteFile(path, []byte("new"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			return startErr
		})
		if !errors.Is(err, startErr) {
			t.Fatalf("expected launch failure, got %v", err)
		}
		if reinstall {
			if data, err := os.ReadFile(path); err != nil || string(data) != "new" {
				t.Fatalf("new executable lost: %q, %v", data, err)
			}
			path = staged
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != "original" {
			t.Fatalf("original executable lost: %q, %v", data, err)
		}
	}
}

func TestWindowsSelfRemoval(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if copyPath := os.Getenv("GRAI_TEST_UNINSTALL_COPY"); copyPath != "" {
		if !strings.EqualFold(self, copyPath) || filepath.Base(self) != "grai.exe" {
			t.Fatalf("unexpected child executable %q", self)
		}
		if err := removeExecutable(self); err != nil {
			t.Fatal(err)
		}
		// Simulate an immediate reinstall while the original image is mapped.
		if err := os.WriteFile(self, []byte("new"), 0600); err != nil {
			t.Fatal(err)
		}
		return
	}

	dir := filepath.Join(t.TempDir(), "owner's [test] & $(1+1)")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "grai.exe")
	image, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, image, 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path, "-test.run=^TestWindowsSelfRemoval$")
	cmd.Env = append(os.Environ(), "GRAI_TEST_UNINSTALL_COPY="+path)
	cmd.WaitDelay = 20 * time.Second
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("helper: %v: %s", err, out)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) == 1 && entries[0].Name() == "grai.exe" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("unexpected files after cleanup: %v", entries)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "new" {
		t.Fatalf("new executable lost: %q, %v", data, err)
	}
}
