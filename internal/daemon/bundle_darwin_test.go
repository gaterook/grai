package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/version"
)

// Going back replaces the program first and the record second. If it fails in
// between, another program than the checked one is in place.
func TestExtensionChecksAgainWhenGoingBackFails(t *testing.T) {
	in := killed(t, "ok")
	genuine := sha(t, in.Target)
	exe := asExtension(t, func(rec updater.InstallRecord) error {
		if sha(t, rec.Path) != genuine {
			return errors.New("not signed")
		}
		return nil
	})
	marker := filepath.Join(t.TempDir(), "ran")
	if err := os.WriteFile(in.undo.Previous, []byte("#!/bin/sh\ntouch '"+marker+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	undo := *in.undo
	undo.Starts, undo.Installed.SHA256 = 3, sha(t, in.undo.Previous)
	if err := undo.Save(in.Home); err != nil {
		t.Fatal(err)
	}
	record := updater.InstallRecordPath(in.Home)
	const immutable = 2 // UF_IMMUTABLE: nobody can replace the file.
	if err := syscall.Chflags(record, immutable); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Chflags(record, 0) })

	m, err := EnsureDaemon(t.Context(), in.Home, exe)
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("the extension ran a program that it had not checked")
	}
	if sha(t, in.Target) == genuine {
		t.Fatal("the program was not replaced, so this shows nothing")
	}
	if err != nil {
		t.Logf("no daemon: %v", err)
	} else if m.Version != version.Version {
		t.Fatalf("%+v", m)
	}
}
