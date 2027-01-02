package daemon

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/version"
)

// asExtension makes this process a release in Claude Desktop's extension. It
// returns the extension's executable, a stand-in that works.
func asExtension(t *testing.T, check func(updater.InstallRecord) error) string {
	t.Helper()
	commit, real, can := version.Commit, checkInstalled, canCheckInstalled
	version.Commit, canCheckInstalled = "release", true
	checkInstalled = func(_ context.Context, rec updater.InstallRecord) error { return check(rec) }
	t.Cleanup(func() { version.Commit, checkInstalled, canCheckInstalled = commit, real, can })
	root := t.TempDir()
	exe := filepath.Join(root, "server", "grai.exe")
	if err := os.Mkdir(filepath.Dir(exe), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "manifest.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeRelease(t, exe, version.Version, "ok")
	return exe
}

func signed(updater.InstallRecord) error { return nil }

func TestExtensionStartsTheInstalledGRAI(t *testing.T) {
	asRelease(t, "0.8.0")
	refuse := func(updater.InstallRecord) error { return errors.New("not signed") }
	for _, tc := range []struct {
		name, installed string
		check           func(updater.InstallRecord) error
		change          func(home string, exe *string)
		own             bool
	}{
		{name: "the same release", installed: version.Version, check: signed},
		{name: "a newer release", installed: nextVersion, check: signed},
		{name: "an older release that updates itself", installed: olderVersion, check: signed},
		{name: "a release that does not update itself", installed: "0.7.6", check: signed, own: true},
		{name: "a program that GateRook did not sign", installed: nextVersion, check: refuse, own: true},
		{name: "a system without signed programs", installed: nextVersion, own: true,
			check: func(updater.InstallRecord) error { return errors.ErrUnsupported }},
		{name: "no installed GRAI", installed: nextVersion, check: signed, own: true,
			change: func(home string, _ *string) { _ = os.Remove(updater.InstallRecordPath(home)) }},
		{name: "a development build of the extension", installed: nextVersion, check: signed, own: true,
			change: func(string, *string) { version.Commit = "dev" }},
		{name: "not the extension", installed: nextVersion, check: signed, own: true,
			change: func(_ string, exe *string) { *exe = filepath.Join(filepath.Dir(filepath.Dir(*exe)), "grai.exe") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := testHome(t)
			exe := asExtension(t, tc.check)
			installed := filepath.Join(t.TempDir(), "grai.exe")
			writeRelease(t, installed, tc.installed, "ok")
			if _, err := updater.RecordInstallation(home, updater.RecordRequest{Path: installed, Version: tc.installed, Source: updater.SourceInstall}); err != nil {
				t.Fatal(err)
			}
			if tc.change != nil {
				tc.change(home, &exe)
			}
			want := installed
			if tc.own {
				want = exe
			}
			if got := daemonExecutable(t.Context(), home, exe, ""); got != want {
				t.Fatalf("starts %s, want %s", got, want)
			}
		})
	}
}

// After an update the extension's copy may no longer start a daemon of its own.
func TestOldExtensionWorksAfterAnUpdate(t *testing.T) {
	in := killed(t, "ok")
	exe := asExtension(t, signed)
	m, err := EnsureDaemon(t.Context(), in.Home, exe)
	if err != nil || m.Version != nextVersion {
		t.Fatalf("%+v %v", m, err)
	}
	// The newer daemon stays when the extension connects again.
	again, err := EnsureDaemon(t.Context(), in.Home, exe)
	if err != nil || again.Instance != m.Instance {
		t.Fatalf("%+v %v", again, err)
	}
}

const (
	olderVersion   = "0.7.7"
	betweenVersion = "0.7.9"
)

// asRelease gives this process the version v.
func asRelease(t *testing.T, v string) {
	old := version.Version
	version.Version = v
	t.Cleanup(func() { version.Version = old })
}

// installOlder puts a GRAI that is older than the extension in place.
func installOlder(t *testing.T, home, mode string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "grai.exe")
	writeRelease(t, path, olderVersion, mode)
	if _, err := updater.RecordInstallation(home, updater.RecordRequest{Path: path, Version: olderVersion, Source: updater.SourceInstall}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := Stop(context.Background(), home, false); err != nil {
			t.Error(err)
		}
	})
	return path
}

// The installed GRAI updates itself only while its own daemon runs, so a newer
// extension starts that one and leaves it alone.
func TestNewerExtensionKeepsTheInstalledGRAI(t *testing.T) {
	asRelease(t, "0.8.0")
	home := testHome(t)
	installOlder(t, home, "ok")
	exe := asExtension(t, signed)
	first, err := EnsureDaemon(t.Context(), home, exe)
	if err != nil || first.Version != olderVersion {
		t.Fatalf("%+v %v", first, err)
	}
	if again, err := EnsureDaemon(t.Context(), home, exe); err != nil || again.Instance != first.Instance {
		t.Fatalf("replaced it: %+v %v", again, err)
	}
	// A newer terminal or plugin still brings its own version.
	if !outdated(home, filepath.Join(t.TempDir(), "grai"), first) {
		t.Fatal("any program accepts the older daemon")
	}
	// So does the extension where the daemon is not the installed one.
	other := first
	other.Version = "0.7.6"
	if !outdated(home, exe, other) {
		t.Fatal("the extension accepts any older daemon")
	}
	canCheckInstalled = false
	if !outdated(home, exe, first) {
		t.Fatal("the extension leaves the work to a program that it cannot check")
	}
}

// Another copy of GRAI runs a daemon between the two versions. If the extension
// stopped that one for the older installed GRAI, the two would take turns forever.
func TestExtensionNeverGoesBelowTheDaemonItStops(t *testing.T) {
	asRelease(t, "0.8.0")
	home := testHome(t)
	installOlder(t, home, "ok")
	other := filepath.Join(t.TempDir(), "grai.exe")
	writeRelease(t, other, betweenVersion, "ok")
	if m, err := spawnDaemon(t.Context(), home, other, betweenVersion); err != nil || m.Version != betweenVersion {
		t.Fatalf("%+v %v", m, err)
	}
	exe := asExtension(t, signed)
	m, err := EnsureDaemon(t.Context(), home, exe)
	if err != nil || m.Version != version.Version {
		t.Fatalf("%+v %v", m, err)
	}
}

// The extension's own copy is not tried twice, and nobody blames the installed one.
func TestExtensionTriesItsOwnCopyOnce(t *testing.T) {
	asRelease(t, "0.8.0")
	home := testHome(t)
	installOlder(t, home, "ok")
	exe := asExtension(t, func(updater.InstallRecord) error { return errors.New("not signed") })
	writeRelease(t, exe, version.Version, "exit")
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	if _, err := EnsureDaemon(t.Context(), home, exe); err == nil {
		t.Fatal("started")
	}
	if strings.Contains(out.String(), "does not start") {
		t.Fatal(out.String())
	}
}

func TestNewerExtensionHelpsItselfWhenTheInstalledGRAIDoesNotStart(t *testing.T) {
	asRelease(t, "0.8.0")
	home := testHome(t)
	installOlder(t, home, "exit")
	exe := asExtension(t, signed)
	m, err := EnsureDaemon(t.Context(), home, exe)
	if err != nil || m.Version != version.Version {
		t.Fatalf("%+v %v", m, err)
	}
	if again, err := EnsureDaemon(t.Context(), home, exe); err != nil || again.Instance != m.Instance {
		t.Fatalf("replaced it: %+v %v", again, err)
	}
}

// The way back puts another program in place, which needs a check of its own.
func TestExtensionChecksWhatItGoesBackTo(t *testing.T) {
	for _, trusted := range []bool{true, false} {
		in := killed(t, "exit")
		var checked []string
		exe := asExtension(t, func(rec updater.InstallRecord) error {
			checked = append(checked, rec.Version)
			if rec.Version != nextVersion && !trusted {
				return errors.New("not signed")
			}
			return nil
		})
		m, err := EnsureDaemon(t.Context(), in.Home, exe)
		if err != nil || m.Version != version.Version {
			t.Fatalf("%+v %v", m, err)
		}
		if len(checked) != 2 || checked[0] != nextVersion || checked[1] != version.Version {
			t.Fatalf("checked %v", checked)
		}
		in.inPlace(version.Version, false)
		want := in.Target
		if !trusted {
			want = exe
		}
		if got, _, _, err := platform.ProcessCommand(m.PID); err != nil || !sameFile(got, want) {
			t.Fatalf("trusted %t: runs %s, want %s: %v", trusted, got, want, err)
		}
	}
}
