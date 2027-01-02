package autoupdate

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/updater"
)

// installed is a computer with GRAI 1.0.0 as an installer leaves it.
type installed struct {
	home, exe string
	self      updater.Build
}

func install(t *testing.T) installed {
	t.Helper()
	user := t.TempDir()
	for _, name := range []string{"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME"} {
		t.Setenv(name, user)
	}
	for _, name := range []string{"GRAI_NO_AUTO_UPDATE", "GRAI_UPDATE_URL", "GRAI_REPO", "GRAI_BASE_URL", "GRAI_JAVA_BASE_URL"} {
		t.Setenv(name, "")
	}
	in := installed{home: filepath.Join(user, ".grai"), exe: filepath.Join(user, "bin", "grai")}
	write(t, in.exe, "GRAI 1.0.0", 0o755)
	in.self = updater.Build{Version: "1.0.0", Commit: "abc1234", Path: in.exe}
	in.record(t, updater.SourceInstall)
	return in
}

func write(t *testing.T, path, text string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
}

func (in installed) record(t *testing.T, source string) {
	t.Helper()
	if _, err := updater.RecordInstallation(in.home, updater.RecordRequest{Path: in.exe, Version: in.self.Version, Source: source, Lower: true}); err != nil {
		t.Fatal(err)
	}
}

func extension(t *testing.T, v string) {
	t.Helper()
	dir := platform.ClientPaths().ClaudeDesktopExtensionsDir
	if dir == "" {
		t.Skip("no Claude Desktop on this system")
	}
	if !strings.HasPrefix(dir, os.Getenv("HOME")) && !strings.HasPrefix(dir, os.Getenv("APPDATA")) {
		t.Fatalf("not isolated: %s", dir)
	}
	write(t, filepath.Join(dir, "local.mcpb.gaterook.grai", "manifest.json"), `{"version":"`+v+`"}`, 0o644)
}

func TestInstalledReleaseMayUpdate(t *testing.T) {
	in := install(t)
	for _, source := range []string{updater.SourceInstall, updater.SourceUpdate} {
		in.record(t, source)
		if err := Check(in.home, in.self, "1.1.0"); err != nil {
			t.Fatalf("%s: %v", source, err)
		}
	}
	// What the installer saves for the official release.
	official := packages.Sources{BaseURL: "https://github.com/gaterook/grai/releases/download/v1.0.0"}
	if err := official.Save(in.home, "1.0.0"); err != nil {
		t.Fatal(err)
	}
	if err := Check(in.home, in.self, ""); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Dir(in.exe))
	if err != nil || len(entries) != 1 {
		t.Fatalf("the check left files: %v %v", entries, err)
	}
}

func TestNeverUpdates(t *testing.T) {
	for _, tc := range []struct {
		name string
		do   func(t *testing.T, in *installed)
		want string
	}{
		{"turned off by the environment", func(t *testing.T, _ *installed) { t.Setenv("GRAI_NO_AUTO_UPDATE", "1") }, "GRAI_NO_AUTO_UPDATE is set"},
		{"unversioned build", func(_ *testing.T, in *installed) { in.self.Commit = "dev" }, "development build"},
		{"build ahead of a tag", func(_ *testing.T, in *installed) { in.self.Version = "1.0.0+3.gabc1234" }, "development build"},
		{"build with a test key", func(_ *testing.T, in *installed) { in.self.TestKey = true }, "development build"},
		{"custom feed", func(t *testing.T, _ *installed) { t.Setenv("GRAI_UPDATE_URL", "https://mirror.example/m.json") }, "GRAI_UPDATE_URL is set"},
		{"custom repository", func(t *testing.T, _ *installed) { t.Setenv("GRAI_REPO", "gaterook/grai") }, "GRAI_REPO is set"},
		{"custom mirror", func(t *testing.T, _ *installed) { t.Setenv("GRAI_BASE_URL", "https://mirror.example") }, "GRAI_BASE_URL is set"},
		{"installed from a mirror", func(t *testing.T, in *installed) {
			if err := (packages.Sources{BaseURL: "https://mirror.example/grai"}).Save(in.home, "1.0.0"); err != nil {
				t.Fatal(err)
			}
		}, "from another source"},
		{"no record", func(t *testing.T, in *installed) { _ = os.Remove(updater.InstallRecordPath(in.home)) }, "does not know which GRAI is installed"},
		{"broken record", func(t *testing.T, in *installed) { write(t, updater.InstallRecordPath(in.home), "{", 0o600) }, "does not know which GRAI is installed"},
		{"another executable", func(t *testing.T, in *installed) {
			in.self.Path = filepath.Join(t.TempDir(), "grai")
			write(t, in.self.Path, "GRAI 1.0.0", 0o755)
		}, "is the installed one"},
		{"a bundle", func(t *testing.T, in *installed) {
			root := t.TempDir()
			write(t, filepath.Join(root, "manifest.json"), "{}", 0o644)
			in.self.Path = filepath.Join(root, "server", "grai")
			write(t, in.self.Path, "GRAI 1.0.0", 0o755)
		}, "part of Claude Desktop's extension"},
		{"a bundle newer than the installed GRAI", func(t *testing.T, in *installed) {
			root := t.TempDir()
			write(t, filepath.Join(root, "manifest.json"), "{}", 0o644)
			in.self = updater.Build{Version: "1.0.1", Commit: "abc1234", Path: filepath.Join(root, "server", "grai")}
			write(t, in.self.Path, "GRAI 1.0.1", 0o755)
		}, "newer than the installed GRAI 1.0.0. Run grai update --apply"},
		{"a recorded bundle", func(t *testing.T, in *installed) {
			root := t.TempDir()
			write(t, filepath.Join(root, "manifest.json"), "{}", 0o644)
			in.exe = filepath.Join(root, "server", "grai")
			write(t, in.exe, "GRAI 1.0.0", 0o755)
			in.self.Path = in.exe
			in.record(t, updater.SourceInstall)
		}, "part of Claude Desktop's extension"},
		{"already replaced", func(_ *testing.T, in *installed) { in.self.Version = "0.9.0" }, "GRAI 1.0.0 is installed and starts the next time"},
		{"went back on purpose", func(t *testing.T, in *installed) { in.record(t, updater.SourceDowngrade) }, "You went back to 1.0.0"},
		{"a link", func(t *testing.T, in *installed) {
			real := filepath.Join(t.TempDir(), "grai")
			if err := os.Rename(in.exe, real); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, in.exe); err != nil {
				t.Skip(err)
			}
		}, "is not a regular file"},
		{"a folder of somebody else", func(t *testing.T, in *installed) {
			if runtime.GOOS == "windows" || os.Geteuid() == 0 {
				t.Skip("permissions")
			}
			if err := os.Chmod(filepath.Dir(in.exe), 0o555); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(filepath.Dir(in.exe), 0o755) })
		}, "you cannot write to"},
		{"Claude Desktop would need the old one", func(t *testing.T, in *installed) {
			in.self.Version = "0.7.6"
			in.record(t, updater.SourceInstall)
			extension(t, "0.7.6")
		}, "only you can update"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := install(t)
			tc.do(t, &in)
			err := Check(in.home, in.self, "1.1.0")
			var off *Off
			if !errors.As(err, &off) || !strings.Contains(off.Reason, tc.want) || !strings.HasSuffix(off.Reason, ".") {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if strings.HasPrefix(tc.name, "Claude") {
				if err := Check(in.home, in.self, ""); err == nil {
					t.Fatal("the reason is missing while no release is known")
				}
			}
		})
	}
}

// An extension that cannot start GRAI already, or that is new enough, loses
// nothing through an update.
func TestExtensionThatDoesNotMatter(t *testing.T) {
	for _, v := range []string{"0.9.0", "1.1.0", "2.0.0", "nonsense"} {
		in := install(t)
		extension(t, v)
		if err := Check(in.home, in.self, "1.1.0"); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}
}

// From 0.7.7 on the extension starts the installed GRAI, where it can check it.
func TestExtensionThatStartsTheInstalledGRAI(t *testing.T) {
	for _, v := range []string{"0.7.7", "1.0.0"} {
		in := install(t)
		in.self.Version = v
		in.record(t, updater.SourceInstall)
		extension(t, v)
		for _, next := range []string{"", "1.1.0"} {
			if err := Check(in.home, in.self, next); (err == nil) != (runtime.GOOS == "darwin") {
				t.Errorf("%s to %q: %v", v, next, err)
			}
		}
	}
}

func TestStateSurvivesAndIsSanitized(t *testing.T) {
	home := t.TempDir()
	if st, err := Load(home); err != nil || st.Outcome != "" {
		t.Fatalf("%+v %v", st, err)
	}
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.Local)
	st := State{}.Begin("1.0.0", "1.1.0", now)
	st = st.Fail(State{}, "1.0.0", "1.1.0", "bad\x1b[2J\nnews\u202e "+strings.Repeat("x", 1000), now)
	if err := Save(home, st); err != nil {
		t.Fatal(err)
	}
	got, err := Load(home)
	if err != nil || got.Outcome != Failed || strings.ContainsAny(got.Reason, "\x1b\n\u202e") || len([]rune(got.Reason)) > 401 {
		t.Fatalf("%+v %v", got, err)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(StatePath(home)); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%v %v", info, err)
		}
	}
	// Somebody else's text never becomes a version.
	write(t, StatePath(home), `{"outcome":"updated","from":"1.0.0","to":"<b>x</b>"}`, 0o600)
	if got, err := Load(home); err != nil || got.Outcome != "" || got.To != "" {
		t.Fatalf("%+v %v", got, err)
	}
	write(t, StatePath(home), `{`, 0o600)
	if _, err := Load(home); err == nil {
		t.Fatal("broken state accepted")
	}
}

func TestFailuresWaitLonger(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var st State
	for i, want := range []time.Duration{1, 2, 4, 8, 16, 32, 64, 128, 168, 168} {
		st = st.Begin("1.0.0", "1.1.0", now).Fail(st, "1.0.0", "1.1.0", "no network", now)
		if st.Wait(now) != want*time.Hour {
			t.Fatalf("failure %d waits %s, want %dh", i+1, st.Wait(now), want)
		}
		// The same failure again is not news for Activity.
		if st.Logged != (i > 0) {
			t.Fatalf("failure %d: logged %t", i+1, st.Logged)
		}
		st.Logged = true
	}
	if other := st.Fail(st, "1.0.0", "1.1.0", "another reason", now); other.Logged {
		t.Fatal("a new reason is news")
	}
	if st.Wait(now.Add(-365*24*time.Hour)) != 0 {
		t.Fatal("a clock that was wrong stops updates for a year")
	}
	st = st.Begin("1.0.0", "1.1.0", now).Succeed(now)
	if st.Wait(now) != 0 || st.Failures != 0 || st.Logged {
		t.Fatalf("after success: %+v", st)
	}
}

func TestBadVersionsStay(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	st := State{}.Begin("1.0.0", "1.1.0", now).Return(true, "it stopped", now)
	if !st.Bad("1.1.0") || st.Bad("1.2.0") || st.Outcome != Returned || st.Wait(now) != 0 {
		t.Fatalf("%+v", st)
	}
	st = st.Begin("1.0.0", "1.2.0", now).Succeed(now)
	if !st.Bad("1.1.0") {
		t.Fatal("forgot a release that did not start")
	}
	st = st.Begin("1.2.0", "1.3.0", now).Return(false, "it converted the data", now)
	if st.Outcome != Stuck || len(st.BadVersions) != 2 {
		t.Fatalf("%+v", st)
	}
}

func TestText(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.Local)
	begun := State{}.Begin("1.0.0", "1.1.0", now)
	updated := begun.Succeed(now)
	failed := begun.Fail(State{}, "1.0.0", "1.1.0", "the signature does not verify.", now)
	returned := begun.Return(true, "GRAI 1.1.0 stopped at its start", now)
	stuck := begun.Return(false, "GRAI 1.1.0 stopped at its start", now)
	for _, tc := range []struct {
		st      State
		current string
		running bool
		now     time.Time
		want    string
	}{
		{updated, "1.1.0", true, now, "Updated to 1.1.0 today."},
		{updated, "1.1.0", true, now.AddDate(0, 0, 1), "Updated to 1.1.0 yesterday."},
		{updated, "1.1.0", true, now.AddDate(0, 0, 5), "Updated to 1.1.0 on 30 December 2026."},
		{updated, "1.2.0", true, now, ""}, // updated by hand since
		{failed, "1.0.0", true, now, "1.1.0 could not be installed: the signature does not verify."},
		{failed, "1.1.0", true, now, ""},
		{returned, "1.0.0", true, now, "1.1.0 did not start, so GRAI went back to 1.0.0. GRAI 1.1.0 stopped at its start."},
		{returned, "1.1.0", true, now, ""},
		{stuck, "1.1.0", false, now, "1.1.0 was installed today and does not start. GRAI 1.1.0 stopped at its start."},
		{stuck, "1.1.0", true, now, ""},
		{begun, "1.0.0", true, now, "1.1.0 is being installed."},
		{State{}, "1.0.0", true, now, ""},
	} {
		if got := tc.st.Text(tc.current, tc.running, tc.now); got != tc.want {
			t.Errorf("%s with %s: %q, want %q", tc.st.Outcome, tc.current, got, tc.want)
		}
	}
}

// Without the tag of the end-to-end tests no test hook exists.
func TestReleaseTiming(t *testing.T) {
	timing := DefaultTiming()
	if testBuild || timing.Quiet < 5*time.Minute || timing.PageQuiet < timing.Quiet || timing.Spread < time.Minute || timing.Watch < 5*time.Second {
		t.Fatalf("test build %t, %+v", testBuild, timing)
	}
}
