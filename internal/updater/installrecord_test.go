package updater

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestReleaseVersion(t *testing.T) {
	for v, want := range map[string]bool{
		"0.6.0":                            true,
		"1.0.0-rc.1":                       true,
		"10.20.30-beta-2":                  true,
		"v0.6.0":                           false,
		"0.6.0+160.g08cc247":               false,
		"0.6.0+dirty":                      false,
		"0.6.0-2-gf3c5cca":                 false,
		"0.6.0-dirty":                      false,
		"a55faa1":                          false,
		"01.0.0":                           false,
		"1.0":                              false,
		"":                                 false,
		"1.0.0-" + strings.Repeat("a", 60): false,
	} {
		if got := ReleaseVersion(v); got != want {
			t.Errorf("ReleaseVersion(%q) = %v", v, got)
		}
	}
	if ReleaseBuild("0.6.0", "dev") || ReleaseBuild("0.6.0+3.gabc", "abc1234") || !ReleaseBuild("0.6.0", "abc1234") {
		t.Fatal("ReleaseBuild: unversioned and local builds take no part in the floor")
	}
}

// installed writes a fake CLI and returns its path.
func installed(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "grai")
	if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// writeRecord writes run/installed.json as given, owner-only.
func writeRecord(t *testing.T, home string, rec any) {
	t.Helper()
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(InstallRecordPath(home), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func recordFor(t *testing.T, version, path string) InstallRecord {
	t.Helper()
	sum, err := fileSHA256(path)
	if err != nil {
		t.Fatal(err)
	}
	return InstallRecord{Version: version, Path: path, SHA256: sum, AppliedAt: time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC), Source: SourceUpdate}
}

func TestRecordInstallation(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	cli := installed(t, "grai 0.8.0")
	start := time.Now().Add(-time.Second)
	rec, err := RecordInstallation(home, RecordRequest{Path: cli, Version: "0.8.0", Source: SourceInstall})
	if err != nil {
		t.Fatal(err)
	}
	read, err := ReadInstallRecord(home)
	if err != nil || read != rec {
		t.Fatalf("read back %+v, %v; wrote %+v", read, err, rec)
	}
	sum, _ := fileSHA256(cli)
	if rec.Version != "0.8.0" || rec.Path != cli || rec.SHA256 != sum || rec.Source != SourceInstall || rec.AppliedAt.Before(start) {
		t.Fatalf("record %+v", rec)
	}
	raw, _ := os.ReadFile(InstallRecordPath(home))
	var keys map[string]any
	if json.Unmarshal(raw, &keys) != nil || len(keys) != 5 {
		t.Fatalf("record file: %s", raw)
	}
	if runtime.GOOS != "windows" {
		for path, mode := range map[string]os.FileMode{InstallRecordPath(home): 0o600, filepath.Join(home, "run"): 0o700} {
			if info, err := os.Stat(path); err != nil || info.Mode().Perm() != mode {
				t.Fatalf("%s: %v %v", path, info.Mode(), err)
			}
		}
	}

	for name, req := range map[string]RecordRequest{
		"local build":    {Path: cli, Version: "0.8.0+3.gabcdef0", Source: SourceInstall},
		"relative path":  {Path: "grai", Version: "0.9.0", Source: SourceInstall},
		"unknown source": {Path: cli, Version: "0.9.0", Source: "copy"},
		"missing CLI":    {Path: filepath.Join(t.TempDir(), "grai"), Version: "0.9.0", Source: SourceUpdate},
	} {
		if _, err := RecordInstallation(home, req); err == nil {
			t.Errorf("%s: recorded", name)
		}
	}
	if _, err := RecordInstallation(home, RecordRequest{Path: cli, Version: "0.8.0+3.gabcdef0", Source: SourceInstall}); !errors.Is(err, ErrNotRelease) {
		t.Fatalf("local build: %v", err)
	}

	// An older version while 0.8.0 is still in place needs Lower.
	older := installed(t, "grai 0.7.0")
	_, err = RecordInstallation(home, RecordRequest{Path: older, Version: "0.7.0", Source: SourceUpdate})
	var lower *LowerFloorError
	if !errors.As(err, &lower) || !strings.Contains(err.Error(), "GRAI 0.8.0 is installed at "+cli) || !strings.Contains(err.Error(), "--version v0.7.0 --allow-downgrade") {
		t.Fatalf("lowering without Lower: %v", err)
	}
	if read, _ := ReadInstallRecord(home); read != rec {
		t.Fatalf("a refused write changed the record: %+v", read)
	}
	if rec, err := RecordInstallation(home, RecordRequest{Path: older, Version: "0.7.0", Source: SourceDowngrade, Lower: true}); err != nil || rec.Version != "0.7.0" {
		t.Fatalf("downgrade: %+v %v", rec, err)
	}
	// A newer version always records; a stale newer record does not block.
	if _, err := RecordInstallation(home, RecordRequest{Path: cli, Version: "0.8.0", Source: SourceUpdate}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cli, []byte("replaced by hand"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := RecordInstallation(home, RecordRequest{Path: older, Version: "0.7.0", Source: SourceUpdate}); err != nil {
		t.Fatalf("a stale record blocked the write: %v", err)
	}
}

func TestReadInstallRecordRefusesUnusableRecords(t *testing.T) {
	cli := installed(t, "grai 0.8.0")
	good := recordFor(t, "0.8.0", cli)
	cases := map[string]func(home string){
		"not JSON":      func(home string) { writeRecordBytes(t, home, []byte("{"), 0o600) },
		"local build":   func(home string) { r := good; r.Version = "0.8.0+1.gabc"; writeRecord(t, home, r) },
		"relative path": func(home string) { r := good; r.Path = "bin/grai"; writeRecord(t, home, r) },
		"unclean path": func(home string) {
			r := good
			r.Path = filepath.Dir(cli) + string(filepath.Separator) + "." + string(filepath.Separator) + "grai"
			writeRecord(t, home, r)
		},
		"bad sha256": func(home string) { r := good; r.SHA256 = strings.ToUpper(r.SHA256); writeRecord(t, home, r) },
		"too large": func(home string) {
			writeRecordBytes(t, home, []byte(`{"pad":"`+strings.Repeat("x", maxInstallRecordBytes)+`"}`), 0o600)
		},
		"directory":       func(home string) { _ = os.MkdirAll(InstallRecordPath(home), 0o700) },
		"group-readable":  func(home string) { writeRecord(t, home, good); _ = os.Chmod(InstallRecordPath(home), 0o640) },
		"link to records": func(home string) { linkRecord(t, home, good) },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			if runtime.GOOS == "windows" && (name == "group-readable" || name == "link to records") {
				t.Skip("Unix permissions and links")
			}
			home := t.TempDir()
			setup(home)
			_, err := ReadInstallRecord(home)
			var invalid *InvalidRecordError
			if !errors.As(err, &invalid) {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
	home := t.TempDir()
	if _, err := ReadInstallRecord(home); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing record: %v", err)
	}
	// Fields of later versions are ignored, so older copies keep the floor.
	writeRecordBytes(t, home, []byte(`{"version":"0.8.0","path":`+jsonString(cli)+`,"sha256":"`+good.SHA256+`","source":"future","channel":"beta"}`), 0o600)
	if rec, err := ReadInstallRecord(home); err != nil || rec.Version != "0.8.0" {
		t.Fatalf("newer record: %+v %v", rec, err)
	}
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func writeRecordBytes(t *testing.T, home string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(home, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(InstallRecordPath(home), data, mode); err != nil {
		t.Fatal(err)
	}
}

func linkRecord(t *testing.T, home string, rec InstallRecord) {
	t.Helper()
	other := t.TempDir()
	writeRecord(t, other, rec)
	if err := os.MkdirAll(filepath.Join(home, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(InstallRecordPath(other), InstallRecordPath(home)); err != nil {
		t.Fatal(err)
	}
}

func TestCheckFloor(t *testing.T) {
	cli := installed(t, "grai 0.8.0")
	self := installed(t, "grai 0.7.0")
	rec := recordFor(t, "0.8.0", cli)
	refusal := "GRAI 0.7.0 will not start its daemon: GRAI 0.8.0 is installed at " + cli + " (since 2026-12-19). Update this copy with grai clients refresh, or go back on purpose with grai update --apply --version v0.7.0 --allow-downgrade."

	cases := []struct {
		name    string
		self    Build
		record  func(home string)
		refuse  bool
		warning string
	}{
		{name: "older release", self: Build{Version: "0.7.0", Commit: "abc1234", Path: self}, refuse: true},
		{name: "older prerelease", self: Build{Version: "0.8.0-rc.1", Commit: "abc1234", Path: self}, refuse: true},
		{name: "same version", self: Build{Version: "0.8.0", Commit: "abc1234", Path: self}},
		{name: "newer", self: Build{Version: "0.9.0", Commit: "abc1234", Path: self}},
		{name: "unversioned build", self: Build{Version: "0.7.0", Commit: "dev", Path: self}},
		{name: "local build", self: Build{Version: "0.7.0+5.gabc1234", Commit: "abc1234", Path: self}},
		{name: "no record", self: Build{Version: "0.7.0", Commit: "abc1234", Path: self}, record: func(string) {}},
		{name: "unusable record", self: Build{Version: "0.7.0", Commit: "abc1234", Path: self}, record: func(home string) { writeRecordBytes(t, home, []byte("{"), 0o600) }, warning: "is not valid JSON"},
		{name: "CLI missing", self: Build{Version: "0.7.0", Commit: "abc1234", Path: self}, record: func(home string) {
			r := rec
			r.Path = filepath.Join(t.TempDir(), "grai")
			writeRecord(t, home, r)
		}, warning: "is missing"},
		{name: "CLI changed", self: Build{Version: "0.7.0", Commit: "abc1234", Path: self}, record: func(home string) {
			r := rec
			r.SHA256 = strings.Repeat("0", 64)
			writeRecord(t, home, r)
		}, warning: "has changed since GRAI 0.8.0 was recorded there"},
		{name: "record names this binary", self: Build{Version: "0.7.0", Commit: "abc1234", Path: cli}, warning: "is this GRAI, which is 0.7.0, not 0.8.0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			if tc.record != nil {
				tc.record(home)
			} else {
				writeRecord(t, home, rec)
			}
			check := CheckFloor(home, tc.self)
			if tc.refuse {
				var floor *FloorError
				if !errors.As(check.Refusal, &floor) {
					t.Fatalf("no refusal: %+v", check)
				}
				if tc.self.Version == "0.7.0" && check.Refusal.Error() != refusal {
					t.Fatalf("refusal:\n%s\nwant\n%s", check.Refusal, refusal)
				}
				return
			}
			if check.Refusal != nil {
				t.Fatalf("refused: %v", check.Refusal)
			}
			if tc.warning == "" && check.Warning != "" || !strings.Contains(check.Warning, tc.warning) {
				t.Fatalf("warning %q, want %q", check.Warning, tc.warning)
			}
		})
	}
}

func TestInspectInstallation(t *testing.T) {
	home := t.TempDir()
	if st := InspectInstallation(home); st.Record != nil || st.Problem != "" {
		t.Fatalf("no record: %+v", st)
	}
	cli := installed(t, "grai 0.8.0")
	writeRecord(t, home, recordFor(t, "0.8.0", cli))
	if st := InspectInstallation(home); !st.InPlace || st.Problem != "" || st.Record == nil {
		t.Fatalf("in place: %+v", st)
	}
	if err := os.WriteFile(cli, []byte("go install"), 0o755); err != nil {
		t.Fatal(err)
	}
	if st := InspectInstallation(home); st.InPlace || !strings.Contains(st.Problem, "has changed") {
		t.Fatalf("changed: %+v", st)
	}
}
