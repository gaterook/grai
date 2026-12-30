package updater

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func stage(t *testing.T) (*StagedBinary, string, string) {
	t.Helper()
	target := writeTarget(t)
	oldSum, err := fileSHA256(target)
	if err != nil {
		t.Fatal(err)
	}
	s, err := (&Prepared{bin: []byte("new"), Result: ApplyResult{TargetPath: target}}).Stage()
	if err != nil {
		t.Fatal(err)
	}
	if targetBody(t, target) != "old" || !strings.HasPrefix(filepath.Base(s.Path), stagedPrefix) {
		t.Fatalf("staging changed the target or used %s", s.Path)
	}
	return s, target, oldSum
}

func onlyTarget(t *testing.T, target string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(target))
	if err != nil || len(entries) != 1 {
		t.Fatalf("left behind: %v %v", entries, err)
	}
}

func TestStagedBinaryThereAndBack(t *testing.T) {
	s, target, oldSum := stage(t)
	if err := s.Commit(oldSum); err != nil || targetBody(t, target) != "new" || !s.Committed() {
		t.Fatalf("commit: %v", err)
	}
	if b, err := os.ReadFile(s.Previous()); err != nil || string(b) != "old" {
		t.Fatalf("no copy of the previous executable: %q %v", b, err)
	}
	if err := s.GoBack(); err != nil || targetBody(t, target) != "old" || s.Committed() {
		t.Fatalf("go back: %v", err)
	}
	// Back is possible once. There is nothing left to go back to.
	if err := s.GoBack(); err == nil {
		t.Fatal("went back twice")
	}
	s.Close()
	onlyTarget(t, target)

	s, target, oldSum = stage(t)
	if err := s.Commit(oldSum); err != nil {
		t.Fatal(err)
	}
	s.Close()
	onlyTarget(t, target)
	if targetBody(t, target) != "new" {
		t.Fatal("closing undid the update")
	}
}

func TestStagedBinaryRefusesChangedFiles(t *testing.T) {
	s, target, oldSum := stage(t)
	if err := os.WriteFile(target, []byte("other"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := s.Commit(oldSum); err == nil || targetBody(t, target) != "other" {
		t.Fatalf("replaced an executable that is not the recorded one: %v", err)
	}
	s.Close()
	onlyTarget(t, target)

	s, target, oldSum = stage(t)
	if err := os.WriteFile(s.Path, []byte("evil"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := s.Commit(oldSum); err == nil || targetBody(t, target) != "old" {
		t.Fatalf("installed a changed file: %v", err)
	}
	s.Close()

	s, target, oldSum = stage(t)
	if err := s.Commit(oldSum); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.Previous(), []byte("evil"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := s.GoBack(); err == nil || targetBody(t, target) != "new" {
		t.Fatalf("went back to a changed file: %v", err)
	}
	s.Close()
}

func TestCleanupStagedKeepsOtherFiles(t *testing.T) {
	target := writeTarget(t)
	dir := filepath.Dir(target)
	for _, name := range []string{stagedPrefix + "1", previousPrefix + "2.exe", ".grai-other", "grai-update-x"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	CleanupStaged(target)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 3 {
		t.Fatalf("%v %v", entries, err)
	}
}

func TestRestoreInstallationNeedsTheFile(t *testing.T) {
	home, target := t.TempDir(), writeTarget(t)
	rec, err := RecordInstallation(home, RecordRequest{Path: target, Version: "1.0.0", Source: SourceInstall})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := RecordInstallation(home, RecordRequest{Path: target, Version: "1.1.0", Source: SourceUpdate}); err != nil {
		t.Fatal(err)
	}
	if err := RestoreInstallation(home, rec); err == nil {
		t.Fatal("recorded a release that is not there")
	}
	if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := RestoreInstallation(home, rec); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadInstallRecord(home); err != nil || got != rec {
		t.Fatalf("%+v %v, want %+v", got, err, rec)
	}
}
