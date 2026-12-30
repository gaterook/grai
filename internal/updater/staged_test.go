package updater

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func stage(t *testing.T) (s *StagedBinary, target, oldSum string) {
	t.Helper()
	target = writeTarget(t)
	oldSum, err := fileSHA256(target)
	if err != nil {
		t.Fatal(err)
	}
	s, err = (&Prepared{bin: []byte("new"), Result: ApplyResult{TargetPath: target}}).Stage()
	if err != nil {
		t.Fatal(err)
	}
	if targetBody(t, target) != "old" || !strings.HasPrefix(filepath.Base(s.Path), stagedPrefix) || !HasSum(s.Path, s.Sum) {
		t.Fatalf("staging changed the target or wrote %s", s.Path)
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
	previous, err := s.KeepPrevious(oldSum)
	if err != nil || !IsPrevious(previous, target) || !HasSum(previous, oldSum) || targetBody(t, target) != "old" {
		t.Fatalf("%s %v", previous, err)
	}
	if err := s.Commit(oldSum); err != nil || targetBody(t, target) != "new" {
		t.Fatalf("commit: %v", err)
	}
	s.Close() // nothing is left to remove, and the update stays
	if targetBody(t, target) != "new" {
		t.Fatal("closing undid the update")
	}
	if err := PutBinary(previous, oldSum, target, s.Sum); err != nil || targetBody(t, target) != "old" {
		t.Fatalf("go back: %v", err)
	}
	onlyTarget(t, target)

	s, target, _ = stage(t)
	s.Close()
	onlyTarget(t, target)
}

func TestStagedBinaryRefusesChangedFiles(t *testing.T) {
	s, target, oldSum := stage(t)
	if err := os.WriteFile(target, []byte("other"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := s.KeepPrevious(oldSum); err == nil {
		t.Fatal("kept an executable that is not the recorded one")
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
	if err := os.Remove(s.Path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, s.Path); err == nil {
		if err := s.Commit(oldSum); err == nil {
			t.Fatal("installed a link")
		}
	}
}

func TestIsPreviousAcceptsOnlyTheSameFolder(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "grai")
	for path, want := range map[string]bool{
		filepath.Join(dir, previousPrefix+"1"):        true,
		filepath.Join(dir, stagedPrefix+"1"):          false,
		target:                                        false,
		filepath.Join(dir, "sub", previousPrefix+"1"): false,
		dir + string(filepath.Separator) + "sub/../" + previousPrefix + "1": false,
		previousPrefix + "1": false,
		"":                   false,
	} {
		if got := IsPrevious(path, target); got != want {
			t.Errorf("%q: %t", path, got)
		}
	}
}

// Another home of GRAI can have an update at work with the same executable.
func TestCleanupStagedRemovesOnlyOldLeftovers(t *testing.T) {
	target := writeTarget(t)
	dir := filepath.Dir(target)
	for _, name := range []string{stagedPrefix + "1", previousPrefix + "2.exe", ".grai-other", "grai-update-x"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		old := time.Now().Add(-48 * time.Hour)
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, previousPrefix+"new"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	CleanupStaged(target)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 4 { // the executable, two other files and the new copy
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
