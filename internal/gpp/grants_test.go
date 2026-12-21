package gpp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestCommittedFilesReplaceThePreviousSet(t *testing.T) {
	m, spec := newFakeManager(t, HostManagerConfig{})
	ctx := t.Context()
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.db"), filepath.Join(dir, "b.db")
	files := []string{b, a, a}
	var failure error
	spec.CommittedFiles = func(context.Context) ([]string, error) { return files, failure }
	// A caller's own request must never widen the committed set.
	spec.ReadWritePaths = []string{dir}
	spec.ReadWriteFiles = []string{filepath.Join(dir, "unapproved.db")}
	start := func(want ...string) *HostProcess {
		t.Helper()
		h, err := m.GetOrStart(ctx, spec)
		if err != nil {
			t.Fatal(err)
		}
		details := fakeOK(t, h)
		if !slices.Equal(details.Files, want) || !slices.Equal(details.ReadWrite, []string{spec.DataDir}) {
			t.Fatalf("got %v, %v, want only %v and the worker's data folder", details.ReadWrite, details.Files, want)
		}
		return h
	}
	first := start(a, b)
	files[0] = a
	files = []string{a, b}
	if start(a, b) != first {
		t.Fatal("restarted for the same set")
	}
	failure = errors.New("the store is unavailable")
	if h, err := m.GetOrStart(ctx, spec); h != nil || !errors.Is(err, failure) {
		t.Fatalf("reused grants after a failed lookup: %v", err)
	}
	failure = nil
	files = []string{a}
	second := start(a)
	if second == first {
		t.Fatal("did not revoke a file")
	}
	processGone(t, first)
	files = []string{b}
	third := start(b)
	if third == second {
		t.Fatal("did not replace a file")
	}
	processGone(t, second)
	files = nil
	if start() == third {
		t.Fatal("did not revoke the last file")
	}
	processGone(t, third)
}

func TestCommittedFilesCheckedAfterPrepare(t *testing.T) {
	m, spec := newFakeManager(t, HostManagerConfig{})
	path := filepath.Join(t.TempDir(), "before.db")
	spec.CommittedFiles = func(context.Context) ([]string, error) { return []string{path}, nil }
	spec.Prepare = func(context.Context, *HostSpec) error {
		path = filepath.Join(t.TempDir(), "after.db")
		return nil
	}
	h, err := m.GetOrStart(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if got := fakeOK(t, h).Files; !slices.Equal(got, []string{path}) {
		t.Fatalf("grants from before preparation: %v", got)
	}
}

func TestMacProfileLiteralFileGrants(t *testing.T) {
	root := t.TempDir()
	dir, home := filepath.Join(root, "work"), filepath.Join(root, "grai")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	check := func(file string) {
		t.Helper()
		s := HostSpec{ReadWriteFiles: []string{file}}
		profile := BuildMacSandboxProfile(home, root, filepath.Join(home, "data"), s, nil)
		lastDeny := strings.LastIndex(profile, "(deny file-read* file-write*")
		if lastDeny < 0 || !strings.Contains(profile[lastDeny:], sbplQuote(filepath.Join(home, "vault"))) {
			t.Fatal("missing final deny")
		}
		for _, form := range pathForms(file) {
			allow := strings.Index(profile, "(allow file-read* file-write* (literal "+sbplQuote(form)+"))")
			if allow < 0 || allow > lastDeny {
				t.Fatalf("missing literal grant before final deny: %s", form)
			}
			if strings.Contains(profile, "(allow file-read* file-write* (subpath "+sbplQuote(filepath.Dir(form))+"))") {
				t.Fatalf("granted the whole folder of %s", form)
			}
			for _, kind := range []string{"SYMLINK", "FIFO"} {
				if !strings.Contains(profile[allow:], "(deny file-write-create (vnode-type "+kind+"))") {
					t.Fatalf("missing %s deny after grants", kind)
				}
			}
		}
	}
	check(filepath.Join(dir, "notes.db-wal"))
	link := filepath.Join(root, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skipf("no symlink support: %v", err)
	}
	file := filepath.Join(link, "notes.db-wal")
	check(file)
	other := filepath.Join(root, "other")
	if err := os.WriteFile(other, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, file); err != nil {
		t.Fatal(err)
	}
	profile := BuildMacSandboxProfile(home, root, filepath.Join(home, "data"), HostSpec{ReadWriteFiles: []string{file}}, nil)
	for _, form := range pathForms(other) {
		if strings.Contains(profile, "(literal "+sbplQuote(form)+")") {
			t.Fatal("a replaced journal granted its link target")
		}
	}
}

func TestMacProfileDatabaseReadDenials(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("macOS profiles require Unix paths")
	}
	user := t.TempDir()
	home := filepath.Join(user, "grai")
	for _, id := range []string{"go-duckdb", "go-sql"} {
		spec := HostSpec{ID: id, SandboxMode: SandboxTrustedFirstParty, ReadOnlyPaths: []string{user}}
		profile := BuildMacSandboxProfile(home, user, filepath.Join(home, "data"), spec, nil)
		lastDeny := strings.LastIndex(profile, "(deny file-read* file-write*")
		if lastDeny < 0 || lastDeny < strings.LastIndex(profile, "(allow file-read* ") {
			t.Fatal("missing final deny")
		}
		for _, path := range []string{".ssh", ".aws", ".claude", "Library/Application Support/Google", "Library/LaunchAgents"} {
			denied := strings.Contains(profile[lastDeny:], sbplQuote(filepath.Join(user, path)))
			want := id == "go-duckdb" || path != ".ssh" && path != ".aws"
			if denied != want {
				t.Errorf("%s: deny %s = %t, want %t", id, path, denied, want)
			}
		}
	}
}
