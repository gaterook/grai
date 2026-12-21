package gpp

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// Check the rules against the kernel as well as checking the profile text.
func TestMacProfileLiteralGrantsEnforced(t *testing.T) {
	if file := os.Getenv("GRAI_TEST_LITERAL_FILE"); file != "" {
		if err := os.WriteFile(file, []byte("write"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file+".other", nil, 0600); err == nil {
			t.Fatal("created a file outside the grant")
		}
		for _, path := range []string{os.Getenv("GRAI_TEST_SECRET"), os.Getenv("GRAI_TEST_VAULT")} {
			if _, err := os.ReadFile(path); err == nil {
				t.Fatalf("read protected file %q", path)
			}
		}
		if err := os.Symlink(file, file+".wal"); err == nil {
			t.Fatal("created a symlink at the journal")
		}
		if err := syscall.Mkfifo(file+".wal", 0600); err == nil {
			t.Fatal("created a FIFO at the journal")
		}
		if err := os.WriteFile(file+".wal", []byte("wal"), 0600); err != nil {
			t.Fatal(err)
		}
		return
	}
	user := t.TempDir()
	home := filepath.Join(user, "grai")
	file := filepath.Join(user, "notes.duckdb")
	secret := filepath.Join(user, ".ssh", "id")
	vault := filepath.Join(home, "vault", "secret")
	for _, path := range []string{secret, vault, file} {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	spec := HostSpec{ID: "go-duckdb", SandboxMode: SandboxTrustedFirstParty, ReadWriteFiles: []string{file, file + ".wal", secret, vault}}
	profile := BuildMacSandboxProfile(home, user, filepath.Join(home, "data"), spec, nil)
	child := exec.CommandContext(t.Context(), "/usr/bin/sandbox-exec", "-p", profile, os.Args[0], "-test.run=^TestMacProfileLiteralGrantsEnforced$")
	child.Env = []string{"GRAI_TEST_LITERAL_FILE=" + file, "GRAI_TEST_SECRET=" + secret, "GRAI_TEST_VAULT=" + vault}
	if out, err := child.CombinedOutput(); err != nil {
		t.Fatalf("sandboxed child: %v: %s", err, out)
	}
	if b, err := os.ReadFile(file + ".wal"); err != nil || string(b) != "wal" {
		t.Fatalf("missing regular journal: %q %v", b, err)
	}
}
