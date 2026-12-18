//go:build unix

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPBPathProfiles(t *testing.T) {
	for _, tc := range []struct {
		shell, login string
	}{
		{"zsh", ".zshrc"},
		{"sh", ".profile"},
		{"bash", ".profile"},
		{"bash", ".bash_login"},
		{"bash", ".bash_profile"},
	} {
		t.Run(tc.shell+"/"+tc.login, func(t *testing.T) {
			t.Setenv("SHELL", "/bin/"+tc.shell)
			t.Setenv("ZDOTDIR", "")
			t.Setenv("PATH", "/usr/bin:/bin")
			home := filepath.Join(t.TempDir(), "a user's $(touch injected) [home]")
			dir := filepath.Join(home, ".local", "bin")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if got, err := mcpbBinDir(home); err != nil || got != dir {
				t.Fatal(got, err)
			}
			if err := os.WriteFile(filepath.Join(dir, "grai"), nil, 0700); err != nil {
				t.Fatal(err)
			}
			const original = "# keep this line without a trailing newline"
			profile := filepath.Join(home, tc.login)
			if err := os.WriteFile(profile, []byte(original), 0644); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if err := addMCPBPath(home, dir); err != nil {
					t.Fatal(err)
				}
			}
			files := []string{tc.login}
			if tc.shell == "bash" {
				files = append(files, ".bashrc")
				if tc.login != ".bash_profile" {
					if _, err := os.Lstat(filepath.Join(home, ".bash_profile")); !os.IsNotExist(err) {
						t.Fatal("created a profile that shadows the user's login file")
					}
				}
			}
			for _, name := range files {
				data, err := os.ReadFile(filepath.Join(home, name))
				if err != nil || strings.Count(string(data), mcpbPathBlock) != 1 || strings.Contains(string(data), home) {
					t.Fatal(name, string(data), err)
				}
				if name == tc.login && !strings.HasPrefix(string(data), original+"\n") {
					t.Fatal("existing profile modified")
				}
				// Source only this temporary profile, twice, in a clean shell.
				if _, err := os.Stat("/bin/" + tc.shell); os.IsNotExist(err) {
					continue
				}
				cmd := exec.Command("/bin/"+tc.shell, "-c", `. "$HOME/$1" && . "$HOME/$1" && command -v grai && printf '%s\n' "$PATH"`, tc.shell, name)
				cmd.Dir = home
				cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin"}
				out, err := cmd.CombinedOutput()
				if err != nil || string(out) != dir+"/grai\n/usr/bin:/bin:"+dir+"\n" {
					t.Fatalf("%s: %q, %v", name, out, err)
				}
				if _, err := os.Lstat(filepath.Join(home, "injected")); !os.IsNotExist(err) {
					t.Fatal("evaluated the home path as shell code")
				}
			}
		})
	}
}

func TestMCPBPathGuards(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".local", "bin")
	t.Setenv("SHELL", "/bin/sh")
	t.Setenv("PATH", "/usr/bin:"+dir+"/:/bin")
	if err := addMCPBPath(home, dir); err != nil {
		t.Fatal(err)
	}
	if files, err := os.ReadDir(home); err != nil || len(files) != 0 {
		t.Fatal("already on PATH", files, err)
	}
	t.Setenv("PATH", "/usr/bin:/bin")
	if err := addMCPBPath(home, t.TempDir()); err == nil {
		t.Fatal("accepted unexpected install directory")
	}
	target := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, link := range []func(string, string) error{os.Symlink, os.Link} {
		path := filepath.Join(home, ".profile")
		if err := link(target, path); err != nil {
			t.Fatal(err)
		}
		if err := addMCPBPath(home, dir); err == nil {
			t.Fatal("accepted linked shell profile")
		}
		if data, err := os.ReadFile(target); err != nil || string(data) != "keep" {
			t.Fatal("modified link target", string(data), err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(home, ".local")); err != nil {
		t.Fatal(err)
	}
	if _, err := mcpbBinDir(home); err == nil {
		t.Fatal("accepted a symlinked bin parent")
	}
}
