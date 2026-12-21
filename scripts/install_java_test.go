package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// installScript and powershellScript are the installers under test.
var (
	installScript    = "install.sh"
	powershellScript = "install.ps1"
)

// javaActivation returns install.sh's Java activation functions. The
// installer downloads only the pinned Azul archive, which a test cannot
// serve, so the swap is tested on its own.
func javaActivation(t *testing.T) string {
	t.Helper()
	script, err := os.ReadFile(installScript)
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(script), "# >>> java-activation")
	_, rest, okLine := strings.Cut(rest, "\n")
	body, _, ok2 := strings.Cut(rest, "# <<< java-activation")
	if !ok || !okLine || !ok2 {
		t.Fatal("install.sh has no java-activation section")
	}
	return "set -eu\nfail() { echo \"ERROR: $*\" >&2; exit 1; }\n" + body + "\nactivate_java_stage \"$1\" \"$2\"\n"
}

const pinnedReleaseFile = "IMPLEMENTOR=\"Azul Systems, Inc.\"\nIMPLEMENTOR_VERSION=\"Zulu25.38+201-CA\"\nJAVA_VERSION=\"25.0.5.1\"\n"

func TestInstallerJavaBackups(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("install.ps1 runs in the Windows release checks")
	}
	driver := filepath.Join(t.TempDir(), "activate.sh")
	if err := os.WriteFile(driver, []byte(javaActivation(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	write := func(t *testing.T, path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	outside := t.TempDir()
	write(t, filepath.Join(outside, "release"), pinnedReleaseFile)
	write(t, filepath.Join(outside, "keep"), "keep")

	for name, tc := range map[string]struct {
		setup func(t *testing.T, jre string)
		kept  bool
	}{
		"marked": {setup: func(t *testing.T, jre string) { write(t, filepath.Join(jre, ".grai-managed-jre"), "") }},
		"pinned azul build": {setup: func(t *testing.T, jre string) {
			write(t, filepath.Join(jre, "release"), pinnedReleaseFile)
		}},
		"pinned azul build, macOS layout": {setup: func(t *testing.T, jre string) {
			write(t, filepath.Join(jre, "zulu-25.jre", "Contents", "Home", "release"), pinnedReleaseFile)
		}},
		"unmarked": {kept: true, setup: func(t *testing.T, jre string) { write(t, filepath.Join(jre, "bin", "java"), "theirs") }},
		"another azul build": {kept: true, setup: func(t *testing.T, jre string) {
			write(t, filepath.Join(jre, "release"), strings.Replace(pinnedReleaseFile, "+201", "+109", 1))
		}},
		"marker with content": {kept: true, setup: func(t *testing.T, jre string) { write(t, filepath.Join(jre, ".grai-managed-jre"), "x") }},
		"release file links out": {kept: true, setup: func(t *testing.T, jre string) {
			if err := os.MkdirAll(jre, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(outside, "release"), filepath.Join(jre, "release")); err != nil {
				t.Fatal(err)
			}
		}},
		"bundle links out": {kept: true, setup: func(t *testing.T, jre string) {
			if err := os.MkdirAll(jre, 0o700); err != nil {
				t.Fatal(err)
			}
			bundle := filepath.Join(t.TempDir(), "zulu-25.jre")
			write(t, filepath.Join(bundle, "Contents", "Home", "release"), pinnedReleaseFile)
			if err := os.Symlink(bundle, filepath.Join(jre, "zulu-25.jre")); err != nil {
				t.Fatal(err)
			}
		}},
		"runtime is a link": {kept: true, setup: func(t *testing.T, jre string) {
			if err := os.MkdirAll(filepath.Dir(jre), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, jre); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			jre := filepath.Join(home, "runtime", "jre")
			tc.setup(t, jre)
			stage := filepath.Join(home, "runtime", ".jre.Ab12Cd")
			newJRE := filepath.Join(stage, "zulu25.38.201-ca-jre25.0.5.1-linux_x64")
			write(t, filepath.Join(newJRE, "bin", "java"), "new")

			cmd := exec.Command("sh", driver, newJRE, "Ab12Cd")
			cmd.Env = append(os.Environ(), "GRAI_HOME="+home)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("activate: %v\n%s", err, out)
			}
			if b, err := os.ReadFile(filepath.Join(jre, "bin", "java")); err != nil || string(b) != "new" {
				t.Fatalf("new runtime not in place: %q %v", b, err)
			}
			if info, err := os.Lstat(filepath.Join(jre, ".grai-managed-jre")); err != nil || !info.Mode().IsRegular() || info.Size() != 0 {
				t.Fatalf("new runtime not marked: %v", err)
			}
			entries, err := os.ReadDir(filepath.Join(home, "runtime"))
			if err != nil {
				t.Fatal(err)
			}
			var left []string
			for _, e := range entries {
				left = append(left, e.Name())
			}
			sort.Strings(left)
			backup := "jre.backup-Ab12Cd"
			if tc.kept {
				if strings.Join(left, ",") != ".jre.Ab12Cd,jre,"+backup || !strings.Contains(string(out), "GRAI cannot tell whether it installed the Java runtime kept at "+filepath.Join(home, "runtime", backup)) {
					t.Fatalf("left %v\n%s", left, out)
				}
			} else if strings.Join(left, ",") != ".jre.Ab12Cd,jre" || !strings.Contains(string(out), "Removed the earlier Java runtime") {
				t.Fatalf("left %v\n%s", left, out)
			}
			if b, err := os.ReadFile(filepath.Join(outside, "keep")); err != nil || string(b) != "keep" {
				t.Fatal("a file outside the home changed")
			}
		})
	}
}

// install.ps1 cannot run here. Check that it names replaced binaries the
// way the updater does, so each removes what the other left, and that it
// never reuses one fixed name a running copy could hold.
func TestWindowsInstallerOldNames(t *testing.T) {
	ps, err := os.ReadFile(powershellScript)
	if err != nil {
		t.Fatal(err)
	}
	updater, err := os.ReadFile(filepath.Join("..", "internal", "updater", "oldbinaries.go"))
	if err != nil {
		t.Fatal(err)
	}
	const pattern = `\.old(-[a-z2-7]{12})?$`
	if !strings.Contains(string(updater), pattern) || !strings.Contains(string(ps), pattern) {
		t.Fatal("install.ps1 and the updater name old binaries differently")
	}
	if strings.Contains(string(ps), `"$TargetExe.old"`) || !strings.Contains(string(ps), `[IO.File]::Move($TargetExe, $OldExe)`) {
		t.Fatal("install.ps1 moves the running binary to a fixed name")
	}
}
