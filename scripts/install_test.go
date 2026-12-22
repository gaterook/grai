// Package scripts tests the standalone installers against a local release mirror.
package scripts

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

// The local release and the simulated system Java both use this test executable.
// This also works on Windows, where a script cannot stand in for java.exe.
func TestMain(m *testing.M) {
	if len(os.Args) >= 3 && os.Args[1] == "packages" {
		switch os.Args[2] {
		case "supported":
			if os.Getenv("TEST_GRAI_PACKAGES") == "1" {
				fmt.Println("packages-v1")
			}
			return // Some older CLIs may accept unknown arguments.
		case "prefetch", "configure":
			call := append(os.Args[1:], os.Getenv("GRAI_HOME"), os.Getenv("GRAI_JAVA_BASE_URL"))
			if err := os.WriteFile(os.Getenv("TEST_PREFETCH_CALL"), []byte(strings.Join(call, "\n")), 0600); err != nil {
				panic(err)
			}
			return
		}
		os.Exit(2)
	}
	if len(os.Args) >= 3 && os.Args[1] == "clients" && os.Args[2] == "refresh" {
		// The installer records itself and refreshes the AI clients.
		if call := os.Getenv("TEST_REFRESH_CALL"); call != "" {
			line := strings.Join(append(os.Args[1:], os.Getenv("GRAI_HOME")), "\n")
			if err := os.WriteFile(call, []byte(line), 0600); err != nil {
				panic(err)
			}
		}
		switch os.Getenv("TEST_GRAI_REFRESH") {
		case "old":
			// What GRAI 0.6.0 prints.
			fmt.Fprintln(os.Stderr, `Error: unknown clients subcommand "refresh"`)
			os.Exit(1)
		case "fail":
			fmt.Fprintln(os.Stderr, "grai: the refresh broke")
			os.Exit(1)
		}
		fmt.Println("  Refreshed GRAI's client setups.")
		return
	}
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "version":
			fmt.Println("grai v1.0.0")
			return
		case "-version":
			fmt.Fprintf(os.Stderr, "openjdk version \"%s.0.1\"\n", os.Getenv("TEST_JAVA_MAJOR"))
			return
		}
	}
	os.Exit(m.Run())
}

func TestInstallerJava(t *testing.T) {
	exe, ext := "", ".tar.gz"
	tar := "tar"
	installer, sign := signedMirrorInstaller(t)
	skip, homeFlag := "--no-runtime", "--home"
	switch runtime.GOOS {
	case "darwin":
		// Hide macOS JVM registrations even on a machine with a JDK.
		installer = append([]string{"sandbox-exec", "-p", `(version 1)(allow default)(deny process-exec (literal "/usr/libexec/java_home")(literal "/usr/bin/java"))`}, installer...)
	case "windows":
		exe, ext = ".exe", ".zip"
		// Git Bash puts GNU tar first on PATH. It treats drive letters as
		// remote hosts and cannot write ZIPs. Windows ships bsdtar.
		tar = filepath.Join(os.Getenv("SystemRoot"), "System32", "tar.exe")
		skip, homeFlag = "-NoRuntime", "-GraiHome"
	case "linux":
	default:
		t.Skip("unsupported installer platform")
	}

	root := t.TempDir()
	home := filepath.Join(root, "custom home")
	bin := filepath.Join(root, "bin")
	javaHome := filepath.Join(root, "system")
	assets := filepath.Join(root, "assets")
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0755); err != nil {
			t.Fatal(err)
		}
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	stub, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(javaHome, "bin", "java"+exe), stub)
	write(filepath.Join(root, "grai"+exe), stub)
	write(filepath.Join(root, "runtime", "plugin-host.jar"), []byte("test jar"))
	write(filepath.Join(root, "runtime", "modules", "sql.jar"), []byte("test module"))

	if err := os.MkdirAll(assets, 0700); err != nil {
		t.Fatal(err)
	}
	var checksums strings.Builder
	for name, entry := range map[string]string{
		"grai-1.0.0-" + runtime.GOOS + "-" + runtime.GOARCH + ext: "grai" + exe,
		"grai-runtime-1.0.0" + ext:                                "runtime",
	} {
		archive := filepath.Join(assets, name)
		if out, err := exec.Command(tar, "-a", "-cf", archive, "-C", root, entry).CombinedOutput(); err != nil {
			t.Fatalf("package %s: %v\n%s", name, err, out)
		}
		data, err := os.ReadFile(archive)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&checksums, "%x  %s\n", sha256.Sum256(data), name)
	}
	sums := []byte(checksums.String())
	write(filepath.Join(assets, "checksums.txt"), sums)
	write(filepath.Join(assets, "checksums.txt.sig"), sign(sums))
	mux := http.NewServeMux()
	mux.Handle("/", http.FileServer(http.Dir(assets)))
	mux.HandleFunc("/java/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "corrupt JRE archive")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	t.Setenv("HOME", root)
	t.Setenv("USERPROFILE", root)
	t.Setenv("GRAI_HOME", home)
	t.Setenv("GRAI_BIN_DIR", bin)
	t.Setenv("GRAI_VERSION", "1.0.0")
	t.Setenv("GRAI_SKIP_RUNTIME", "0")
	t.Setenv("GRAI_BASE_URL", server.URL)
	t.Setenv("GRAI_JAVA_BASE_URL", server.URL+"/java")
	path := os.Getenv("PATH")
	if runtime.GOOS == "windows" {
		// Get-Command can return multiple java.exe entries. The first
		// one must work independently of later installations.
		second := filepath.Join(root, "second java", "bin")
		write(filepath.Join(second, "java.exe"), stub)
		path = second + string(os.PathListSeparator) + path
	}
	t.Setenv("PATH", filepath.Join(javaHome, "bin")+string(os.PathListSeparator)+path)
	t.Setenv("JAVA_HOME", "")
	t.Setenv("TEST_JAVA_MAJOR", "21")
	run := func(wantError string, flags ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), installer[0], append(installer[1:], flags...)...)
		out, err := cmd.CombinedOutput()
		if (err != nil) != (wantError != "") || !strings.Contains(string(out), wantError) ||
			!strings.Contains(string(out), "checksums.txt is signed by GRAI release key mirror") {
			t.Fatalf("installer %v: got %v, expected error %q\n%s", flags, err, wantError, out)
		}
	}

	call := filepath.Join(root, "called")
	t.Setenv("TEST_PREFETCH_CALL", call)
	t.Setenv("TEST_GRAI_PACKAGES", "1")
	checkConfigured := func() {
		t.Helper()
		want := strings.Join([]string{"packages", "configure", "--base-url", server.URL, home, server.URL + "/java"}, "\n")
		if data, err := os.ReadFile(call); err != nil || string(data) != want {
			t.Fatalf("bad configure invocation: %q, %v, want %q", data, err, want)
		}
		if err := os.Remove(call); err != nil {
			t.Fatal(err)
		}
	}
	run("", skip)
	checkConfigured()
	t.Setenv("GRAI_SKIP_RUNTIME", "1")
	run("")
	checkConfigured()
	t.Setenv("GRAI_SKIP_RUNTIME", "0")
	if _, err := os.Stat(filepath.Join(home, "runtime")); !os.IsNotExist(err) {
		t.Fatal("skipping runtime setup created a runtime directory")
	}
	packagesHome := filepath.Join(root, "packages home")
	preserved := filepath.Join(packagesHome, "runtime", "modules", "unrelated.jar")
	write(preserved, []byte("existing"))
	run("", homeFlag, packagesHome)
	want := strings.Join([]string{"packages", "prefetch", "--background", "--base-url", server.URL, packagesHome, server.URL + "/java"}, "\n")
	if data, err := os.ReadFile(call); err != nil || string(data) != want {
		t.Fatalf("bad prefetch invocation: %q, %v, want %q", data, err, want)
	}
	if data, err := os.ReadFile(preserved); err != nil || string(data) != "existing" {
		t.Fatal("package install replaced existing module files")
	}
	if _, err := os.Stat(filepath.Join(packagesHome, "runtime", "plugin-host.jar")); !os.IsNotExist(err) {
		t.Fatal("package install unpacked the legacy runtime")
	}
	t.Setenv("TEST_GRAI_PACKAGES", "0")
	t.Setenv("TEST_JAVA_MAJOR", "25")
	run("") // A valid Java on PATH needs no download.
	jar := filepath.Join(home, "runtime", "plugin-host.jar")
	write(jar, []byte("keep me"))
	t.Setenv("TEST_JAVA_MAJOR", "21")
	run("SHA-256 mismatch")
	hideSystemJava(t)
	run("SHA-256 mismatch")
	if data, err := os.ReadFile(jar); err != nil || string(data) != "keep me" {
		t.Fatal("failed Java download replaced the installed JAR")
	}

	// Opt in to a real, checksum-pinned vendor download in installer CI.
	if os.Getenv("GRAI_TEST_DOWNLOAD_JAVA") == "1" {
		t.Setenv("GRAI_JAVA_BASE_URL", "")
		run("")
		path, major, err := gpp.LocateJava("", home)
		if err != nil || major < gpp.MinJavaMajor || !strings.HasPrefix(path, filepath.Join(home, "runtime", "jre")+string(os.PathSeparator)) {
			t.Fatalf("private Java not selected: %q, version %d, %v", path, major, err)
		}
		t.Setenv("GRAI_JAVA_BASE_URL", server.URL+"/java")
		run("") // A second install must reuse the private JRE.
	}
}

// Hide both the Java fixture and any JDKs installed on the CI runner.
func hideSystemJava(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		system := filepath.Join(os.Getenv("SystemRoot"), "System32")
		t.Setenv("PATH", system+";"+filepath.Join(system, "WindowsPowerShell", "v1.0"))
	} else {
		dir := t.TempDir()
		for _, name := range strings.Fields("sandbox-exec sh awk basename cat chmod cp curl grep gzip head mkdir mktemp mv openssl rm sed sha256sum shasum tar timeout tr uname wc wget") {
			if path, err := exec.LookPath(name); err == nil {
				if err := os.Symlink(path, filepath.Join(dir, name)); err != nil {
					t.Fatal(err)
				}
			}
		}
		t.Setenv("PATH", dir)
	}
	if path, err := exec.LookPath("java"); err == nil {
		t.Fatalf("expected no Java on PATH, found %s", path)
	}
}
