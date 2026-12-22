//go:build windows

package windows

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The simulated system JDK answers the version probes used by prefetch.
// Only the real private runtime can start a connector.
func TestMain(m *testing.M) {
	exe, err := os.Executable()
	if err != nil {
		panic(err)
	}
	if strings.EqualFold(filepath.Base(exe), "java.exe") {
		if err := os.WriteFile(filepath.Join(filepath.Dir(exe), "used"), nil, 0600); err != nil {
			panic(err)
		}
		switch strings.Join(os.Args[1:], " ") {
		case "-version", "-XshowSettings:properties -version":
			fmt.Fprintln(os.Stderr, "    os.arch = amd64")
			fmt.Fprintln(os.Stderr, `openjdk version "25.0.1"`)
			return
		}
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// TestRelease runs only in scripts/release/windows.sh's temporary guest directory.
func TestRelease(t *testing.T) {
	root := os.Getenv("GRAI_WINDOWS_CHECK")
	if root == "" {
		t.Skip("run scripts/release/windows.sh on the build host")
	}
	t.Chdir(root)
	for _, env := range []string{"JAVA_HOME", "GRAI_BASE_URL", "GRAI_RUNTIME_DIR"} {
		t.Setenv(env, "")
	}
	t.Setenv("PATH", os.Getenv("SystemRoot")+`\System32;`+os.Getenv("SystemRoot")+`\System32\WindowsPowerShell\v1.0`)
	t.Setenv("GRAI_KEYSTORE", "file")
	t.Setenv("GRAI_NO_AUTO_UPDATE", "1")
	t.Setenv("GRAI_MCPB_INSTALL_CLI", "0")
	t.Setenv("GRAI_E2E_BROWSER_LOG", filepath.Join(root, "browser.log"))
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "127.0.0.1,localhost")
	jres, err := filepath.Glob(filepath.Join(root, "*win_x64.zip"))
	if err != nil || len(jres) != 1 {
		t.Fatalf("expected one JRE archive: %q %v", jres, err)
	}
	for _, arch := range []string{"arm64", "amd64"} {
		t.Run(arch, func(t *testing.T) {
			dist := filepath.Join(root, arch)
			cli := filepath.Join(dist, "grai.exe")
			home := filepath.Join(dist, "home")
			t.Setenv("GRAI_HOME", home)
			t.Setenv("GRAI_TARGET_ARCH", arch)
			t.Setenv("GRAI_TEST_CLI_DIST", dist)
			t.Setenv("GRAI_TEST_PACKAGE_DIR", filepath.Join(dist, "packages"))
			run := func(exe string, args ...string) string {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute+30*time.Second)
				defer cancel()
				out, err := exec.CommandContext(ctx, exe, args...).CombinedOutput()
				if err != nil {
					t.Fatalf("%s %v: %v\n%s", exe, args, err, out)
				}
				return string(out)
			}
			checkTests := func(pkg string, names ...string) {
				t.Helper()
				cmd := filepath.Join(dist, pkg+".test.exe")
				out := run(cmd, "-test.v", "-test.run=^("+strings.Join(names, "|")+")$", "-test.timeout=4m")
				for _, name := range names {
					if !strings.Contains(out, "--- PASS: "+name+" (") {
						t.Fatalf("%s missing or skipped:\n%s", name, out)
					}
				}
				t.Log(strings.Join(names, ", "), "passed")
			}
			scripts := []string{"TestCLIArtifacts"}
			if arch == runtime.GOARCH {
				scripts = append(scripts, "TestCLIInstall", "TestInstallerJava", "TestInstallerRequiresPinnedKey")
			}
			checkTests("scripts", scripts...)
			checkTests("worker", "TestWorkerMemoryCapHardLimitStopsHeap")
			checkTests("ops", "TestPackagedConnectors")

			host := filepath.Join(dist, "host-jdk")
			bin := filepath.Join(host, "bin")
			t.Setenv("JAVA_HOME", host)
			t.Setenv("PATH", bin+";"+os.Getenv("PATH"))

			var downloads atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/"+filepath.Base(jres[0]) {
					http.NotFound(w, r)
					return
				}
				downloads.Add(1)
				http.ServeFile(w, r, jres[0])
			}))
			defer server.Close()
			t.Setenv("GRAI_JAVA_BASE_URL", server.URL)
			t.Log(run(cli, "version", "--json"))
			run(cli, "packages", "prefetch")
			if _, err := os.Stat(filepath.Join(bin, "used")); err != nil || downloads.Load() != 0 {
				t.Fatalf("expected prefetch to probe system Java without downloading it: marker %v, requests %d", err, downloads.Load())
			}
			type daemonStatus struct {
				PID       int
				JavaPath  string
				JavaMajor int
			}
			getStatus := func() daemonStatus {
				t.Helper()
				raw := run(cli, "status", "--json")
				var st daemonStatus
				if json.Unmarshal([]byte(raw), &st) != nil || st.PID <= 0 {
					t.Fatal(raw)
				}
				return st
			}
			run(cli, "daemon")
			defer run(cli, "stop")
			pid := getStatus().PID
			// Remove the binary itself: the live daemon retains its own PATH.
			// Windows may hold the executable briefly after a version probe.
			deadline := time.Now().Add(3 * time.Second)
			for {
				err := os.Remove(filepath.Join(bin, "java.exe"))
				if err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal(err)
				}
				time.Sleep(50 * time.Millisecond)
			}
			run(cli, "packages", "prepare", "duckdb")
			server.Close() // Reuse and dispatch must work offline.
			if downloads.Load() != 1 {
				t.Fatalf("expected one JRE download after losing system Java, got %d", downloads.Load())
			}
			jre := "jre"
			if arch == "arm64" {
				jre = "jre-x64"
			}
			java := filepath.Join(home, "runtime", jre, "bin", "java.exe")
			props := run(java, "-XshowSettings:properties", "-version")
			if !strings.Contains(props, "os.arch = amd64") || !strings.Contains(props, `version "25.`) {
				t.Fatalf("expected private x64 Java 25 at %s:\n%s", java, props)
			}
			// Stat the handle so Windows records the original file ID before
			// another prepare can replace the launcher at this path.
			launcher, err := os.Open(java)
			if err != nil {
				t.Fatal(err)
			}
			before, err := launcher.Stat()
			launcher.Close()
			if err != nil {
				t.Fatal(err)
			}
			run(cli, "packages", "prepare", "duckdb")
			status := run(cli, "packages", "status")
			assets, err := filepath.Glob(filepath.Join(dist, "packages", "*.gz"))
			if err != nil || strings.Count(status, "cached")+strings.Count(status, "active") != len(assets) || !strings.Contains(status, "duckdb") {
				t.Fatalf("JRE requests: %d, packages:\n%s", downloads.Load(), status)
			}

			t.Log(len(assets), "packages cached, DuckDB prepared with a private x64 JRE")
			for _, kind := range []string{"sqlite", "duckdb"} {
				cfg := map[string]any{"file": filepath.Join(root, "notes.duckdb")}
				if kind == "sqlite" {
					cfg = map[string]any{"connection": map[string]string{"file": filepath.Join(root, "notes.db")}}
				}
				raw, err := json.Marshal(cfg)
				if err != nil {
					t.Fatal(err)
				}
				draft := run(cli, "connections", "draft", "--name", "check-"+kind, "--type", kind, "--config", string(raw), "--json")
				var d struct{ ID string }
				if json.Unmarshal([]byte(draft), &d) != nil || d.ID == "" {
					t.Fatal(draft)
				}
				result := run(cli, "connections", "test", d.ID, "--json")
				var check struct {
					OK            bool
					ServerVersion string
				}
				if json.Unmarshal([]byte(result), &check) != nil || !check.OK {
					t.Fatal(result)
				}
				t.Log(kind, check.ServerVersion)
			}
			health := run(cli, "doctor", "--json")
			var doctor struct{ OK bool }
			if json.Unmarshal([]byte(health), &doctor) != nil || !doctor.OK {
				t.Fatal(health)
			}
			t.Log(run(cli, "activity", "--verify-chain"))
			st := getStatus()
			if st.PID != pid || st.JavaMajor != 25 || !strings.EqualFold(st.JavaPath, java) {
				t.Fatalf("expected daemon %d to start DuckDB with %s, got %+v", pid, java, st)
			}
			after, err := os.Stat(st.JavaPath)
			if err != nil {
				t.Fatal(err)
			}
			if !os.SameFile(before, after) {
				t.Fatalf("private Java launcher was replaced: %s", java)
			}
		})
	}
}
