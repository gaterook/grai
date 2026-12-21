//go:build windows

package windows

import (
	"context"
	"encoding/json"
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
				ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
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
				out := run(cmd, "-test.v", "-test.run=^("+strings.Join(names, "|")+")$", "-test.timeout=90s")
				for _, name := range names {
					if !strings.Contains(out, "--- PASS: "+name+" (") {
						t.Fatalf("%s missing or skipped:\n%s", name, out)
					}
				}
				t.Log(strings.Join(names, ", "), "passed")
			}
			scripts := []string{"TestCLIArtifacts"}
			if arch == runtime.GOARCH {
				scripts = append(scripts, "TestCLIInstall", "TestInstallerJava")
			}
			checkTests("scripts", scripts...)
			checkTests("worker", "TestWorkerMemoryCapHardLimitStopsHeap")
			checkTests("ops", "TestPackagedConnectors")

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
			run(cli, "packages", "prepare", "duckdb")
			status := run(cli, "packages", "status")
			assets, err := filepath.Glob(filepath.Join(dist, "packages", "*.gz"))
			if err != nil || downloads.Load() != 1 || strings.Count(status, "cached")+strings.Count(status, "active") != len(assets) || !strings.Contains(status, "duckdb") {
				t.Fatalf("JRE requests: %d, packages:\n%s", downloads.Load(), status)
			}

			t.Log(len(assets), "packages cached, DuckDB prepared with a private x64 JRE")
			defer run(cli, "stop")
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
		})
	}
}
