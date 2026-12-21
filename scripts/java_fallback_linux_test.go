package scripts

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// Run the actual distribution with a removable Java installation. The only
// JRE download available is the pinned archive on the loopback mirror.
func TestCLIJavaFallback(t *testing.T) {
	archive := os.Getenv("GRAI_TEST_JRE_ARCHIVE")
	if archive == "" {
		t.Skip("set GRAI_TEST_JRE_ARCHIVE to the pinned Linux JRE archive")
	}
	dist := cliDist(t)
	root := t.TempDir()
	home := filepath.Join(root, "grai")
	jdk := os.Getenv("JAVA_HOME")
	if !filepath.IsAbs(jdk) {
		t.Fatal("a JDK is required to seed the DuckDB fixture")
	}
	db := filepath.Join(root, "sample.duckdb")
	fixture := filepath.Join("..", "internal", "ops", "testdata", "JdbcFixtures.java")
	seed := exec.CommandContext(t.Context(), filepath.Join(jdk, "bin", "java"), "--enable-native-access=ALL-UNNAMED",
		"-cp", filepath.Join(dist, "runtime", "modules", "*"), fixture, "duckdb", db)
	if out, err := seed.CombinedOutput(); err != nil {
		t.Fatalf("fixture: %v: %s", err, out)
	}

	var downloads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+filepath.Base(archive) || downloads.Add(1) != 1 {
			t.Errorf("unexpected JRE request: %s", r.URL)
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, archive)
	}))
	defer server.Close()

	host := filepath.Join(root, "host")
	if err := os.Symlink(jdk, host); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GRAI_HOME", home)
	t.Setenv("HOME", root)
	t.Setenv("GRAI_KEYSTORE", "file")
	t.Setenv("GRAI_NO_AUTO_UPDATE", "1")
	t.Setenv("GRAI_BASE_URL", "")
	t.Setenv("GRAI_REPO", "")
	t.Setenv("GRAI_JAVA_BASE_URL", server.URL)
	t.Setenv("JAVA_HOME", host)
	t.Setenv("PATH", filepath.Join(host, "bin"))
	cli := filepath.Join(dist, "grai")
	run := func(args ...string) []byte {
		t.Helper()
		out, err := exec.Command(cli, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("grai %v: %v: %s", args, err, out)
		}
		return out
	}
	run("packages", "prefetch", "duckdb")
	run("daemon")
	defer run("stop")
	test := func(name, dir string) int {
		t.Helper()
		conf, _ := json.Marshal(map[string]string{"file": db})
		draft := run("connections", "draft", "--name", name, "--type", "duckdb", "--config", string(conf), "--json")
		var d struct{ ID string }
		if json.Unmarshal(draft, &d) != nil || d.ID == "" {
			t.Fatal(string(draft))
		}
		result := run("connections", "test", d.ID, "--json")
		var check struct{ OK bool }
		if json.Unmarshal(result, &check) != nil || !check.OK {
			t.Fatal(string(result))
		}
		var st struct {
			PID, JavaMajor int
			JavaPath       string
		}
		status := run("status", "--json")
		if json.Unmarshal(status, &st) != nil || st.PID <= 0 || st.JavaMajor < 25 || !strings.HasPrefix(st.JavaPath, dir+"/") {
			t.Fatalf("expected Java under %s, got %+v", dir, st)
		}
		t.Logf("%s: Java %d, PID %d, launcher %s", name, st.JavaMajor, st.PID, st.JavaPath)
		return st.PID
	}

	pid := test("system-java", host)
	if downloads.Load() != 0 {
		t.Fatal("downloaded a JRE despite compatible Java")
	}
	if err := os.Remove(host); err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(home, "runtime", "jre")
	if test("fallback", private) != pid || downloads.Load() != 1 {
		t.Fatal("expected one automatic JRE download without a daemon restart")
	}
	server.Close()
	run("packages", "prepare", "h2")
	run("packages", "prepare", "msaccess")
	if test("offline", private) != pid || downloads.Load() != 1 {
		t.Fatal("private Java was not reused offline")
	}
}
