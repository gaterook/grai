package scripts

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func cliDist(t *testing.T) string {
	t.Helper()
	dist := os.Getenv("GRAI_TEST_CLI_DIST")
	if dist == "" {
		t.Skip("set GRAI_TEST_CLI_DIST to an absolute release dist directory")
	}
	if !filepath.IsAbs(dist) {
		t.Fatal("GRAI_TEST_CLI_DIST must be absolute")
	}
	return dist
}

func cliArch() string {
	if target := os.Getenv("GRAI_TARGET_ARCH"); target != "" {
		return target
	}
	return runtime.GOARCH
}

func TestCLIInstall(t *testing.T) {
	dist := cliDist(t)
	if cliArch() != runtime.GOARCH {
		t.Skip("cross-built CLI, validate the archive without executing it")
	}
	exe, ext := "grai", ".tar.gz"
	installer, sign := signedMirrorInstaller(t)
	skipRuntime := "--no-runtime"
	if runtime.GOOS == "windows" {
		exe, ext = "grai.exe", ".zip"
		skipRuntime = "-NoRuntime"
	}
	one := func(dir, glob string) string {
		t.Helper()
		files, err := filepath.Glob(filepath.Join(dist, dir, glob))
		if err != nil || len(files) != 1 {
			t.Fatalf("expected one %s, got %v (%v)", glob, files, err)
		}
		return files[0]
	}
	suffix := "-" + runtime.GOOS + "-" + runtime.GOARCH + ext
	archive := one("cli", "grai-*"+suffix)
	version := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(archive), "grai-"), suffix)

	root := t.TempDir()
	checksums := filepath.Join(dist, "cli", "checksums.txt")
	sums, err := os.ReadFile(checksums)
	if err != nil {
		t.Fatal(err)
	}
	signature := filepath.Join(root, "checksums.txt.sig")
	if err := os.WriteFile(signature, sign(sums), 0600); err != nil {
		t.Fatal(err)
	}
	// Enforce both the release's flat layout and the exact download sequence.
	files := []string{checksums, signature, archive, one("packages", "grai-runtime-go-sql-*.gz")}
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(requests.Add(1)) - 1
		if i >= len(files) || r.Method != "GET" || r.RequestURI != "/"+filepath.Base(files[i]) {
			t.Errorf("unexpected request %d: %s %s", i+1, r.Method, r.RequestURI)
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, files[i])
	}))
	defer server.Close()

	home, bin := filepath.Join(root, "grai home"), filepath.Join(root, "bin")
	for _, key := range []string{"HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "TMPDIR", "TMP", "TEMP"} {
		t.Setenv(key, root)
	}
	t.Setenv("GRAI_HOME", home)
	t.Setenv("GRAI_BIN_DIR", bin)
	t.Setenv("GRAI_VERSION", version)
	t.Setenv("GRAI_SKIP_RUNTIME", "0")
	t.Setenv("GRAI_PREFETCH_JOB", "")
	t.Setenv("GRAI_REPO", "")
	t.Setenv("GRAI_BASE_URL", server.URL)
	t.Setenv("GRAI_JAVA_BASE_URL", server.URL+"/java")
	for _, key := range []string{"http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"} {
		t.Setenv(key, "http://127.0.0.1:1")
	}
	t.Setenv("NO_PROXY", "127.0.0.1")
	t.Setenv("no_proxy", "127.0.0.1")
	run := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if output := run(append(installer, skipRuntime)...); !strings.Contains(output, "checksums.txt is signed by GRAI release key mirror") {
		t.Fatalf("installer did not verify the local signature:\n%s", output)
	}
	for _, key := range []string{"GRAI_BASE_URL", "GRAI_JAVA_BASE_URL"} {
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
	cli := filepath.Join(bin, exe)
	digest := func(path string) [sha256.Size]byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return sha256.Sum256(data)
	}
	if digest(cli) != digest(filepath.Join(dist, exe)) {
		t.Fatal("installed CLI does not match the release binary")
	}
	if got := run(cli, "packages", "supported"); got != "packages-v1" || requests.Load() != 3 {
		t.Fatalf("capability %q after %d requests, want packages-v1 after 3", got, requests.Load())
	}
	// PostgreSQL uses the persisted mirror. MySQL shares its verified Go worker.
	active := regexp.MustCompile("(?m)^go-sql\\s+active\\s")
	for _, kind := range []string{"postgres", "mysql"} {
		run(cli, "packages", "prepare", kind)
		status := run(cli, "packages", "status")
		if !active.MatchString(status) || requests.Load() != 4 {
			t.Fatalf("%s: expected active go-sql after 4 requests, got %d: %v", kind, requests.Load(), status)
		}
	}
	if _, err := os.Stat(filepath.Join(home, "runtime")); !os.IsNotExist(err) {
		t.Fatalf("unexpected legacy runtime or JRE directory: %v", err)
	}
	if runtime.GOOS != "darwin" {
		return
	}
	// macOS must not count the daemon as a part of the app that started it, here of this
	// test. With a CLI built without cgo it would. The path of a socket has to be short.
	short, err := os.MkdirTemp("/private/tmp", "grai-cli-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	t.Setenv("GRAI_HOME", short)
	t.Setenv("GRAI_KEYSTORE", "file")
	t.Setenv("GRAI_NO_AUTO_UPDATE", "1")
	defer run(cli, "stop")
	run(cli, "daemon")
	const ask = `import ctypes, json, sys
pid = json.load(open(sys.argv[1]))["pid"]
print(ctypes.CDLL(None).responsibility_get_pid_responsible_for_pid(pid) == pid)`
	if got := run("/usr/bin/python3", "-I", "-c", ask, filepath.Join(short, "run", "daemon.json")); got != "True" {
		t.Error("the daemon has the macOS permissions of the app that started it")
	}
}

// Check the two final artifacts even when the runner cannot execute the CLI.
func TestCLIArtifacts(t *testing.T) {
	dist := cliDist(t)
	name, ext := "grai", ".tar.gz"
	if runtime.GOOS == "windows" {
		name, ext = "grai.exe", ".zip"
	}
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dist, path))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	binary := read(name)
	build, err := buildinfo.Read(bytes.NewReader(binary))
	if err != nil {
		t.Fatal(err)
	}
	settings := map[string]string{}
	for _, item := range build.Settings {
		settings[item.Key] = item.Value
	}
	if settings["GOOS"] != runtime.GOOS || settings["GOARCH"] != cliArch() {
		t.Fatal("wrong CLI platform")
	}
	unzip := func(data []byte) map[string][]byte {
		t.Helper()
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		files := map[string][]byte{}
		for _, file := range zr.File {
			if _, dup := files[file.Name]; dup {
				t.Fatalf("duplicate %s", file.Name)
			}
			b, err := fs.ReadFile(zr, file.Name)
			if err != nil {
				t.Fatal(err)
			}
			files[file.Name] = b
		}
		return files
	}
	mcpb := unzip(read("grai.mcpb"))
	if len(mcpb) != 2 || !bytes.Equal(mcpb["server/"+name], binary) {
		t.Fatal("MCPB must contain exactly the manifest and the same CLI")
	}
	var manifest struct {
		Version string
		Server  struct {
			Entry  string                          `json:"entry_point"`
			Config struct{ Env map[string]string } `json:"mcp_config"`
		}
		Config map[string]struct {
			Type    string
			Default bool
		} `json:"user_config"`
	}
	if err := json.Unmarshal(mcpb["manifest.json"], &manifest); err != nil {
		t.Fatal(err)
	}
	option := manifest.Config["install_cli"]
	if manifest.Server.Entry != "server/"+name || manifest.Server.Config.Env["GRAI_MCPB_INSTALL_CLI"] != "${user_config.install_cli}" || option.Type != "boolean" || !option.Default {
		t.Fatal("invalid extension entry point or Install CLI checkbox")
	}
	archive := "grai-" + manifest.Version + "-" + runtime.GOOS + "-" + cliArch() + ext
	data := read(filepath.Join("cli", archive))
	if string(read("cli/checksums.txt")) != fmt.Sprintf("%x  %s\n", sha256.Sum256(data), archive) {
		t.Fatal("incorrect installer checksum")
	}
	entries, err := os.ReadDir(filepath.Join(dist, "cli"))
	if err != nil || len(entries) != 2 {
		t.Fatalf("unexpected CLI files: %v %v", entries, err)
	}
	if ext == ".zip" {
		zipFiles := unzip(data)
		if len(zipFiles) != 1 || !bytes.Equal(zipFiles[name], binary) {
			t.Fatal("expected only grai.exe in installer ZIP")
		}
		return
	}
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	h, err := tr.Next()
	if err != nil || h.Name != name || h.Typeflag != tar.TypeReg || h.Mode&0111 == 0 {
		t.Fatal("missing executable grai")
	}
	got, err := io.ReadAll(tr)
	if err != nil || !bytes.Equal(got, binary) {
		t.Fatal("unexpected CLI binary")
	}
	if _, err := tr.Next(); err != io.EOF {
		t.Fatal("unexpected installer archive contents")
	}
}
