package duckdb

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/localpath"
	"github.com/gaterook/grai/internal/worker"
)

// probeChild names the variable that makes a test binary the child of
// sandboxedProbe.
const probeChild = "GRAI_DUCKDB_TEST_PROBE_FILE"

// TestMain gives the tests, and the child processes that inherit their
// environment, a temporary user's home, as the core gives the worker the
// real one. The checks of the sensitive roots then never depend on the real
// home.
func TestMain(m *testing.M) {
	// The native-host test runs a copy as a worker in the real sandbox.
	if filepath.Base(os.Args[0]) == "grai-duckdb-test-worker" {
		drivers := Drivers()
		var tools []gpp.ToolDefinition
		for _, name := range drivers["duckdb"].Tools {
			tools = append(tools, gpp.ToolDefinition{Name: name})
		}
		worker.Serve(string(raw([]obj{{"id": "duckdb", "tools": tools}})), drivers)
		return
	}
	if os.Getenv(probeChild) != "" {
		os.Exit(m.Run())
	}
	home, err := os.MkdirTemp("", "grai-duckdb-user-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Setenv(gpp.EnvWorkerUserHome, home)
	os.Unsetenv(localpath.ProtectedPathsEnv)
	code := m.Run()
	os.RemoveAll(home)
	os.Exit(code)
}

// testSession returns the session of a worker whose user's home is user and
// whose GRAI home is home, as the worker library makes it.
func testSession(user, home string) worker.Session {
	return worker.Session{Home: home, UserHome: user, Protected: localpath.FromEnv(user, home)}
}

// userHome makes a temporary user's home, alone in its parent folder, and
// gives it to the worker, as the core does.
func userHome(t *testing.T) string {
	t.Helper()
	user := mkdir(t, filepath.Join(realDir(t, t.TempDir()), "people", "me"))
	t.Setenv(gpp.EnvWorkerUserHome, user)
	return user
}

// realDir returns dir with its links resolved.
func realDir(t *testing.T, dir string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

// duckBytes holds a DuckDB database with one table, made once per test.
func duckBytes(t *testing.T) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fixture.duckdb")
	db, err := sql.Open("duckdb", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE events (id INTEGER)"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// writeFile writes data to path, making its folders.
func writeFile(t *testing.T, path string, data []byte) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// mkdir makes a folder and returns its path.
func mkdir(t *testing.T, path string) string {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

// symlink makes a link, or skips the test where this user cannot.
func symlink(t *testing.T, target, path string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	return path
}

// hardlink makes a second name for target.
func hardlink(t *testing.T, target, path string) string {
	t.Helper()
	if err := os.Link(target, path); err != nil {
		t.Fatal(err)
	}
	return path
}

// mkfifo makes a FIFO, on systems that have them (paths_unix_test.go).
var mkfifo func(path string) error

// fifo makes a FIFO at path, or returns "" where there are none.
func fifo(t *testing.T, path string) string {
	t.Helper()
	if mkfifo == nil {
		return ""
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := mkfifo(path); err != nil {
		t.Fatal(err)
	}
	return path
}

// caseInsensitive reports whether the file system of dir ignores case.
func caseInsensitive(dir string) bool {
	a, err := os.Stat(dir)
	if err != nil {
		return false
	}
	b, err := os.Stat(strings.ToUpper(dir))
	return err == nil && os.SameFile(a, b)
}

// sensitiveFolders are folders in a fake user's home that a database or a
// data folder never lies in.
func sensitiveFolders(user string) []string {
	folders := []string{".ssh", ".aws/sso", ".claude", ".mozilla/firefox/abc.default", ".kube"}
	switch runtime.GOOS {
	case "darwin":
		folders = append(folders, "Library/Keychains", "Library/LaunchAgents", "Library/Application Support/Google/Chrome/Default")
	case "linux":
		folders = append(folders, ".config/autostart", ".config/google-chrome/Default", ".local/share/keyrings")
	case "windows":
		folders = append(folders, "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup", "AppData/Local/Google/Chrome/User Data/Default")
	}
	for i, f := range folders {
		folders[i] = filepath.Join(user, filepath.FromSlash(f))
	}
	return folders
}

// errSensitive stands for any *localpath.SensitiveError in the tables below.
var errSensitive = errors.New("a sensitive root or name")

// refusedAs reports whether err is what a table row wants: nil, a refusal of
// package localpath, wrapped for its public message, or fileDenied.
func refusedAs(err, want error) bool {
	var refused *worker.PathError
	var sensitive *localpath.SensitiveError
	switch {
	case want == nil:
		return err == nil
	case want == errSensitive:
		return errors.As(err, &refused) && errors.As(err, &sensitive)
	case errors.Is(want, localpath.ErrRefused):
		return errors.As(err, &refused) && errors.Is(err, want)
	}
	return errors.Is(err, want) && !errors.Is(err, localpath.ErrRefused)
}

// publicText is the message the person and the model see for err.
func publicText(t *testing.T, name string, err error) string {
	t.Helper()
	if !errors.Is(err, localpath.ErrRefused) {
		return fileDenied.Error()
	}
	text := err.Error()
	if !strings.HasPrefix(text, "GRAI ") && !strings.HasPrefix(text, "Use a full path") {
		t.Errorf("%s: unexpected refusal text %q", name, text)
	}
	return text
}

// connection returns a DuckDB connection of file and data folders.
func connection(file string, folders ...string) gpp.ConnectionConfig {
	if folders == nil {
		folders = []string{}
	}
	return gpp.ConnectionConfig{Type: "duckdb", Name: "analytics", Config: raw(obj{"file": file, "dataFolders": folders})}
}

// opened runs settings and open of a connection, failing the test when they
// block, as a FIFO opened for reading would.
func opened(t *testing.T, s worker.Session, c gpp.ConnectionConfig) (string, error) {
	t.Helper()
	type result struct {
		real string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		cfg, err := settings(c)
		if err != nil {
			done <- result{"", err}
			return
		}
		db, real, err := cfg.open(t.Context(), s, false)
		if db != nil {
			db.Close()
		}
		done <- result{real, err}
	}()
	select {
	case r := <-done:
		return r.real, r.err
	case <-time.After(30 * time.Second):
		t.Fatal("open blocked")
	}
	return "", nil
}

type openCase struct {
	name, file string
	folders    []string
	want       error
	// real is the database file an allowed row opens.
	real string
}

func checkOpen(t *testing.T, s worker.Session, c openCase) {
	t.Helper()
	conn := connection(c.file, c.folders...)
	real, err := opened(t, s, conn)
	if !refusedAs(err, c.want) {
		t.Errorf("%s (%s %v): got %q, %v; want %v", c.name, c.file, c.folders, real, err, c.want)
		return
	}
	if c.want == nil {
		if real != realDir(t, c.real) {
			t.Errorf("%s: opened %q, want the real path %q", c.name, real, c.real)
		}
		return
	}
	// The connection test shows the refusal's own text, or fileDenied's.
	res := probe(t.Context(), s, gpp.TestParams{Connection: conn})
	if res.OK || res.Error == nil || res.Error.Message != publicText(t, c.name, err) {
		t.Errorf("%s: connection test %+v %+v", c.name, res, res.Error)
	}
}

func TestDuckDBFileChokePoint(t *testing.T) {
	duck := duckBytes(t)
	user := userHome(t)
	base := realDir(t, t.TempDir())
	home, data := mkdir(t, filepath.Join(base, "grai")), mkdir(t, filepath.Join(base, "data"))
	s := testSession(user, home)
	app := writeFile(t, filepath.Join(data, "app.duckdb"), duck)
	mine := writeFile(t, filepath.Join(user, "db", "mine.duckdb"), duck)
	one := writeFile(t, filepath.Join(data, "one.duckdb"), duck)
	text := writeFile(t, filepath.Join(data, "text.duckdb"), []byte("not a database, and long enough to read"))
	private := writeFile(t, filepath.Join(home, "backups", "app.duckdb"), duck)
	victim := writeFile(t, filepath.Join(data, "victim"), []byte("keep"))
	beside := map[string]string{}
	for _, name := range []string{"wal", "spill", "wal-link", "wal-folder", "wal-fifo", "checkpoint-link", "recovery-hard", "spill-link", "spill-fifo"} {
		beside[name] = writeFile(t, filepath.Join(data, name+".duckdb"), duck)
	}
	writeFile(t, beside["wal"]+".wal", nil)
	mkdir(t, beside["spill"]+".tmp")
	mkdir(t, beside["wal-folder"]+".wal")
	hardlink(t, victim, beside["recovery-hard"]+".wal.recovery")
	cases := []openCase{
		{"a full path", app, nil, nil, app},
		{"a path in the user's home", "~/db/mine.duckdb", nil, nil, mine},
		{"an empty write-ahead log beside it", beside["wal"], nil, nil, beside["wal"]},
		{"a spill folder beside it", beside["spill"], nil, nil, beside["spill"]},
		{"a relative path", "app.duckdb", nil, localpath.ErrPathForm, ""},
		{"another user's home", "~nobody/app.duckdb", nil, localpath.ErrPathForm, ""},
		{"a network path", "//server/share/app.duckdb", nil, localpath.ErrRefused, ""},
		{"a second name", hardlink(t, one, filepath.Join(data, "two.duckdb")), nil, localpath.ErrHardLink, ""},
		{"a name that browsers use", writeFile(t, filepath.Join(data, "Cookies"), duck), nil, errSensitive, ""},
		{"a query string", app + "?access_mode=read_write", nil, fileDenied, ""},
		{"a missing file", filepath.Join(data, "missing.duckdb"), nil, fileDenied, ""},
		{"a folder", data, nil, fileDenied, ""},
		{"not a DuckDB file", text, nil, fileDenied, ""},
		{"a file in GRAI's home", private, nil, fileDenied, ""},
		{"a folder beside it", beside["wal-folder"], nil, fileDenied, ""},
		{"a second name beside it", beside["recovery-hard"], nil, fileDenied, ""},
	}
	for _, f := range sensitiveFolders(user) {
		cases = append(cases, openCase{"a file in " + f, writeFile(t, filepath.Join(f, "app.duckdb"), duck), nil, errSensitive, ""})
	}
	if p := fifo(t, filepath.Join(data, "pipe.duckdb")); p != "" {
		fifo(t, beside["wal-fifo"]+".wal")
		fifo(t, beside["spill-fifo"]+".tmp")
		cases = append(cases,
			openCase{"a FIFO", p, nil, fileDenied, ""},
			openCase{"a FIFO beside it", beside["wal-fifo"], nil, fileDenied, ""},
			openCase{"a FIFO as the spill folder", beside["spill-fifo"], nil, fileDenied, ""})
	}
	if caseInsensitive(home) {
		cases = append(cases, openCase{"GRAI's home spelled in other case", filepath.Join(strings.ToUpper(home), "backups", "app.duckdb"), nil, fileDenied, ""})
	}
	for _, c := range cases {
		checkOpen(t, s, c)
	}
	// Links last: a system without them skips only these.
	symlink(t, filepath.Join(data, "loop-b.duckdb"), filepath.Join(data, "loop-a.duckdb"))
	symlink(t, filepath.Join(data, "loop-a.duckdb"), filepath.Join(data, "loop-b.duckdb"))
	symlink(t, victim, beside["wal-link"]+".wal")
	symlink(t, victim, beside["checkpoint-link"]+".wal.checkpoint")
	symlink(t, data, beside["spill-link"]+".tmp")
	for _, c := range []openCase{
		{"a link to an allowed file", symlink(t, app, filepath.Join(data, "link.duckdb")), nil, nil, app},
		{"a link to a network path", symlink(t, "//server/share/app.duckdb", filepath.Join(data, "share.duckdb")), nil, localpath.ErrRefused, ""},
		{"a link loop", filepath.Join(data, "loop-a.duckdb"), nil, localpath.ErrLink, ""},
		{"a link into a sensitive folder", symlink(t, filepath.Join(user, ".ssh", "app.duckdb"), filepath.Join(data, "keys.duckdb")), nil, errSensitive, ""},
		{"a link into GRAI's home", symlink(t, private, filepath.Join(data, "private.duckdb")), nil, fileDenied, ""},
		{"a write-ahead log link", beside["wal-link"], nil, fileDenied, ""},
		{"a checkpoint file link", beside["checkpoint-link"], nil, fileDenied, ""},
		{"a spill folder link", beside["spill-link"], nil, fileDenied, ""},
	} {
		checkOpen(t, s, c)
	}
	// GRAI's home is found by identity when the worker knows it by a link.
	linked := testSession(user, symlink(t, home, filepath.Join(base, "grai-link")))
	checkOpen(t, linked, openCase{"a file in GRAI's home behind a link", private, nil, fileDenied, ""})
	if b, err := os.ReadFile(victim); err != nil || string(b) != "keep" {
		t.Fatalf("the file behind a sibling changed: %q %v", b, err)
	}
}

func TestDuckDBDataFolderChokePoint(t *testing.T) {
	duck := duckBytes(t)
	user := userHome(t)
	base := realDir(t, t.TempDir())
	home, data, db := mkdir(t, filepath.Join(base, "grai")), mkdir(t, filepath.Join(base, "data")), mkdir(t, filepath.Join(base, "db"))
	s := testSession(user, home)
	app := writeFile(t, filepath.Join(db, "app.duckdb"), duck)
	mkdir(t, filepath.Join(user, "data"))
	file := writeFile(t, filepath.Join(data, "a.csv"), []byte("x\n1\n"))
	cases := []openCase{
		{"a folder", app, []string{data}, nil, app},
		{"a folder in the user's home", app, []string{"~/data"}, nil, app},
		{"the root", app, []string{filepath.VolumeName(base) + string(filepath.Separator)}, fileDenied, ""},
		{"a relative path", app, []string{"data"}, localpath.ErrPathForm, ""},
		{"another user's home", app, []string{"~nobody/data"}, localpath.ErrPathForm, ""},
		{"a network path", app, []string{"//server/share"}, localpath.ErrRefused, ""},
		{"a missing folder", app, []string{filepath.Join(base, "missing")}, fileDenied, ""},
		{"a file", app, []string{file}, fileDenied, ""},
		{"the database's folder", app, []string{db}, fileDenied, ""},
		{"GRAI's home", app, []string{home}, fileDenied, ""},
		{"a folder in GRAI's home", app, []string{mkdir(t, filepath.Join(home, "exports"))}, fileDenied, ""},
		{"a folder that holds GRAI's home", app, []string{base}, fileDenied, ""},
		{"the user's home", app, []string{"~"}, fileDenied, ""},
		{"the folder above the user's home", app, []string{filepath.Dir(user)}, fileDenied, ""},
	}
	for _, f := range sensitiveFolders(user) {
		cases = append(cases, openCase{f, app, []string{mkdir(t, f)}, errSensitive, ""})
	}
	if caseInsensitive(home) {
		cases = append(cases,
			openCase{"GRAI's home spelled in other case", app, []string{strings.ToUpper(home)}, fileDenied, ""},
			openCase{"the user's home spelled in other case", app, []string{strings.ToUpper(user)}, fileDenied, ""},
			openCase{"a sensitive folder spelled in other case", app, []string{strings.ToUpper(filepath.Join(user, ".ssh"))}, errSensitive, ""})
	}
	for _, c := range cases {
		checkOpen(t, s, c)
	}
	symlink(t, filepath.Join(base, "loop-b"), filepath.Join(base, "loop-a"))
	symlink(t, filepath.Join(base, "loop-a"), filepath.Join(base, "loop-b"))
	for _, c := range []openCase{
		{"a link to a folder", app, []string{symlink(t, data, filepath.Join(base, "data-link"))}, nil, app},
		{"a link to a network path", app, []string{symlink(t, "//server/share", filepath.Join(base, "share"))}, localpath.ErrRefused, ""},
		{"a link loop", app, []string{filepath.Join(base, "loop-a")}, localpath.ErrLink, ""},
		{"a link to the user's .ssh", app, []string{symlink(t, filepath.Join(user, ".ssh"), filepath.Join(base, "keys"))}, errSensitive, ""},
		{"a link to GRAI's home", app, []string{symlink(t, home, filepath.Join(base, "grai-link"))}, fileDenied, ""},
	} {
		checkOpen(t, s, c)
	}
	// The user's home is found by identity when the worker knows it by a
	// link: its real folder is refused too.
	realUser := mkdir(t, filepath.Join(base, "people", "me"))
	linkedUser := symlink(t, realUser, filepath.Join(base, "me"))
	t.Setenv(gpp.EnvWorkerUserHome, linkedUser)
	linked := testSession(linkedUser, home)
	for _, c := range []openCase{
		{"the real folder of a linked user's home", app, []string{realUser}, fileDenied, ""},
		{"the folder above the real one", app, []string{filepath.Dir(realUser)}, fileDenied, ""},
		{"a folder in a linked user's home", app, []string{mkdir(t, filepath.Join(realUser, "data"))}, nil, app},
		{"the .ssh of a linked user's home", app, []string{mkdir(t, filepath.Join(realUser, ".ssh"))}, errSensitive, ""},
	} {
		checkOpen(t, linked, c)
	}
}

// TestDuckDBSettingsWithoutTheUserHome checks a worker that was not told
// the user's home: "~" means nothing, and the sensitive roots are unknown,
// so every database file is refused.
func TestDuckDBSettingsWithoutTheUserHome(t *testing.T) {
	t.Setenv(gpp.EnvWorkerUserHome, "")
	home := t.TempDir()
	app := writeFile(t, filepath.Join(t.TempDir(), "app.duckdb"), duckBytes(t))
	if _, err := settings(connection("~/app.duckdb")); !refusedAs(err, localpath.ErrPathForm) {
		t.Fatalf("~ without a home: %v", err)
	}
	if _, err := opened(t, testSession("", home), connection(app)); !refusedAs(err, errSensitive) {
		t.Fatalf("a file without the roots: %v", err)
	}
	if _, err := opened(t, worker.Session{Home: home}, connection(app)); !refusedAs(err, errSensitive) {
		t.Fatalf("a session without the roots: %v", err)
	}
}

// probeResult is a connection test's result and its details.
type probeResult struct {
	Result   gpp.TestResult
	Writable bool
}

func probed(t *testing.T, s worker.Session, file string) probeResult {
	t.Helper()
	res := probe(t.Context(), s, gpp.TestParams{Connection: connection(file)})
	var details struct{ Writable bool }
	if res.OK {
		if err := json.Unmarshal(res.Details, &details); err != nil {
			t.Fatal(err)
		}
	}
	return probeResult{res, details.Writable}
}

// The connection test reads whether approved changes could write the
// database from the mode bits of the file and its folder, without opening
// the file for writing.
func TestDuckDBProbeWritability(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs mode bits that bind this user")
	}
	duck := duckBytes(t)
	user := userHome(t)
	s := testSession(user, t.TempDir())
	for _, c := range []struct {
		name            string
		file, folder    os.FileMode
		level           string
		writable, check bool
	}{
		{"a writable file in a writable folder", 0o644, 0o755, "WRITE", true, true},
		{"a read-only file", 0o444, 0o755, "READ", false, true},
		{"a writable file in a read-only folder", 0o644, 0o555, "READ", false, true},
	} {
		dir := t.TempDir()
		file := writeFile(t, filepath.Join(dir, "app.duckdb"), duck)
		if err := os.Chmod(file, c.file); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, c.folder); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(dir, 0o755) })
		got := probed(t, s, file)
		if !got.Result.OK || got.Result.Permissions == nil || got.Result.Permissions.Level != c.level || got.Writable != c.writable {
			t.Errorf("%s: %+v %+v %+v", c.name, got.Result, got.Result.Error, got.Result.Permissions)
		}
	}
}

// sandboxedProbe runs a connection test of file in a child process that
// macOS's sandbox keeps from writing anything in dir, as GRAI's sandbox
// keeps a worker without write grants.
func sandboxedProbe(t *testing.T, dir, file string) probeResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	profile := `(version 1)(allow default)(deny file-write* (subpath "` + realDir(t, dir) + `"))`
	cmd := exec.CommandContext(ctx, "/usr/bin/sandbox-exec", "-p", profile, os.Args[0], "-test.run=^TestDuckDBSandboxedProbeChild$")
	cmd.Env = append(os.Environ(), probeChild+"="+file)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("sandboxed probe: %v %s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if rest, ok := strings.CutPrefix(line, "RESULT "); ok {
			var v probeResult
			if err := json.Unmarshal([]byte(rest), &v); err != nil {
				t.Fatal(err)
			}
			return v
		}
	}
	t.Fatalf("no result from the sandboxed probe: %s", out)
	return probeResult{}
}

// TestDuckDBSandboxedProbeChild is sandboxedProbe's child.
func TestDuckDBSandboxedProbeChild(t *testing.T) {
	file := os.Getenv(probeChild)
	if file == "" {
		t.Skip("runs as the child of sandboxedProbe")
	}
	out, _ := json.Marshal(probed(t, testSession(worker.UserHome(), t.TempDir()), file))
	fmt.Println("RESULT " + string(out))
}

// In a worker that may not write the database's folder, the connection test
// still reads the database and tells from the mode bits that approved
// changes could write it.
func TestDuckDBProbeInTheSandbox(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("sandbox-exec is macOS's")
	}
	dir := t.TempDir()
	file := writeFile(t, filepath.Join(dir, "app.duckdb"), duckBytes(t))
	got := sandboxedProbe(t, dir, file)
	if !got.Result.OK || got.Result.Permissions == nil || got.Result.Permissions.Level != "WRITE" || !got.Writable {
		t.Fatalf("got %+v %+v %+v", got.Result, got.Result.Error, got.Result.Permissions)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("the probe changed the folder: %v %v", entries, err)
	}
}

func TestDuckDBSuggestPaths(t *testing.T) {
	duck := duckBytes(t)
	user := userHome(t)
	data := realDir(t, t.TempDir())
	s := testSession(user, t.TempDir())
	app := writeFile(t, filepath.Join(data, "app.duckdb"), duck)
	mine := writeFile(t, filepath.Join(user, "db", "mine.duckdb"), duck)
	keys := writeFile(t, filepath.Join(user, ".ssh", "app.duckdb"), duck)
	type row struct {
		name, file, value, note string
	}
	// refusal is the text of the refusal of a path.
	refusal := func(file string) string {
		t.Helper()
		_, err := worker.CheckPath(file, user)
		if err == nil {
			_, err = localpath.Resolve(file, localpath.FollowLocalLinks)
		}
		if !errors.Is(err, localpath.ErrRefused) {
			t.Fatalf("%s: expected a refusal, got %v", file, err)
		}
		return err.Error()
	}
	rows := []row{
		{"a full path", app, app, ""},
		{"a path in the user's home", "~/db/mine.duckdb", mine, ""},
		{"a file in a sensitive folder", keys, "", ""},
		{"a missing file", filepath.Join(data, "missing.duckdb"), "", ""},
		{"a relative path", "app.duckdb", "", refusal("app.duckdb")},
		{"a network path", "//server/share/app.duckdb", "", refusal("//server/share/app.duckdb")},
		{"a query string", app + "?x=1", "", fileDenied.Error()},
	}
	if p := fifo(t, filepath.Join(data, "pipe.duckdb")); p != "" {
		rows = append(rows, row{"a FIFO", p, "", ""})
	}
	check := func(r row) {
		t.Helper()
		done := make(chan gpp.Suggestions, 1)
		go func() { done <- suggest(t.Context(), s, gpp.SuggestParams{Connection: connection(r.file)}) }()
		var got gpp.Suggestions
		select {
		case got = <-done:
		case <-time.After(30 * time.Second):
			t.Fatalf("%s: suggest blocked", r.name)
		}
		field, offered := got.Fields["/file"]
		if offered != (r.value != "") || offered && (field.Value != r.value || len(field.Options) != 1 || field.Options[0].Value != r.value) {
			t.Errorf("%s: got %+v", r.name, got.Fields)
		}
		if note := strings.Join(got.Notes, " "); note != r.note {
			t.Errorf("%s: note %q, want %q", r.name, note, r.note)
		}
	}
	for _, r := range rows {
		check(r)
	}
	link := symlink(t, app, filepath.Join(data, "link.duckdb"))
	share := symlink(t, "//server/share/app.duckdb", filepath.Join(data, "share.duckdb"))
	for _, r := range []row{
		{"a link to an allowed file", link, link, ""},
		{"a link to a network path", share, "", refusal(share)},
	} {
		check(r)
	}
}

// A refused path is a setting to correct: classify names the "config" rule
// and says what to choose.
func TestDuckDBClassifyRefusedPaths(t *testing.T) {
	userHome(t)
	var policy gpp.PolicyView
	for _, file := range []string{"app.duckdb", "//server/share/app.duckdb"} {
		conn := connection(file)
		got := classify(gpp.ClassifyParams{Connection: conn, Call: gpp.ToolCall{Tool: query, Arguments: raw(obj{"sql": "SELECT 1"})}})
		_, err := settings(conn)
		if got.Kind != gpp.ClassificationDeny || got.RuleID != policy.Rule("config") || got.Reason != err.Error() || !errors.Is(err, localpath.ErrRefused) {
			t.Errorf("%s: %+v (%v)", file, got, err)
		}
	}
}
