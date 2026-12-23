package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/localpath"
	shared "github.com/gaterook/grai/internal/worker"
	"golang.org/x/crypto/ssh"
)

// TestMain gives the workers of a test run, in this process and in the
// child processes that inherit its environment, a temporary user's home, as
// the core passes the real one to the worker process. The checks of the
// sensitive roots then never depend on the real home. A child started as
// the worker keeps the home it was given.
func TestMain(m *testing.M) {
	for _, child := range []string{"GRAI_SQL_TEST_CHILD", "GRAI_SQL_TEST_MAIN", "GRAI_SQL_TEST_PRINTS"} {
		if os.Getenv(child) != "" {
			os.Exit(m.Run())
		}
	}
	home, err := os.MkdirTemp("", "grai-sql-user-")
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

// testFiles returns the file rules of a worker whose GRAI home is home and
// whose user's home is a new temporary folder.
func testFiles(t *testing.T, home string) files {
	t.Helper()
	return newFiles(t.TempDir(), home)
}

// mkfifo makes a FIFO, on systems that have them (files_unix_test.go).
var mkfifo func(path string) error

// errSensitive stands for any *localpath.SensitiveError in the tables below.
var errSensitive = errors.New("a sensitive root or name")

// refusedAs reports whether err is what a table row wants: nil, a refusal of
// package localpath, wrapped for its public message, or a worker error.
func refusedAs(err, want error) bool {
	var refused *shared.PathError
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

// writeFile writes data to path, making its folders.
func writeFile(t *testing.T, path, data string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeSQLiteHeader writes a file that starts as a SQLite database does,
// which is all sqliteFile reads of it.
func writeSQLiteHeader(t *testing.T, path string) string {
	t.Helper()
	return writeFile(t, path, "SQLite format 3\x00"+strings.Repeat("\x00", 84))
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

// fifo makes a FIFO at path, or returns "" where there are none.
func fifo(t *testing.T, path string) string {
	t.Helper()
	if mkfifo == nil {
		return ""
	}
	if err := mkfifo(path); err != nil {
		t.Fatal(err)
	}
	return path
}

// sensitiveFolders are folders in a fake user's home whose files are never
// opened as databases: keys, an AI client's settings, browser profiles,
// programs that start automatically and key chains.
func sensitiveFolders(user string) []string {
	folders := []string{".ssh", ".claude", ".mozilla/firefox/abc.default", ".aws/sso"}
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

// unblocked runs f and fails the test when it does not return in time, as a
// FIFO opened for reading would block.
func unblocked[T any](t *testing.T, f func() (T, error)) (T, error) {
	t.Helper()
	type result struct {
		v   T
		err error
	}
	done := make(chan result, 1)
	go func() {
		v, err := f()
		done <- result{v, err}
	}()
	select {
	case r := <-done:
		return r.v, r.err
	case <-time.After(10 * time.Second):
		t.Fatal("the call blocked")
	}
	var zero T
	return zero, nil
}

// fileCase is a row of the tables below.
type fileCase struct {
	name, path string
	want       error
	// real is the file a path that is allowed leads to.
	real string
}

func TestSQLiteFileChokePoint(t *testing.T) {
	user, home, data := t.TempDir(), t.TempDir(), t.TempDir()
	at := newFiles(user, home)
	app := writeSQLiteHeader(t, filepath.Join(data, "app.db"))
	writeSQLiteHeader(t, filepath.Join(user, "data", "mine.db"))
	empty := writeFile(t, filepath.Join(data, "empty.db"), "")
	hard := writeSQLiteHeader(t, filepath.Join(data, "one.db"))
	text := writeFile(t, filepath.Join(data, "text.db"), "not a database, and long enough to read")
	folder := filepath.Join(data, "folder.db")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(home, "grai.db"), "")
	private := writeSQLiteHeader(t, filepath.Join(home, "backups", "app.db"))
	victim := writeFile(t, filepath.Join(data, "victim"), "keep")
	siblings := map[string]string{}
	for _, name := range []string{"wal-link", "journal-folder", "shm-fifo", "wal-hard", "regular"} {
		siblings[name] = writeSQLiteHeader(t, filepath.Join(data, name+".db"))
	}
	if err := os.Mkdir(siblings["journal-folder"]+"-journal", 0o700); err != nil {
		t.Fatal(err)
	}
	hardlink(t, victim, siblings["wal-hard"]+"-wal")
	writeFile(t, siblings["regular"]+"-wal", "")
	writeFile(t, siblings["regular"]+"-shm", "")
	cases := []fileCase{
		{"a full path", app, nil, app},
		{"a path in the user's home", "~/data/mine.db", nil, filepath.Join(user, "data", "mine.db")},
		{"an empty file", empty, nil, empty},
		{"regular files beside it", siblings["regular"], nil, siblings["regular"]},
		{"a relative path", "app.db", localpath.ErrPathForm, ""},
		{"another user's home", "~nobody/app.db", localpath.ErrPathForm, ""},
		{"a network path", "//server/share/app.db", localpath.ErrRefused, ""},
		{"a second name", hardlink(t, hard, filepath.Join(data, "two.db")), localpath.ErrHardLink, ""},
		{"a missing file", filepath.Join(data, "missing.db"), errFile, ""},
		{"a folder", folder, errFile, ""},
		{"not a database", text, errFile, ""},
		{"GRAI's database", filepath.Join(home, "grai.db"), errFile, ""},
		{"a file in GRAI's home", private, errFile, ""},
		{"a folder beside it", siblings["journal-folder"], errFile, ""},
		{"a second name beside it", siblings["wal-hard"], errFile, ""},
		{"a name that browsers use", writeSQLiteHeader(t, filepath.Join(data, "Cookies")), errSensitive, ""},
	}
	for _, f := range sensitiveFolders(user) {
		cases = append(cases, fileCase{"a file in " + f, writeSQLiteHeader(t, filepath.Join(f, "app.db")), errSensitive, ""})
	}
	if p := fifo(t, filepath.Join(data, "pipe.db")); p != "" {
		fifo(t, siblings["shm-fifo"]+"-shm")
		cases = append(cases, fileCase{"a FIFO", p, errFile, ""}, fileCase{"a FIFO beside it", siblings["shm-fifo"], errFile, ""})
	}
	check := func(c fileCase) {
		t.Helper()
		got, err := unblocked(t, func() (string, error) { return sqliteFile(c.path, at) })
		if !refusedAs(err, c.want) {
			t.Errorf("%s (%s): got %q, %v; want %v", c.name, c.path, got, err, c.want)
			return
		}
		if c.want == nil {
			if want, _ := filepath.EvalSymlinks(c.real); got != want {
				t.Errorf("%s: got %q, want the real path %q", c.name, got, want)
			}
			return
		}
		// The person and the model see the refusal's own text.
		want := errFile.Error()
		if errors.Is(err, localpath.ErrRefused) {
			want = err.Error()
			if !strings.HasPrefix(want, "GRAI ") && !strings.HasPrefix(want, "Use a full path") {
				t.Errorf("%s: unexpected refusal text %q", c.name, want)
			}
		}
		if got := publicError(err); got != want {
			t.Errorf("%s: public message %q, want %q", c.name, got, want)
		}
	}
	for _, c := range cases {
		check(c)
	}
	// Links last: a system without them skips only these.
	symlink(t, filepath.Join(data, "loop-a.db"), filepath.Join(data, "loop-b.db"))
	symlink(t, victim, siblings["wal-link"]+"-wal")
	for _, c := range []fileCase{
		{"a link to an allowed file", symlink(t, app, filepath.Join(data, "link.db")), nil, app},
		{"a link to a network path", symlink(t, "//server/share/app.db", filepath.Join(data, "share.db")), localpath.ErrRefused, ""},
		{"a link loop", symlink(t, filepath.Join(data, "loop-b.db"), filepath.Join(data, "loop-a.db")), localpath.ErrLink, ""},
		{"a link into a sensitive folder", symlink(t, filepath.Join(user, ".ssh", "app.db"), filepath.Join(data, "keys.db")), errSensitive, ""},
		{"a link into GRAI's home", symlink(t, private, filepath.Join(data, "private.db")), errFile, ""},
		{"a link beside it", siblings["wal-link"], errFile, ""},
	} {
		check(c)
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "keep" {
		t.Fatalf("the file behind a sibling changed: %q %v", b, err)
	}
}

// Without the user's home, the sensitive roots are unknown and every file is
// refused.
func TestSQLiteFileWithoutTheUserHome(t *testing.T) {
	home, data := t.TempDir(), t.TempDir()
	app := writeSQLiteHeader(t, filepath.Join(data, "app.db"))
	if _, err := sqliteFile(app, newFiles("", home)); !refusedAs(err, errSensitive) {
		t.Fatalf("got %v", err)
	}
	if _, err := sqliteFile("~/app.db", newFiles("", home)); !refusedAs(err, localpath.ErrPathForm) {
		t.Fatalf("got %v", err)
	}
}

func TestSQLiteSuggestNarrowed(t *testing.T) {
	user, home := t.TempDir(), t.TempDir()
	w := &worker{files: newFiles(user, home)}
	data := filepath.Join(user, "data")
	app := writeSQLiteHeader(t, filepath.Join(data, "app.db"))
	plain := writeSQLiteHeader(t, filepath.Join(data, "plain.sqlite"))
	writeSQLiteHeader(t, filepath.Join(data, ".secret.db"))
	writeFile(t, filepath.Join(data, "notes.txt"), "")
	writeFile(t, filepath.Join(data, "text.db"), "not a database, and long enough to read")
	hardlink(t, writeSQLiteHeader(t, filepath.Join(data, "one.db")), filepath.Join(data, "two.db"))
	if err := os.Mkdir(filepath.Join(data, "folder.db"), 0o700); err != nil {
		t.Fatal(err)
	}
	fifo(t, filepath.Join(data, "pipe.db"))
	top := writeSQLiteHeader(t, filepath.Join(user, "top.db"))
	writeSQLiteHeader(t, filepath.Join(home, "backups", "app.db"))
	for _, f := range sensitiveFolders(user) {
		writeSQLiteHeader(t, filepath.Join(f, "app.db"))
	}
	suggest := func(file string) []string {
		t.Helper()
		conn := gpp.ConnectionConfig{Type: "sqlite", Config: json.RawMessage(`{"connection":{"file":` + strconv.Quote(file) + `}}`)}
		p := gpp.SuggestParams{Connection: conn, Scope: gpp.SuggestScopeLocal}
		out, _ := unblocked(t, func() (gpp.Suggestions, error) { return w.sqliteSuggest(t.Context(), p), nil })
		var values []string
		for _, o := range out.Fields["/connection/file"].Options {
			values = append(values, o.Value)
		}
		return values
	}
	cases := []struct {
		name, file string
		want       []string
	}{
		{"the folder of a chosen file", app, []string{app, plain}},
		{"a folder", data, []string{app, plain}},
		{"a folder in the user's home", "~/data", []string{app, plain}},
		{"the user's home, which is not listed below it", "~/x.db", []string{top}},
		{"a network path", "//server/share/x.db", nil},
		{"a relative path", "data/x.db", nil},
		{"GRAI's home", filepath.Join(home, "backups", "x.db"), nil},
	}
	for _, f := range sensitiveFolders(user) {
		cases = append(cases, struct {
			name, file string
			want       []string
		}{"the folder " + f, filepath.Join(f, "x.db"), nil})
	}
	for _, c := range cases {
		if got := suggest(c.file); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
		// A folder nothing is offered from is not even listed: its names
		// stay unread.
		if _, _, _, listed := w.suggestFolder(c.file); listed != (c.want != nil) {
			t.Errorf("%s: listed %t", c.name, listed)
		}
	}
	// A link to a sensitive folder is listed as that folder: never.
	keys := symlink(t, filepath.Join(user, ".ssh"), filepath.Join(user, "keys"))
	if got := suggest(filepath.Join(keys, "x.db")); got != nil {
		t.Errorf("a link to .ssh: got %q", got)
	}
	if _, _, _, listed := w.suggestFolder(filepath.Join(keys, "x.db")); listed {
		t.Error("a link to .ssh was listed")
	}
	// A link to a database is not offered: the file itself is.
	symlink(t, app, filepath.Join(data, "link.db"))
	if got := suggest(data); !slices.Equal(got, []string{app, plain}) {
		t.Errorf("a folder with a link: got %q", got)
	}
}

// writeKey writes an unencrypted OpenSSH private key to path.
func writeKey(t *testing.T, path string) string {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, path, string(pem.EncodeToMemory(block)))
}

func TestSQLTunnelKeyPath(t *testing.T) {
	user, home, data := t.TempDir(), t.TempDir(), t.TempDir()
	w := &worker{files: newFiles(user, home)}
	key := writeKey(t, filepath.Join(user, ".ssh", "id_ed25519"))
	other := writeKey(t, filepath.Join(data, "id_other"))
	large := writeFile(t, filepath.Join(data, "large"), strings.Repeat("x", 1<<20+1))
	cases := []fileCase{
		// Keys belong in credential folders: the sensitive roots do not
		// apply to them, nor does the rule on second names.
		{"a key in the user's .ssh", "~/.ssh/id_ed25519", nil, ""},
		{"a full path", other, nil, ""},
		{"a second name", hardlink(t, other, filepath.Join(data, "id_alias")), nil, ""},
		{"a relative path", "id_ed25519", localpath.ErrPathForm, ""},
		{"another user's home", "~nobody/.ssh/id_ed25519", localpath.ErrPathForm, ""},
		{"a network path", "//server/share/id_ed25519", localpath.ErrRefused, ""},
		{"a missing file", filepath.Join(data, "missing"), errCredentials, ""},
		{"a folder", data, errCredentials, ""},
		{"a large file", large, errCredentials, ""},
	}
	if p := fifo(t, filepath.Join(data, "pipe")); p != "" {
		cases = append(cases, fileCase{"a FIFO", p, errCredentials, ""})
	}
	check := func(c fileCase) {
		t.Helper()
		opts := tunnelOptions{Host: "db.example.test", Username: "reader"}
		opts.Credentials.Method, opts.Credentials.PrivateKeyPath = "privateKeyFile", c.path
		auth, err := unblocked(t, func() (ssh.AuthMethod, error) { return w.tunnelAuth(t.Context(), gpp.ExecuteParams{}, opts) })
		if !refusedAs(err, c.want) || (c.want == nil) != (auth != nil) {
			t.Errorf("%s (%s): got %v, %v; want %v", c.name, c.path, auth, err, c.want)
			return
		}
		if errors.Is(err, localpath.ErrRefused) && publicError(err) != err.Error() {
			t.Errorf("%s: public message %q", c.name, publicError(err))
		}
	}
	for _, c := range cases {
		check(c)
	}
	symlink(t, filepath.Join(data, "id_loop_a"), filepath.Join(data, "id_loop_b"))
	for _, c := range []fileCase{
		{"a link to a key", symlink(t, key, filepath.Join(data, "id_link")), nil, ""},
		{"a link to a network path", symlink(t, "//server/share/id", filepath.Join(data, "id_share")), localpath.ErrRefused, ""},
		{"a link loop", symlink(t, filepath.Join(data, "id_loop_b"), filepath.Join(data, "id_loop_a")), localpath.ErrLink, ""},
	} {
		check(c)
	}
}
