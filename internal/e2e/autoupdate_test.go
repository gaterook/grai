package e2e

import (
	"bytes"
	"crypto/rsa"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/autoupdate"
	"github.com/gaterook/grai/internal/daemon"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/updater/updatertest"
)

// releaseServer is a feed whose newest release a test chooses.
type releaseServer struct {
	*httptest.Server
	key *rsa.PrivateKey

	mu       sync.Mutex
	files    map[string][]byte
	manifest []byte
	delay    time.Duration
}

func newReleaseServer(t *testing.T, key *rsa.PrivateKey) *releaseServer {
	t.Helper()
	s := &releaseServer{key: key, files: map[string][]byte{}}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		b, ok := s.files[strings.TrimPrefix(r.URL.Path, "/")]
		if r.URL.Path == "/manifest.json" {
			b, ok = s.manifest, s.manifest != nil
		}
		delay := s.delay
		s.mu.Unlock()
		if strings.Contains(r.URL.Path, "/grai-") {
			time.Sleep(delay)
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(s.Close)
	return s
}

// publish makes version v with this executable the newest release.
func (s *releaseServer) publish(t *testing.T, v string, bin []byte, key *rsa.PrivateKey) {
	t.Helper()
	name := updater.AssetName(v, runtime.GOOS, runtime.GOARCH)
	archive := updatertest.Archive(t, bin)
	sums := updatertest.Checksums(map[string][]byte{name: archive})
	manifest, err := json.Marshal(updater.ReleaseManifest{
		Version: v, ChecksumsURL: s.URL + "/" + v + "/checksums.txt", SignatureURL: s.URL + "/" + v + "/checksums.txt.sig",
		Assets: []updater.AssetInfo{{OS: runtime.GOOS, Arch: runtime.GOARCH, Name: name, URL: s.URL + "/" + v + "/" + name}},
	})
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[v+"/"+name], s.files[v+"/checksums.txt"] = archive, sums
	s.files[v+"/checksums.txt.sig"] = updatertest.Sign(t, sums, updatertest.Signer{ID: updatertest.TestKeyID, Key: key})
	s.manifest = manifest
}

// slow delays every archive.
func (s *releaseServer) slow(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delay = d
}

// computer is a person's computer with GRAI 1.0.0 as an installer leaves it.
// Its home folder is a temporary one: an update refreshes the AI apps there.
type computer struct {
	t               *testing.T
	bin, home, user string
	old             []byte
	env             []string
	releases        *releaseServer
	extra           map[string]string
}

func newComputer(t *testing.T, old []byte, key *rsa.PrivateKey) *computer {
	t.Helper()
	c := &computer{t: t, old: old, user: t.TempDir(), releases: newReleaseServer(t, key)}
	name := "grai"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	c.bin = filepath.Join(c.user, "bin", name)
	if err := os.MkdirAll(filepath.Dir(c.bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.bin, old, 0o755); err != nil {
		t.Fatal(err)
	}
	c.home = newIsolatedHome(t, c.bin)
	c.extra = map[string]string{
		"HOME": c.user, "USERPROFILE": c.user, "APPDATA": c.user, "LOCALAPPDATA": c.user, "XDG_CONFIG_HOME": c.user,
		"CODEX_HOME": filepath.Join(c.user, ".codex"), "CLAUDE_CONFIG_DIR": filepath.Join(c.user, ".claude"),
		"GRAI_NO_AUTO_UPDATE": "", "GRAI_UPDATE_URL": c.releases.URL + "/manifest.json", "GRAI_BASE_URL": "", "GRAI_REPO": "",
	}
	c.env = isolatedEnv(c.home, c.user)
	for k, v := range c.extra {
		c.env = setOrReplaceEnv(c.env, k, v)
	}
	c.run("clients", "refresh", "--from-installer", "--no-cli")
	return c
}

func (c *computer) run(args ...string) string {
	c.t.Helper()
	code, out, stderr := runCLI(c.t, c.bin, c.home, "", c.extra, args...)
	if code != 0 {
		c.t.Fatalf("%v: code %d out=%s err=%s", args, code, out, stderr)
	}
	return out
}

func (c *computer) app() *liveMCPClient {
	c.t.Helper()
	app := startLiveMCPWith(c.t, c.env, c.bin, "codex")
	app.Initialize("codex")
	return app
}

// asks is an app that refreshes its list of tools all the time, as a window does
// that stays open. It does not keep GRAI from updating.
func (c *computer) asks() {
	c.t.Helper()
	app := c.app()
	app.mu.Lock()
	in, out := app.stdin, app.stdout
	app.mu.Unlock()
	done := make(chan struct{})
	c.t.Cleanup(func() { close(done) })
	go func() { _, _ = io.Copy(io.Discard, out) }()
	go func() {
		for id := 1000; ; id++ {
			select {
			case <-done:
				return
			case <-time.After(300 * time.Millisecond):
			}
			if _, err := fmt.Fprintf(in, `{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"find_tools","arguments":{"offset":0,"limit":20}}}`+"\n", id); err != nil {
				return
			}
		}
	}()
}

func (c *computer) version(app *liveMCPClient) any {
	c.t.Helper()
	return toolStructured(c.t, app.CallTool("grai_status", nil))["version"]
}

// recheck makes the next look at the releases ask the server, as if hours had
// passed.
func (c *computer) recheck() {
	c.t.Helper()
	if err := os.Remove(filepath.Join(c.home, "run", "update-state.json")); err != nil && !os.IsNotExist(err) {
		c.t.Fatal(err)
	}
}

func (c *computer) live() daemon.Meta {
	c.t.Helper()
	m, err := daemon.ReadMeta(c.home)
	if err != nil {
		c.t.Fatal(err)
	}
	return m
}

// wait waits until the last automatic update ended like this, without any use
// of GRAI: every command and call would put the update off.
func (c *computer) wait(outcome autoupdate.Outcome, to string) autoupdate.State {
	c.t.Helper()
	var st autoupdate.State
	for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		var err error
		if st, err = autoupdate.Load(c.home); err != nil {
			c.t.Fatal(err)
		}
		if st.Outcome == outcome && st.To == to && st.Logged {
			return st
		}
	}
	log, _ := os.ReadFile(daemon.UpdateLogPath(c.home))
	c.t.Fatalf("no result %s %s: %+v\n%s", outcome, to, st, log)
	return st
}

// activity returns the version after each automatic update, newest last. Only
// GRAI's page shows these entries, so this reads the database.
func (c *computer) activity() (versions []string) {
	c.t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(c.home, "grai.db"))+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		c.t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT change_to FROM audit_setup_changes WHERE what = 'automatic-update' ORDER BY id`)
	if err != nil {
		c.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			c.t.Fatal(err)
		}
		versions = append(versions, v)
	}
	if err := rows.Err(); err != nil {
		c.t.Fatal(err)
	}
	return versions
}

// proved waits until the new release has worked long enough to delete the
// previous executable.
func (c *computer) proved() {
	c.t.Helper()
	for range 200 {
		if autoupdate.LoadUndo(c.home) == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	c.t.Fatal("the way back stays")
}

func (c *computer) installed(v, source string, bin []byte) {
	c.t.Helper()
	if st := updater.InspectInstallation(c.home); !st.InPlace || st.Record.Version != v || st.Record.Source != source {
		c.t.Fatalf("installation: %+v", st)
	}
	if got, err := os.ReadFile(c.bin); err != nil || !bytes.Equal(got, bin) {
		c.t.Fatalf("not the bytes of %s: %v", v, err)
	}
	entries, err := os.ReadDir(filepath.Dir(c.bin))
	if err != nil {
		c.t.Fatal(err)
	}
	for _, e := range entries {
		// Windows deletes a replaced executable once its last bridge ended.
		if e.Name() != filepath.Base(c.bin) && !strings.Contains(e.Name(), ".old-") {
			c.t.Fatalf("the update left %s", e.Name())
		}
	}
}

// Real executables, a real daemon and a real bridge, and nobody who does
// anything: GRAI updates itself, goes back from a release that does not start,
// and leaves a release alone that it does not trust.
func TestAutomaticUpdateE2E(t *testing.T) {
	getBuiltBinary(t)
	key := updatertest.NewKey(t)
	build := func(pkg, ldflags string) []byte {
		t.Helper()
		bin := filepath.Join(t.TempDir(), "grai.exe")
		cmd := exec.Command("go", "build", "-tags", "grai_e2e", "-trimpath", "-ldflags", "-s -w "+ldflags, "-o", bin, pkg)
		cmd.Dir = repoRootDir
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v %s", pkg, err, out)
		}
		data, err := os.ReadFile(bin)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	const pkg = "github.com/gaterook/grai/internal/version."
	grai := func(v string) []byte {
		return build("./cmd/grai", fmt.Sprintf("-X %s=%s -X %sCommit=release -X %sVersion=%s",
			updatertest.LdflagsVariable, updatertest.LdflagsValue(t, key), pkg, pkg, v))
	}
	old, next := grai("1.0.0"), grai("9.9.9")
	broken := build("./internal/e2e/testdata/brokengrai", "-X main.version=9.9.8")

	t.Run("updates", func(t *testing.T) {
		c := newComputer(t, old, key)
		c.releases.publish(t, "9.9.9", next, key)
		app := c.app()
		c.asks()
		before := c.live()
		if before.Version != "1.0.0" {
			t.Fatalf("%+v", before)
		}
		c.wait(autoupdate.Updated, "9.9.9")
		if after := c.live(); after.Version != "9.9.9" || after.Instance == before.Instance {
			t.Fatalf("%+v", after)
		}
		// The app goes on through the bridge that it had all the time.
		if v := c.version(app); v != "9.9.9" {
			t.Fatalf("the app reached GRAI %v", v)
		}
		c.proved()
		c.installed("9.9.9", updater.SourceUpdate, next)
		if out := c.run("status"); !strings.Contains(out, "Automatic updates are on. Updated to 9.9.9 today.") {
			t.Fatal(out)
		}
		if got := c.activity(); len(got) != 1 || got[0] != "9.9.9" {
			t.Fatalf("Activity: %q", got)
		}
	})

	t.Run("goes back", func(t *testing.T) {
		c := newComputer(t, old, key)
		c.releases.publish(t, "9.9.8", broken, key)
		app := c.app()
		st := c.wait(autoupdate.Returned, "9.9.8")
		if !strings.Contains(st.Reason, "this release is broken") {
			t.Fatalf("%+v", st)
		}
		if v := c.version(app); v != "1.0.0" {
			t.Fatalf("the app reached GRAI %v", v)
		}
		c.installed("1.0.0", updater.SourceInstall, old)
		if out := c.run("status"); !strings.Contains(out, "9.9.8 did not start, so GRAI went back to 1.0.0.") {
			t.Fatal(out)
		}
		// Not a second time, however idle GRAI is.
		same := c.live()
		time.Sleep(8 * time.Second)
		if now := c.live(); now.Instance != same.Instance {
			t.Fatal("tried the broken release again")
		}
		if got := c.activity(); len(got) != 1 || got[0] != "1.0.0" {
			t.Fatalf("Activity: %q", got)
		}
		// The next release is welcome. A real one appears after hours, when the
		// cached check is old.
		c.releases.publish(t, "9.9.9", next, key)
		c.run("stop")
		c.recheck()
		if v := c.version(app); v != "1.0.0" {
			t.Fatalf("the app started GRAI %v", v)
		}
		c.wait(autoupdate.Updated, "9.9.9")
		if v := c.version(app); v != "9.9.9" {
			t.Fatalf("the app reached GRAI %v", v)
		}
		c.proved()
		c.installed("9.9.9", updater.SourceUpdate, next)
	})

	t.Run("locked vault", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("permissions")
		}
		c := newComputer(t, old, key)
		c.releases.publish(t, "9.9.9", next, key)
		app := c.app()
		before := c.live()
		// The running GRAI has its key in memory. A new one could not read it now.
		// The update starts a little later, when GRAI is idle.
		vaultKey := filepath.Join(c.home, "vault", "master.key")
		if err := os.Chmod(vaultKey, 0); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(vaultKey, 0o600)
		st := c.wait(autoupdate.Failed, "9.9.9")
		if !strings.Contains(st.Reason, "GRAI 9.9.9 does not work on this computer now") || st.Bad("9.9.9") {
			t.Fatalf("%+v", st)
		}
		if now := c.live(); now.Instance != before.Instance || c.version(app) != "1.0.0" {
			t.Fatalf("stopped a GRAI that worked: %+v", now)
		}
		c.installed("1.0.0", updater.SourceInstall, old)
	})

	t.Run("uninstall", func(t *testing.T) {
		c := newComputer(t, old, key)
		c.releases.publish(t, "9.9.9", next, key)
		c.releases.slow(2 * time.Second)
		app := c.app()
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if st, _ := autoupdate.Load(c.home); st.Outcome == autoupdate.Installing {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("no update started")
			}
		}
		c.run("uninstall", "--purge")
		app.Close()
		time.Sleep(3 * time.Second)
		if entries, err := os.ReadDir(c.home); err == nil && len(entries) != 0 && (len(entries) != 1 || entries[0].Name() != "browser.log") {
			t.Fatalf("the update brought back %v", entries)
		}
		if entries, err := os.ReadDir(filepath.Dir(c.bin)); err != nil || len(entries) != 0 {
			t.Fatalf("the update left %v %v", entries, err)
		}
	})

	t.Run("uninstall during a manual update", func(t *testing.T) {
		c := newComputer(t, old, key)
		c.releases.publish(t, "9.9.9", next, key)
		c.releases.slow(3 * time.Second)
		c.run("daemon")
		done := make(chan string, 1)
		go func() {
			code, out, stderr := runCLI(t, c.bin, c.home, "", c.extra, "update", "--apply")
			done <- fmt.Sprintf("%d %s%s", code, out, stderr)
		}()
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if l, err := platform.TryUpdateLock(c.home); err != nil {
				break
			} else if l.Close(); time.Now().After(deadline) {
				t.Fatal("the update did not begin")
			}
		}
		// Neither command waits for the other for long.
		c.run("uninstall")
		select {
		case out := <-done:
			if strings.HasPrefix(out, "0 ") {
				t.Fatalf("installed while GRAI was being removed: %s", out)
			}
		case <-time.After(15 * time.Second):
			t.Fatal("the update still waits")
		}
	})

	t.Run("refuses", func(t *testing.T) {
		c := newComputer(t, old, key)
		c.releases.publish(t, "9.9.9", next, updatertest.NewKey(t))
		app := c.app()
		before := c.live()
		st := c.wait(autoupdate.Failed, "9.9.9")
		if !strings.Contains(st.Reason, "does not verify with any GRAI release key") || st.NotBefore.Before(time.Now().Add(50*time.Minute)) {
			t.Fatalf("%+v", st)
		}
		if now := c.live(); now.Instance != before.Instance || c.version(app) != "1.0.0" {
			t.Fatalf("a refused release restarted GRAI: %+v", now)
		}
		c.installed("1.0.0", updater.SourceInstall, old)
	})

	t.Run("turned off", func(t *testing.T) {
		c := newComputer(t, old, key)
		app := c.app()
		if err := daemon.CallCLIIfRunning(t.Context(), c.home, "update/automatic", map[string]bool{"on": false}, nil); err != nil {
			t.Fatal(err)
		}
		c.releases.publish(t, "9.9.9", next, key)
		c.run("stop")
		c.recheck()
		if v := c.version(app); v != "1.0.0" {
			t.Fatalf("GRAI %v", v)
		}
		before := c.live()
		time.Sleep(8 * time.Second)
		if now := c.live(); now.Instance != before.Instance {
			t.Fatal("updated although the person turned it off")
		}
		// By hand it still works, and the setting stays.
		out := c.run("update", "--apply")
		if !strings.Contains(out, "Updated GRAI v1.0.0 -> v9.9.9") {
			t.Fatal(out)
		}
		if out := c.run("status"); !strings.Contains(out, "Automatic updates are off.") {
			t.Fatal(out)
		}
	})
}
