package daemon

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/autoupdate"
	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/version"
)

// fakeRelease says what a copy of this test executable is when it starts as
// `grai daemon --foreground`. It is written behind the executable, so that a
// release is one file with bytes of its own.
type fakeRelease struct{ Version, Mode string }

const (
	nextVersion = "99.0.0"
	standInMark = "\nGRAI STAND-IN "
)

func readStandIn(exe string) (rel fakeRelease, err error) {
	f, err := os.Open(exe)
	if err != nil {
		return rel, err
	}
	defer f.Close()
	if _, err = f.Seek(-256, io.SeekEnd); err != nil {
		return rel, err
	}
	tail, err := io.ReadAll(f)
	if err != nil {
		return rel, err
	}
	_, raw, ok := strings.Cut(string(tail), standInMark)
	if !ok {
		return rel, errors.New("no stand-in")
	}
	return rel, json.Unmarshal([]byte(strings.TrimSpace(raw)), &rel)
}

func init() {
	standIns = append(standIns, func() bool {
		if len(os.Args) != 3 || os.Args[1] != "daemon" || os.Args[2] != "--foreground" {
			return false
		}
		exe, err := os.Executable()
		if err != nil {
			os.Exit(9)
		}
		rel, err := readStandIn(exe)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(9)
		}
		home := os.Getenv("GRAI_HOME")
		cfg := RunConfig{HomeDir: home, DisableSandbox: true, DisableBackgroundUpdateCheck: true,
			testReady: func(d *Daemon) { d.gate.timing = autoupdate.Timing{} }}
		switch rel.Mode {
		case "exit":
			fmt.Fprintln(os.Stderr, "starting\nthe vault does not open")
			os.Exit(1)
		case "hold":
			if _, err := platform.AcquireEngineLock(context.Background(), home, platform.EngineLockOptions{Role: "daemon", Instance: "deadcafe"}); err != nil {
				os.Exit(1)
			}
			time.Sleep(time.Hour)
		case "asked":
			os.Exit(0) // as after a signal during the start
		case "unlock":
			// It works, but loses its exclusive access again and again.
			cfg.testReady = func(d *Daemon) {
				d.gate.timing = autoupdate.Timing{}
				time.AfterFunc(300*time.Millisecond, func() { d.fail(platform.ErrEngineLockMoved) })
			}
		case "hang":
			_ = os.WriteFile(filepath.Join(home, "hang.pid"), []byte(strconv.Itoa(os.Getpid())), 0o600)
			time.Sleep(time.Hour)
		case "migrate", "migrate-hang":
			db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(home, "grai.db")))
			if err == nil {
				_, err = db.Exec(`CREATE TABLE next_release (id INTEGER); INSERT INTO schema_migrations(version, applied_at) VALUES (99, 0)`)
				_ = db.Close()
			}
			fmt.Fprintln(os.Stderr, "converted, then failed", err)
			if rel.Mode == "migrate-hang" {
				time.Sleep(time.Hour)
			}
			os.Exit(1)
		case "late":
			cfg.OnReady = func(Meta) { time.AfterFunc(300*time.Millisecond, func() { os.Exit(3) }) }
		}
		version.Version = rel.Version
		if err := Run(context.Background(), cfg); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return true
	})
}

func writeRelease(t *testing.T, path, v, mode string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(fakeRelease{v, mode})
	b = append(b, (standInMark + string(raw) + strings.Repeat(" ", 100))...)
	// Like an installer, never write into an executable that ran. macOS would
	// end the next process with it, because it remembers the old signature.
	if err := os.WriteFile(path+".new", b, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
}

func sha(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// installation is a home with an installed stand-in, which runs, and the next
// release beside it.
type installation struct {
	Handover
	t          *testing.T
	record     updater.InstallRecord
	undo       *autoupdate.Undo
	backs      int
	installErr error
	backErr    error
	onInstall  func()
}

func newInstallation(t *testing.T, mode string) *installation {
	t.Helper()
	home := testHome(t)
	in := &installation{t: t}
	target := filepath.Join(t.TempDir(), "grai.exe")
	staged := filepath.Join(filepath.Dir(target), ".grai-update-1.exe")
	previous := filepath.Join(filepath.Dir(target), ".grai-previous-1.exe")
	writeRelease(t, target, version.Version, "ok")
	writeRelease(t, previous, version.Version, "ok")
	writeRelease(t, staged, nextVersion, mode)
	rec, err := updater.RecordInstallation(home, updater.RecordRequest{Path: target, Version: version.Version, Source: updater.SourceInstall})
	if err != nil {
		t.Fatal(err)
	}
	in.record = rec
	in.undo = &autoupdate.Undo{From: version.Version, To: nextVersion, NewSum: sha(t, staged), Previous: previous, Installed: rec}
	in.Handover = Handover{
		Home: home, Target: target, From: version.Version, To: nextVersion,
		Timing: autoupdate.Timing{Start: 5 * time.Second, Watch: 700 * time.Millisecond, Silence: 3 * time.Second},
		Check:  func() error { return nil },
		Install: func(format string) error {
			if in.onInstall != nil {
				in.onInstall()
			}
			if in.installErr != nil {
				return in.installErr
			}
			in.undo.DataFormat = format
			if err := in.undo.Save(home); err != nil {
				return err
			}
			if err := updater.PutBinary(staged, in.undo.NewSum, target, rec.SHA256); err != nil {
				return err
			}
			_, err := updater.RecordInstallation(home, updater.RecordRequest{Path: target, Version: nextVersion, Source: updater.SourceUpdate})
			return err
		},
		GoBack: func(error) error {
			in.backs++
			if in.backErr != nil {
				return in.backErr
			}
			return in.undo.GoBack(home)
		},
	}
	if err := in.start(t.Context(), version.Version); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := Stop(context.Background(), home, false); err != nil {
			t.Error(err)
		}
	})
	return in
}

// inPlace checks the executable, its record and the way back.
func (in *installation) inPlace(v string, undo bool) {
	in.t.Helper()
	rel, err := readStandIn(in.Target)
	if err != nil || rel.Version != v {
		in.t.Fatalf("in place: %+v %v, want %s", rel, err, v)
	}
	if st := updater.InspectInstallation(in.Home); !st.InPlace || st.Record.Version != v {
		in.t.Fatalf("record: %+v, want %s", st, v)
	}
	if got := autoupdate.LoadUndo(in.Home) != nil; got != undo {
		in.t.Fatalf("a way back: %t, want %t", got, undo)
	}
}

// live returns the running daemon, or an empty Meta.
func (in *installation) live() Meta {
	in.t.Helper()
	m, alive, err := probeDaemon(in.t.Context(), in.Home)
	if err != nil {
		in.t.Fatal(err)
	}
	if !alive {
		return Meta{}
	}
	return m
}

// noneHangs checks that a release that hung is not left behind as a process.
func (in *installation) noneHangs() {
	in.t.Helper()
	raw, err := os.ReadFile(filepath.Join(in.Home, "hang.pid"))
	if err != nil {
		return // This release does not hang.
	}
	pid, err := strconv.Atoi(string(raw))
	if err != nil {
		in.t.Fatal(err)
	}
	for range 100 {
		if platform.ProcessExited(pid) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	in.t.Fatalf("process %d still hangs", pid)
}

func (in *installation) engineFree() {
	in.t.Helper()
	if h, held, err := platform.EngineLockHolder(in.Home); err != nil || held {
		in.t.Fatalf("a daemon still has the home open: %+v %v", h, err)
	}
}

func TestHandoverToAWorkingRelease(t *testing.T) {
	in := newInstallation(t, "ok")
	before := in.live()
	if res, err := in.Run(t.Context()); res != HandedOver || err != nil {
		t.Fatalf("%v %v", res, err)
	}
	if m := in.live(); m.Version != nextVersion || m.Instance == before.Instance || in.backs != 0 {
		t.Fatalf("%+v, went back %d times", m, in.backs)
	}
	in.inPlace(nextVersion, true) // the way back stays for a while
}

// A release whose daemon does not become healthy is replaced by the previous
// one, once, and no process of it stays.
func TestHandoverGoesBackOnce(t *testing.T) {
	for _, tc := range []struct{ mode, want string }{
		{"exit", "GRAI 99.0.0 stopped at its start: the vault does not open"},
		{"hang", "GRAI 99.0.0 did not answer within 3s"},
		{"late", "GRAI 99.0.0 stopped right after its start"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			in := newInstallation(t, tc.mode)
			in.Timing.Start = 3 * time.Second
			res, err := in.Run(t.Context())
			if res != WentBack || err == nil || err.Error() != tc.want {
				t.Fatalf("%v %v, want %q", res, err, tc.want)
			}
			if m := in.live(); m.Version != version.Version || in.backs != 1 {
				t.Fatalf("%+v, went back %d times", m, in.backs)
			}
			in.inPlace(version.Version, false)
			in.noneHangs()
		})
	}
}

// Somebody installs another GRAI at the same moment. It works, so it stays, and
// the update neither stops it nor goes back over it.
func TestHandoverLeavesAnotherInstallationAlone(t *testing.T) {
	in := newInstallation(t, "ok")
	install := in.Install
	in.Install = func(format string) error {
		err := install(format)
		writeRelease(t, in.Target, "98.0.0", "ok")
		return err
	}
	res, err := in.Run(t.Context())
	if res != NotNow || err == nil || err.Error() != "GRAI 98.0.0 was installed meanwhile" || in.backs != 0 {
		t.Fatalf("%v %v", res, err)
	}
	if m := in.live(); m.Version != "98.0.0" {
		t.Fatalf("%+v", m)
	}

	// The same before the swap: the update cannot replace a changed file, and
	// what it starts again is the other GRAI.
	in = newInstallation(t, "ok")
	in.onInstall = func() { writeRelease(t, in.Target, "98.0.0", "ok") }
	if res, err := in.Run(t.Context()); res != NotInstalled || err == nil || !strings.Contains(err.Error(), "has changed") {
		t.Fatalf("%v %v", res, err)
	}
	if m := in.live(); m.Version != "98.0.0" {
		t.Fatalf("%+v", m)
	}
}

// The check comes before the daemon stops.
func TestHandoverChecksFirst(t *testing.T) {
	in := newInstallation(t, "ok")
	before := in.live()
	in.Check = func() error { return errors.New("the installed GRAI has changed") }
	if res, err := in.Run(t.Context()); res != NotInstalled || err == nil {
		t.Fatalf("%v %v", res, err)
	}
	if m := in.live(); m.Instance != before.Instance {
		t.Fatal("stopped the daemon for nothing")
	}
}

func (in *installation) waitFor(v string) Meta {
	for range 300 {
		if m, alive, err := probeDaemon(context.Background(), in.Home); err == nil && alive && m.Version == v {
			return m
		}
		time.Sleep(20 * time.Millisecond)
	}
	in.t.Errorf("%s did not start", v)
	return Meta{}
}

// If neither release starts, that says nothing against the new one.
func TestHandoverBlamesNobodyWhenBothFail(t *testing.T) {
	in := newInstallation(t, "exit")
	goBack := in.GoBack
	in.GoBack = func(failure error) error {
		err := goBack(failure)
		writeRelease(t, in.Target, version.Version, "exit")
		return err
	}
	res, err := in.Run(t.Context())
	if res != NotInstalled || err == nil || !strings.Contains(err.Error(), "GRAI "+version.Version+" does not start at the moment either") {
		t.Fatalf("%v %v", res, err)
	}
	in.engineFree()
}

// The end of a session can stop the new daemon while it starts. That says
// nothing about the release.
func TestHandoverNeedsAVerdict(t *testing.T) {
	in := newInstallation(t, "asked")
	res, err := in.Run(t.Context())
	if res != NotInstalled || err == nil || IsVerdict(err) {
		t.Fatalf("%v %v", res, err)
	}
	if m := in.live(); m.Version != version.Version {
		t.Fatalf("%+v", m)
	}
	in.inPlace(version.Version, false)

	in = newInstallation(t, "unlock")
	if res, err := in.Run(t.Context()); res != WentBack || !IsVerdict(err) || !strings.Contains(err.Error(), "stopped right after its start") {
		t.Fatalf("a daemon that ends itself: %v %v", res, err)
	}
}

// Data that the new release converted never goes back to the previous one.
func TestHandoverNeverGoesBackOnConvertedData(t *testing.T) {
	for _, mode := range []string{"migrate", "migrate-hang"} {
		t.Run(mode, func(t *testing.T) {
			in := newInstallation(t, mode)
			in.Timing.Start = 2 * time.Second
			res, err := in.Run(t.Context())
			if res != NoWayBack || err == nil || !strings.Contains(err.Error(), "already converted GRAI's data, so GRAI did not go back to "+version.Version) {
				t.Fatalf("%v %v", res, err)
			}
			if m := in.live(); m.Version != "" || in.backs != 0 {
				t.Fatalf("%+v, went back %d times", m, in.backs)
			}
			in.engineFree()
		})
	}
}

func TestHandoverSaysWhenItCannotGoBack(t *testing.T) {
	in := newInstallation(t, "exit")
	in.backErr = errors.New("the disk is gone")
	res, err := in.Run(t.Context())
	if res != NoWayBack || err == nil || !strings.Contains(err.Error(), "GRAI could not put "+version.Version+" back: the disk is gone") {
		t.Fatalf("%v %v", res, err)
	}
	in.engineFree()
}

func TestHandoverRestartsAfterAFailedInstall(t *testing.T) {
	in := newInstallation(t, "ok")
	before := in.live()
	in.installErr = errors.New("no space left")
	if res, err := in.Run(t.Context()); res != NotInstalled || err == nil || err.Error() != "no space left" {
		t.Fatalf("%v %v", res, err)
	}
	if m := in.live(); m.Version != version.Version || m.Instance == before.Instance {
		t.Fatalf("%+v", m)
	}
}

func TestHandoverLeavesABusyOrOtherGRAIAlone(t *testing.T) {
	in := newInstallation(t, "ok")
	before := in.live()
	installed := false
	in.onInstall = func() { installed = true }
	if err := CallCLIIfRunning(t.Context(), in.Home, "connections/draft", ops.CreateDraftRequest{Type: "postgres", Name: "half-done"}, nil); err != nil {
		t.Fatal(err)
	}
	if res, err := in.Run(t.Context()); res != NotNow || err == nil || !strings.Contains(err.Error(), "a connection is being prepared") {
		t.Fatalf("busy: %v %v", res, err)
	}
	in.From = "0.0.1"
	if res, err := in.Run(t.Context()); res != NotNow || err == nil {
		t.Fatalf("another version: %v %v", res, err)
	}
	if m := in.live(); m.Instance != before.Instance || installed {
		t.Fatalf("%+v, installed %t", m, installed)
	}
	if _, err := Stop(t.Context(), in.Home, false); err != nil {
		t.Fatal(err)
	}
	in.From = version.Version
	if res, err := in.Run(t.Context()); res != NotNow || err == nil || installed {
		t.Fatalf("stopped: %v %v", res, err)
	}
	if m := in.live(); m.Version != "" {
		t.Fatal("started a daemon that nobody used")
	}
}

// An AI app keeps its bridge through the update, also when GRAI goes back. What
// it sends while no daemon runs waits, and every request gets one answer.
func TestBridgeLivesThroughAHandover(t *testing.T) {
	for _, tc := range []struct {
		mode string
		want HandoverResult
	}{{"ok", HandedOver}, {"exit", WentBack}} {
		t.Run(tc.mode, func(t *testing.T) {
			in := newInstallation(t, tc.mode)
			inR, inW := io.Pipe()
			outR, outW := io.Pipe()
			done := make(chan error, 1)
			go func() { done <- ProxyMCPStdio(t.Context(), in.Home, in.Target, "codex", "default", inR, outW) }()
			answers := make(chan map[string]any, 16)
			go func() {
				br := bufio.NewReader(outR)
				for {
					line, err := br.ReadBytes('\n')
					if err != nil {
						return
					}
					var a map[string]any
					if json.Unmarshal(line, &a) == nil && a["id"] != nil {
						answers <- a
					}
				}
			}()
			send := func(id int, method string, params any) {
				raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
				if _, err := inW.Write(append(raw, '\n')); err != nil {
					t.Error(err)
				}
			}
			answer := func(id int) map[string]any {
				t.Helper()
				select {
				case a := <-answers:
					if int(a["id"].(float64)) != id || a["error"] != nil {
						t.Fatalf("answer to %d: %v", id, a)
					}
					return a["result"].(map[string]any)
				case <-time.After(15 * time.Second):
					t.Fatalf("no answer to %d", id)
				}
				return nil
			}
			call := func(id int, name string, args any) {
				send(id, "tools/call", map[string]any{"name": name, "arguments": args})
			}
			send(1, "initialize", map[string]any{"protocolVersion": "2026-07-28", "clientInfo": map[string]any{"name": "codex"}})
			answer(1)

			// No daemon runs in this moment. Neither call may get lost, fail or
			// run twice. GRAI would not repeat the second one by itself.
			in.onInstall = func() {
				call(2, "grai_status", map[string]any{})
				call(3, "create_connection_draft", map[string]any{"name": "during", "type": "postgres", "env": "dev", "config": map[string]any{}})
			}
			if res, err := in.Run(t.Context()); res != tc.want {
				t.Fatalf("%v %v", res, err)
			}
			if a := answer(2); a["isError"] == true {
				t.Fatalf("status: %v", a)
			}
			if a := answer(3); a["isError"] == true {
				t.Fatalf("draft: %v", a)
			}
			call(4, "grai_status", map[string]any{})
			want := nextVersion
			if tc.want == WentBack {
				want = version.Version
			}
			if s, _ := answer(4)["structuredContent"].(map[string]any); s["version"] != want {
				t.Fatalf("answered by %v, want %s", s["version"], want)
			}
			select {
			case a := <-answers:
				t.Fatalf("answered twice: %v", a)
			case err := <-done:
				t.Fatalf("the bridge ended: %v", err)
			case <-time.After(200 * time.Millisecond):
			}
			_ = inW.Close()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}
