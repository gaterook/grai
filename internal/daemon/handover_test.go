package daemon

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/autoupdate"
	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/version"
)

// fakeRelease says what a copy of this test executable is when it starts as
// `grai daemon --foreground`. It lies next to the copy.
type fakeRelease struct{ Version, Mode string }

const nextVersion = "99.0.0"

func init() {
	standIns = append(standIns, func() bool {
		if len(os.Args) != 3 || os.Args[1] != "daemon" || os.Args[2] != "--foreground" {
			return false
		}
		exe, err := os.Executable()
		if err != nil {
			os.Exit(9)
		}
		raw, err := os.ReadFile(exe + ".release")
		var rel fakeRelease
		if err != nil || json.Unmarshal(raw, &rel) != nil {
			fmt.Fprintln(os.Stderr, "no release", err)
			os.Exit(9)
		}
		home := os.Getenv("GRAI_HOME")
		cfg := RunConfig{HomeDir: home, DisableSandbox: true, DisableBackgroundUpdateCheck: true,
			testReady: func(d *Daemon) { d.gate.timing = autoupdate.Timing{} }}
		switch rel.Mode {
		case "exit":
			fmt.Fprintln(os.Stderr, "starting\nthe vault does not open")
			os.Exit(1)
		case "hang":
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

// installation is a home with a stand-in executable whose daemon runs.
type installation struct {
	Handover
	t          *testing.T
	next       string // the mode of the new release
	backs      int
	installErr error
	backErr    error
	onInstall  func()
}

func (in *installation) release(v, mode string) {
	in.t.Helper()
	raw, _ := json.Marshal(fakeRelease{v, mode})
	if err := os.WriteFile(in.Target+".release", raw, 0o600); err != nil {
		in.t.Fatal(err)
	}
}

func newInstallation(t *testing.T, next string) *installation {
	t.Helper()
	home := testHome(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), filepath.Base(self))
	if err := os.Link(self, target); err != nil {
		b, err := os.ReadFile(self)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	in := &installation{t: t, next: next}
	in.Handover = Handover{
		Home: home, Target: target, From: version.Version, To: nextVersion,
		Timing: autoupdate.Timing{Start: 5 * time.Second, Watch: 700 * time.Millisecond},
		Install: func() error {
			if in.onInstall != nil {
				in.onInstall()
			}
			if in.installErr != nil {
				return in.installErr
			}
			in.release(nextVersion, in.next)
			return nil
		},
		GoBack: func() error {
			in.backs++
			if in.backErr != nil {
				return in.backErr
			}
			in.release(version.Version, "ok")
			return nil
		},
	}
	in.release(version.Version, "ok")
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
		})
	}
}

// An answering daemon of the wrong version is no success either.
func TestHandoverRefusesAnotherVersion(t *testing.T) {
	in := newInstallation(t, "ok")
	in.Timing.Start = 3 * time.Second
	install := in.Install
	in.Install = func() error {
		err := install()
		in.release("98.0.0", "ok")
		return err
	}
	if res, err := in.Run(t.Context()); res != WentBack || err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Fatalf("%v %v", res, err)
	}
	if m := in.live(); m.Version != version.Version {
		t.Fatalf("%+v", m)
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
