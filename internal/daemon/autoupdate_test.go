package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/autoupdate"
	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/vault"
	"github.com/gaterook/grai/internal/version"
	"github.com/gaterook/grai/internal/web"
)

// schedule is an automatic with a fake clock, release server and update
// process.
type schedule struct {
	*automatic
	t        *testing.T
	clock    time.Time
	latest   string
	checkErr error
	checks   int
	off      error
	on       bool
	hold     bool
	inUse    string
	shown    string
	logged   []autoupdate.State
	started  []string
	finish   chan struct{}
	locked   bool
	altered  string
}

func newSchedule(t *testing.T) *schedule {
	t.Helper()
	t.Setenv("GRAI_NO_AUTO_UPDATE", "")
	s := &schedule{t: t, clock: time.Unix(1_800_000_000, 0), latest: "1.1.0", on: true, finish: make(chan struct{})}
	s.automatic = &automatic{
		home: t.TempDir(), self: updater.Build{Version: "1.0.0", Commit: "abc1234"}, timing: autoupdate.DefaultTiming(),
		now: func() time.Time { return s.clock }, spread: func() time.Duration { return 7 * time.Minute },
		check: func(context.Context) (updater.CheckResult, error) {
			s.checks++
			if s.checkErr != nil {
				return updater.CheckResult{}, s.checkErr
			}
			return updater.CheckResult{LatestVersion: "v" + s.latest, UpdateAvailable: updater.CompareSemver(s.latest, "1.0.0") > 0}, nil
		},
		allowed: func(string) error { return s.off },
		enabled: func(context.Context) (bool, error) { return s.on, nil },
		held:    func() bool { return s.hold },
		busy:    func(context.Context) string { return s.inUse },
		setOff:  func(reason string) { s.shown = reason },
		record: func(_ context.Context, st autoupdate.State) error {
			s.logged = append(s.logged, st)
			return nil
		},
		start: func(next string) (func() error, error) {
			s.started = append(s.started, next)
			return func() error { <-s.finish; return nil }, nil
		},
		changed: func() string { return s.altered },
		lock:    func() (func(), bool) { return func() {}, !s.locked },
	}
	return s
}

func (s *schedule) after(d time.Duration) *schedule {
	s.t.Helper()
	s.clock = s.clock.Add(d)
	s.tick(s.t.Context())
	return s
}

func (s *schedule) wantStarts(n int) {
	s.t.Helper()
	if len(s.started) != n {
		s.t.Fatalf("started %v, want %d", s.started, n)
	}
}

// ended lets the update process end and waits until the daemon noticed.
func (s *schedule) ended() {
	s.t.Helper()
	close(s.finish)
	for range 200 {
		if !s.busyUpdating() {
			s.finish = make(chan struct{})
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	s.t.Fatal("the daemon did not notice the end of the update process")
}

func TestUpdateStartsOnceWhenIdle(t *testing.T) {
	s := newSchedule(t)
	s.after(0).after(6 * time.Minute).wantStarts(0) // the random wait
	s.after(time.Minute).wantStarts(1)
	if s.started[0] != "1.1.0" {
		t.Fatal(s.started)
	}
	s.after(time.Hour).wantStarts(1) // one at a time
	s.ended()
	s.after(time.Minute).wantStarts(1) // the daemon is still here: GRAI was in use
	s.after(s.timing.Retry).wantStarts(2)
	s.ended()
}

func TestUpdateWaits(t *testing.T) {
	for name, block := range map[string]func(*schedule){
		"in use":            func(s *schedule) { s.inUse = "a call runs" },
		"turned off":        func(s *schedule) { s.on = false },
		"integrity hold":    func(s *schedule) { s.hold = true },
		"not allowed":       func(s *schedule) { s.off = &autoupdate.Off{Reason: "GRAI_REPO is set."} },
		"nothing newer":     func(s *schedule) { s.latest = "1.0.0" },
		"older on the site": func(s *schedule) { s.latest = "0.9.0" },
	} {
		s := newSchedule(t)
		block(s)
		for range 20 {
			s.after(30 * time.Minute)
		}
		if len(s.started) != 0 {
			t.Errorf("%s: started", name)
		}
		if s.off != nil && s.shown != "GRAI_REPO is set." {
			t.Errorf("%s: the person sees %q", name, s.shown)
		}
		s.inUse, s.on, s.hold, s.off, s.latest = "", true, false, nil, "1.1.0"
		s.after(30 * time.Minute).after(30 * time.Minute)
		if len(s.started) != 1 || s.shown != "" {
			t.Errorf("%s: %d starts afterwards, %q", name, len(s.started), s.shown)
		}
		close(s.finish)
	}
}

func TestNoAutoUpdateStopsEverything(t *testing.T) {
	s := newSchedule(t)
	t.Setenv("GRAI_NO_AUTO_UPDATE", "1")
	s.after(0).after(24 * time.Hour).wantStarts(0)
	if s.checks != 0 || s.shown != "GRAI_NO_AUTO_UPDATE is set." {
		t.Fatalf("%d checks, %q", s.checks, s.shown)
	}
}

func TestUpdateRespectsTheLastResult(t *testing.T) {
	s := newSchedule(t)
	begun := autoupdate.State{}.Begin("1.0.0", "1.1.0", s.clock)
	s.save(begun.Fail(autoupdate.State{}, "1.0.0", "1.1.0", "no space", s.clock))
	s.after(0).after(59 * time.Minute).wantStarts(0)
	s.after(time.Minute).wantStarts(1)
	s.ended()
	if len(s.logged) != 1 || s.logged[0].Reason != "no space" {
		t.Fatalf("Activity: %+v", s.logged)
	}

	// A release that did not start is not tried again, but the next one is.
	s = newSchedule(t)
	s.save(begun.Return(true, "it stopped", s.clock))
	s.after(0).after(60 * 24 * time.Hour).after(time.Hour).wantStarts(0)
	s.latest = "1.1.1"
	s.after(time.Hour).after(time.Hour).wantStarts(1)
	if s.started[0] != "1.1.1" || len(s.logged) != 1 {
		t.Fatalf("%v, Activity %+v", s.started, s.logged)
	}
	s.ended()
}

// A refused signature is a failed update that the person sees, once.
func TestRefusedReleaseIsRecorded(t *testing.T) {
	s := newSchedule(t)
	s.checkErr = refusedRelease(t)
	s.after(0)
	st, err := autoupdate.Load(s.home)
	if err != nil || st.Outcome != autoupdate.Failed || st.To != "9.9.9" || !strings.Contains(st.Reason, "checksums.txt.sig is missing") {
		t.Fatalf("%+v %v", st, err)
	}
	for range 30 {
		s.after(time.Hour)
	}
	if s.wantStarts(0); len(s.logged) != 1 {
		t.Fatalf("Activity: %+v", s.logged)
	}
	if st, _ := autoupdate.Load(s.home); st.Failures < 2 || !st.Logged {
		t.Fatalf("%+v", st)
	}
	// A network error says nothing about a release and stays quiet.
	s = newSchedule(t)
	s.checkErr = errors.New("no route to host")
	for range 100 {
		s.after(time.Minute)
	}
	if st, _ := autoupdate.Load(s.home); st.Outcome != "" || s.checks != 3 { // 0, 30 and 90 minutes
		t.Fatalf("%+v after %d checks", st, s.checks)
	}
}

// refusedRelease is what the updater answers for an unsigned release.
func refusedRelease(t *testing.T) error {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) {
		name := updater.AssetName("9.9.9", "linux", "amd64")
		_ = json.NewEncoder(w).Encode(updater.ReleaseManifest{Version: "9.9.9", Assets: []updater.AssetInfo{{Name: name, URL: "http://" + r.Host + "/" + name}}})
	})
	mux.HandleFunc("/checksums.txt", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "%064d  %s\n", 0, updater.AssetName("9.9.9", "linux", "amd64"))
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	_, err = updater.New(updater.Options{CurrentVersion: "1.0.0", OS: "linux", Arch: "amd64", ManifestURL: "http://" + ln.Addr().String() + "/manifest.json"}).ForceCheck(t.Context())
	if err == nil {
		t.Fatal("unsigned release accepted")
	}
	return err
}

// An update process that was killed leaves "installing". The next daemon says
// what became of it.
func TestKilledUpdateIsSettled(t *testing.T) {
	for _, tc := range []struct {
		runs string
		want autoupdate.Outcome
	}{{"1.0.0", autoupdate.Failed}, {"1.1.0", autoupdate.Updated}} {
		s := newSchedule(t)
		s.latest = "1.0.0"
		s.save(autoupdate.State{}.Begin("1.0.0", "1.1.0", s.clock))
		s.self.Version = tc.runs
		s.locked = true
		s.after(0).after(time.Hour)
		if st, _ := autoupdate.Load(s.home); st.Outcome != autoupdate.Installing || s.checks != 0 {
			t.Fatalf("%s: disturbed an update that still works: %+v", tc.runs, st)
		}
		s.locked = false
		s.after(time.Minute)
		if st, _ := autoupdate.Load(s.home); st.Outcome != tc.want || !st.Logged || len(s.logged) != 1 {
			t.Fatalf("%s: %+v", tc.runs, st)
		}
	}
}

// An executable that is not the recorded one starts no process, and the person
// sees why.
func TestChangedExecutableStartsNothing(t *testing.T) {
	s := newSchedule(t)
	s.altered = "The installed GRAI has changed."
	s.after(0).after(10 * time.Minute)
	if s.wantStarts(0); s.shown != s.altered {
		t.Fatalf("%q", s.shown)
	}
	s.after(time.Hour).wantStarts(0)
	s.altered = ""
	s.after(updater.DefaultCheckInterval).wantStarts(1)
	s.ended()
}

// idleDaemon is a daemon that nobody used for a long time.
func idleDaemon(t *testing.T) (*Daemon, *time.Time) {
	t.Helper()
	d := launchTestDaemon(t, testHome(t), RunConfig{BrowserOpener: func(string) error { return nil }}).daemon(t)
	shift := new(time.Time)
	*shift = time.Now().Add(24 * time.Hour)
	d.gate.mu.Lock()
	d.gate.now = func() time.Time { return *shift }
	d.gate.mu.Unlock()
	if why := d.busy(t.Context()); why != "" {
		t.Fatalf("a fresh daemon is busy: %s", why)
	}
	return d, shift
}

func TestWhatCountsAsUse(t *testing.T) {
	d, clock := idleDaemon(t)
	ctx := t.Context()
	quiet := func(what string) {
		t.Helper()
		*clock = clock.Add(time.Hour)
		if why := d.busy(ctx); why != "" {
			t.Fatalf("after %s: %s", what, why)
		}
	}
	busy := func(want string) {
		t.Helper()
		if why := d.busy(ctx); !strings.Contains(why, want) {
			t.Fatalf("busy: %q, want %q", why, want)
		}
		if why := d.closeWhenIdle(ctx); !strings.Contains(why, want) {
			t.Fatalf("agreed to stop: %q, want %q", why, want)
		}
	}

	// The status, also of a status bar that asks all the time, is not use.
	var st Status
	if err := CallCLIIfRunning(ctx, d.homeDir, "status", nil, &st); err != nil {
		t.Fatal(err)
	}
	if why := d.busy(ctx); why != "" {
		t.Fatal(why)
	}
	// A command in a terminal is, and so is a call of an AI app.
	if err := CallCLIIfRunning(ctx, d.homeDir, "connections/list", nil, nil); err != nil {
		t.Fatal(err)
	}
	busy("used GRAI a moment ago")
	*clock = clock.Add(d.gate.timing.Quiet - time.Second)
	busy("used GRAI a moment ago")
	quiet("a command")
	mcpCall(t, d, "list_connector_types", nil)
	busy("used GRAI a moment ago")
	quiet("a call")
	// An app that keeps its list up to date asks these every minute.
	for _, tool := range []string{"grai_status", "list_connections", "find_tools"} {
		mcpCall(t, d, tool, nil)
		if why := d.busy(ctx); why != "" {
			t.Fatalf("after %s: %s", tool, why)
		}
	}
	// A restart still waits for the answer.
	leave, _ := d.gate.enterTool(false)
	busy("a call runs")
	leave()
	if why := d.busy(ctx); why != "" {
		t.Fatal(why)
	}

	leave, _ = d.gate.enterCall()
	*clock = clock.Add(time.Hour) // however long it takes
	busy("a call runs")
	leave()
	leave() // counted once
	quiet("a long call")
	leave, _ = d.gate.enterPage()
	leave()
	*clock = clock.Add(d.gate.timing.PageQuiet - time.Second)
	busy("page was in use")
	quiet("the page")

	draft, err := d.engine.CreateDraft(ctx, ops.CreateDraftRequest{Type: "postgres", Name: "half-done"})
	if err != nil {
		t.Fatal(err)
	}
	busy("a connection is being prepared")
	request, err := d.engine.CommitDraft(ctx, ops.CommitDraftRequest{DraftID: draft.ID, ClientName: "cli"})
	if err != nil {
		t.Fatal(err)
	}
	busy("a request waits for the person or runs")
	if _, err := d.engine.DecideApproval(ctx, ops.DecideApprovalRequest{IDOrHandle: request.ChangeRequestHandle, Decision: "decline"}); err != nil {
		t.Fatal(err)
	}
	if err := d.engine.Store().DeleteConnectionDraft(ctx, draft.ID); err != nil {
		t.Fatal(err)
	}
	quiet("a declined request")

	if _, err := d.webSrv.OpenInBrowser(ctx, web.ScreenConsole, "", ""); err != nil {
		t.Fatal(err)
	}
	busy("a browser is signing in")
}

func TestOpenFormCountsAsUse(t *testing.T) {
	d, _ := idleDaemon(t)
	ticket, err := d.engine.CreateFormTicket(t.Context(), "loopback", "", "", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if why := d.closeWhenIdle(t.Context()); !strings.Contains(why, "a connection form is open") {
		t.Fatal(why)
	}
	if _, err := d.engine.DecryptWidgetSecrets(t.Context(), ticket.Ticket, map[string]vault.WidgetEnvelope{}); err != nil {
		t.Logf("spent the ticket: %v", err)
	}
	if why := d.busy(t.Context()); why != "" {
		t.Fatal(why)
	}
}

func TestUpdateNeedsTheSettingAndSoundRecords(t *testing.T) {
	d, _ := idleDaemon(t)
	if err := CallCLIIfRunning(t.Context(), d.homeDir, "update/automatic", map[string]bool{"on": false}, nil); err != nil {
		t.Fatal(err)
	}
	if why := d.closeWhenIdle(t.Context()); !strings.Contains(why, "automatic updates are off") {
		t.Fatal(why)
	}
	if err := CallCLIIfRunning(t.Context(), d.homeDir, "update/automatic", nil, nil); err == nil {
		t.Fatal("changed the setting without a choice")
	}
	var res ops.AutomaticUpdates
	if err := CallCLIIfRunning(t.Context(), d.homeDir, "update/automatic", map[string]bool{"on": true}, &res); err != nil || !res.On {
		t.Fatalf("%+v %v", res, err)
	}
	if why := d.closeWhenIdle(t.Context()); why != "" {
		t.Fatal(why)
	}
	// It agreed to stop once. A second update process gets no.
	if why := d.closeWhenIdle(t.Context()); why == "" {
		t.Fatal("agreed twice")
	}
}

// mcpCall sends one tools/call to the daemon and returns its answer.
func mcpCall(t *testing.T, d *Daemon, tool string, args any) map[string]any {
	t.Helper()
	conn, err := platform.DialDaemon(d.homeDir, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(conn, `{"channel":"mcp","client":"codex"}`+"\n")
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}})
	if _, err := conn.Write(append(raw, '\n')); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var answer map[string]any
	if err := json.Unmarshal(line, &answer); err != nil {
		t.Fatal(err)
	}
	return answer
}

// Between the consent to stop and the end of the daemon nothing runs any more,
// and whoever asks learns that.
func TestNothingRunsAfterTheConsent(t *testing.T) {
	d, _ := idleDaemon(t)
	if why := d.closeWhenIdle(t.Context()); why != "" {
		t.Fatal(why)
	}
	answer := mcpCall(t, d, "create_connection_draft", map[string]any{"name": "late", "type": "postgres", "env": "dev", "config": map[string]any{}})
	if e, _ := answer["error"].(map[string]any); e == nil || e["message"] != restartingMessage {
		t.Fatalf("%v", answer)
	}
	err := CallCLIIfRunning(t.Context(), d.homeDir, "connections/draft", ops.CreateDraftRequest{Type: "postgres", Name: "late"}, nil)
	if err == nil || err.Error() != restartingMessage {
		t.Fatalf("command: %v", err)
	}
	if drafts, err := d.engine.Store().ListConnectionDrafts(t.Context()); err != nil || len(drafts) != 0 {
		t.Fatalf("something ran: %+v %v", drafts, err)
	}
}

// A bridge that started under a newer release leaves the earlier one alone
// after GRAI went back to it. Otherwise it would stop the daemon again and
// again.
func TestNewerBridgeAcceptsTheEarlierRelease(t *testing.T) {
	home := testHome(t)
	exe := filepath.Join(t.TempDir(), "grai")
	if err := os.WriteFile(exe, []byte("GRAI 0.0.1"), 0o755); err != nil {
		t.Fatal(err)
	}
	older := Meta{Version: "0.0.1", ProtocolVersion: version.ProtocolVersion, PageApproval: true}
	if !outdated(home, exe, older) {
		t.Fatal("a normal update must replace the older daemon")
	}
	if _, err := updater.RecordInstallation(home, updater.RecordRequest{Path: exe, Version: "0.0.1", Source: updater.SourceInstall}); err != nil {
		t.Fatal(err)
	}
	if outdated(home, exe, older) {
		t.Fatal("would stop the daemon that GRAI went back to")
	}
	if !outdated(home, os.Args[0], older) {
		t.Fatal("another executable must still replace an older daemon")
	}
}
