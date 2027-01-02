package daemon

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/autoupdate"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/version"
)

// killed is a computer whose update process was killed right after it had put
// the next release in place.
func killed(t *testing.T, mode string) *installation {
	t.Helper()
	in := newInstallation(t, mode)
	if _, err := Stop(t.Context(), in.Home, false); err != nil {
		t.Fatal(err)
	}
	format, err := dataFormat(t.Context(), in.Home)
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Install(format); err != nil {
		t.Fatal(err)
	}
	if err := autoupdate.Save(in.Home, autoupdate.State{}.Begin(in.From, in.To, time.Now())); err != nil {
		t.Fatal(err)
	}
	in.inPlace(nextVersion, true)
	return in
}

func (in *installation) state() autoupdate.State {
	in.t.Helper()
	st, err := autoupdate.Load(in.Home)
	if err != nil {
		in.t.Fatal(err)
	}
	return st
}

// The next use of GRAI goes back from a release that does not work, if nobody
// else is left to do it.
func TestNextUseGoesBackAfterAKilledUpdate(t *testing.T) {
	old := undoPatience
	undoPatience = 2 * time.Second
	defer func() { undoPatience = old }()
	for _, mode := range []string{"exit", "hang"} {
		t.Run(mode, func(t *testing.T) {
			in := killed(t, mode)
			m, err := EnsureDaemon(t.Context(), in.Home, in.Target)
			if err != nil || m.Version != version.Version {
				t.Fatalf("%+v %v", m, err)
			}
			in.inPlace(version.Version, false)
			in.noneHangs()
			if st := in.state(); st.Outcome != autoupdate.Returned || !st.Bad(nextVersion) || st.Reason == "" {
				t.Fatalf("%+v", st)
			}
		})
	}
}

// Only the release's own failure leads back at once.
func TestNextUseNeedsAVerdict(t *testing.T) {
	in := killed(t, "asked")
	for i := range maxTries {
		if _, err := EnsureDaemon(t.Context(), in.Home, in.Target); err == nil {
			t.Fatal("started")
		}
		in.inPlace(nextVersion, true)
		if n := autoupdate.LoadUndo(in.Home).Starts; n != i+1 {
			t.Fatalf("%d starts counted, want %d", n, i+1)
		}
	}
	// It never works, so in the end GRAI goes back.
	if m, err := EnsureDaemon(t.Context(), in.Home, in.Target); err != nil || m.Version != version.Version {
		t.Fatalf("%+v %v", m, err)
	}

	in = killed(t, "exit")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := spawnOrUndo(ctx, in.Home, in.Target, "", ""); err == nil {
		t.Fatal("started")
	}
	in.inPlace(nextVersion, true)
}

const maxTries = 3

// If the previous release fails too, the new one may be tried again.
func TestNextUseBlamesNobodyWhenBothFail(t *testing.T) {
	in := killed(t, "exit")
	writeRelease(t, in.undo.Previous, version.Version, "exit")
	in.undo.Installed.SHA256 = sha(t, in.undo.Previous)
	if err := in.undo.Save(in.Home); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureDaemon(t.Context(), in.Home, in.Target); err == nil {
		t.Fatal("started")
	}
	if st := in.state(); st.Outcome != autoupdate.Failed || st.Bad(nextVersion) || st.Wait(time.Now()) == 0 {
		t.Fatalf("%+v", st)
	}
}

// A daemon that hangs with the data open, left by an app that gave up, does not
// keep GRAI from going back.
func TestNextUseStopsAHangingDaemon(t *testing.T) {
	in := killed(t, "hold")
	d, err := launchDaemon(in.Home, in.Target)
	if err != nil {
		t.Fatal(err)
	}
	defer d.log.Close()
	defer d.stop()
	for range 300 {
		if _, held, _ := platform.EngineLockHolder(in.Home); held {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	undo := autoupdate.LoadUndo(in.Home)
	undo.Starts = maxTries
	if err := undo.Save(in.Home); err != nil {
		t.Fatal(err)
	}
	old := orphanControl
	orphanControl = func() processControl {
		return processControl{verify: func(pid int) bool { return pid == d.cmd.Process.Pid }, signal: (*os.Process).Signal}
	}
	defer func() { orphanControl = old }()
	if m, err := EnsureDaemon(t.Context(), in.Home, in.Target); err != nil || m.Version != version.Version {
		t.Fatalf("%+v %v", m, err)
	}
	in.inPlace(version.Version, false)
}

// A daemon that loses its exclusive access ends with an error, and that start
// counts. A stop on purpose does not.
func TestInternalStopCounts(t *testing.T) {
	in := killed(t, "unlock")
	d, err := launchDaemon(in.Home, in.Target)
	if err != nil {
		t.Fatal(err)
	}
	defer d.log.Close()
	select {
	case <-d.exited:
	case <-time.After(15 * time.Second):
		t.Fatal("still runs")
	}
	if n := autoupdate.LoadUndo(in.Home).Starts; n != 1 || d.cmd.ProcessState.ExitCode() == 0 {
		t.Fatalf("%d starts, exit code %d", n, d.cmd.ProcessState.ExitCode())
	}
}

func TestNextUseKeepsAReleaseThatConvertedTheData(t *testing.T) {
	in := killed(t, "migrate")
	if _, err := EnsureDaemon(t.Context(), in.Home, in.Target); err == nil {
		t.Fatal("started")
	}
	in.inPlace(nextVersion, false)
	if st := in.state(); st.Outcome != autoupdate.Stuck || !strings.Contains(st.Reason, "already converted GRAI's data") || !st.Bad(nextVersion) {
		t.Fatalf("%+v", st)
	}
}

func TestNextUseWaitsForTheUpdateProcessAndTheKeystore(t *testing.T) {
	in := killed(t, "exit")
	lock, err := platform.TryUpdateLock(in.Home)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureDaemon(t.Context(), in.Home, in.Target); err == nil {
		t.Fatal("started")
	}
	in.inPlace(nextVersion, true)
	_ = lock.Close()

	// A vault that does not open stops every release.
	key := filepath.Join(in.Home, "vault", "master.key")
	if err := os.Rename(key, key+".away"); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureDaemon(t.Context(), in.Home, in.Target); err == nil {
		t.Fatal("started")
	}
	in.inPlace(nextVersion, true)
	if st := in.state(); st.Bad(nextVersion) {
		t.Fatalf("%+v", st)
	}
	if err := os.Rename(key+".away", key); err != nil {
		t.Fatal(err)
	}
	if m, err := EnsureDaemon(t.Context(), in.Home, in.Target); err != nil || m.Version != version.Version {
		t.Fatalf("%+v %v", m, err)
	}
}

// Another program that can write GRAI's home cannot make GRAI start a file of
// its choice.
func TestWayBackLeadsOnlyToTheCopyBesideTheExecutable(t *testing.T) {
	in := killed(t, "exit")
	evil := filepath.Join(in.Home, ".grai-previous-1")
	writeRelease(t, evil, version.Version, "ok")
	for _, change := range []func(u *autoupdate.Undo){
		func(u *autoupdate.Undo) { u.Previous = evil },
		func(u *autoupdate.Undo) {
			u.Previous = filepath.Join(filepath.Dir(in.Target), "..", "x", ".grai-previous-1")
		},
		func(u *autoupdate.Undo) { u.Previous = in.Target },
	} {
		undo := *in.undo
		change(&undo)
		if err := undo.Save(in.Home); err != nil {
			t.Fatal(err)
		}
		if autoupdate.LoadUndo(in.Home) != nil {
			t.Fatalf("accepted %s", undo.Previous)
		}
	}
	// The right place with other bytes is refused as well.
	writeRelease(t, in.undo.Previous, "66.6.6", "ok")
	if err := in.undo.Save(in.Home); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureDaemon(t.Context(), in.Home, in.Target); err == nil {
		t.Fatal("started")
	}
	if rel, err := readStandIn(in.Target); err != nil || rel.Version != nextVersion {
		t.Fatalf("%+v %v", rel, err)
	}
}

// A release that dies again and again within its first minutes is as useless as
// one that does not start.
func TestEarlyStopsLeadBack(t *testing.T) {
	in := killed(t, "ok")
	use := func() Meta {
		t.Helper()
		m, err := launchDaemon(in.Home, in.Target)
		if err != nil {
			t.Fatal(err)
		}
		defer m.log.Close()
		live := in.waitFor(nextVersion)
		for range 100 { // it counts itself right after it answers
			if u := autoupdate.LoadUndo(in.Home); u != nil && u.Starts > 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		return live
	}
	use()
	if _, err := Stop(t.Context(), in.Home, false); err != nil {
		t.Fatal(err)
	}
	for range 100 { // the process ends a moment after it let go of the home
		if autoupdate.LoadUndo(in.Home).Starts == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n := autoupdate.LoadUndo(in.Home).Starts; n != 0 {
		t.Fatalf("a stop on purpose counts: %d", n)
	}
	for i := range 3 {
		p, err := os.FindProcess(use().PID)
		if err != nil {
			t.Fatal(err)
		}
		_ = p.Kill()
		for range 200 {
			if _, held, _ := platform.EngineLockHolder(in.Home); !held {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if n := autoupdate.LoadUndo(in.Home).Starts; n != i+1 {
			t.Fatalf("%d early stops, want %d", n, i+1)
		}
	}
	if m, err := EnsureDaemon(t.Context(), in.Home, in.Target); err != nil || m.Version != version.Version {
		t.Fatalf("%+v %v", m, err)
	}
	in.inPlace(version.Version, false)
	if st := in.state(); !st.Bad(nextVersion) || !strings.Contains(st.Reason, "stopped several times") {
		t.Fatalf("%+v", st)
	}
}

// The daemon of the new release deletes the previous executable only after it
// has worked for a while, and repairs what a killed process left.
func TestProbationEndsTheWayBack(t *testing.T) {
	for _, tc := range []struct {
		name, runs, record string
		inPlace            string // the release in place
		early              bool
		undo               bool
		want               string
	}{
		{name: "young", runs: nextVersion, record: nextVersion, inPlace: nextVersion, early: true, undo: true, want: nextVersion},
		{name: "proved", runs: nextVersion, record: nextVersion, inPlace: nextVersion, want: nextVersion},
		{name: "not recorded", runs: nextVersion, record: version.Version, inPlace: nextVersion, want: nextVersion},
		{name: "went back without a record", runs: version.Version, record: nextVersion, inPlace: version.Version, want: version.Version},
		{name: "somebody installed another one", runs: "98.0.0", record: "98.0.0", inPlace: "98.0.0", want: "98.0.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSchedule(t)
			s.latest = "0.0.1"
			dir := t.TempDir()
			target, previous := filepath.Join(dir, "grai"), filepath.Join(dir, ".grai-previous-1")
			write := func(path, v string) {
				t.Helper()
				if err := os.WriteFile(path, []byte("GRAI "+v), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			write(target, version.Version)
			rec, err := updater.RecordInstallation(s.home, updater.RecordRequest{Path: target, Version: version.Version, Source: updater.SourceInstall})
			if err != nil {
				t.Fatal(err)
			}
			write(previous, version.Version)
			write(filepath.Join(dir, "new"), nextVersion)
			undo := autoupdate.Undo{From: version.Version, To: nextVersion, NewSum: sha(t, filepath.Join(dir, "new")), Previous: previous, Installed: rec, DataFormat: "x"}
			if err := undo.Save(s.home); err != nil {
				t.Fatal(err)
			}
			write(target, tc.record)
			if _, err := updater.RecordInstallation(s.home, updater.RecordRequest{Path: target, Version: tc.record, Source: updater.SourceUpdate, Lower: true}); err != nil {
				t.Fatal(err)
			}
			write(target, tc.inPlace)
			s.self.Version, s.self.Path, s.automatic.started = tc.runs, target, s.clock
			if !tc.early {
				s.clock = s.clock.Add(s.timing.Probation)
			}
			s.after(0)
			if got := autoupdate.LoadUndo(s.home) != nil; got != tc.undo {
				t.Fatalf("a way back: %t", got)
			}
			if _, err := os.Stat(previous); (err == nil) != tc.undo {
				t.Fatalf("the copy: %v", err)
			}
			if st := updater.InspectInstallation(s.home); !st.InPlace || st.Record.Version != tc.want {
				t.Fatalf("%+v", st)
			}
		})
	}
}

// An update holds the start lock while it watches the new daemon. Whoever needs
// GRAI then uses that daemon at once.
func TestStartLockDoesNotHideAWorkingDaemon(t *testing.T) {
	home := testHome(t)
	lock, err := platform.AcquireStartLock(home)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	ready := make(chan *Daemon, 1)
	go func() {
		time.Sleep(500 * time.Millisecond)
		ready <- launchTestDaemon(t, home, RunConfig{}).daemon(t)
	}()
	began := time.Now()
	m, err := EnsureDaemon(t.Context(), home, os.Args[0])
	if d := <-ready; err != nil || m.Instance != d.meta.Instance {
		t.Fatalf("%+v %v", m, err)
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Fatalf("waited %s", took)
	}
}
