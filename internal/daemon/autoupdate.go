package daemon

import (
	"context"
	"log"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/autoupdate"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/version"
)

const (
	checkTimeout = time.Minute
	// firstRecheck is the wait after a check that failed. It doubles up to the
	// normal interval.
	firstRecheck = 30 * time.Minute
)

// automatic looks for new releases and starts the update process when GRAI is
// idle. See package autoupdate for the whole course. Only its loop uses the
// fields without a comment about locking.
type automatic struct {
	home   string
	self   updater.Build
	timing autoupdate.Timing
	now    func() time.Time
	spread func() time.Duration

	check   func(context.Context) (updater.CheckResult, error)
	allowed func(next string) error                       // autoupdate.Check
	enabled func(context.Context) (bool, error)           // the person's setting
	held    func() bool                                   // an integrity hold
	busy    func(context.Context) string                  // Daemon.busy
	setOff  func(string)                                  // for the status
	record  func(context.Context, autoupdate.State) error // to Activity
	changed func() string                                 // why the installed executable is not the recorded one
	start   func(next string) (wait func() error, err error)
	lock    func() (release func(), ok bool) // the update lock

	nextCheck   time.Time
	checkErrors int
	started     time.Time // of this daemon
	latest      string    // a newer release, or ""
	since       string    // the release that readyAt belongs to
	readyAt     time.Time
	altered     string // the last answer of changed

	mu      sync.Mutex // guards the fields below
	running bool
	retryAt time.Time
}

func newAutomatic(d *Daemon) *automatic {
	self := updater.CurrentBuild()
	timing := autoupdate.DefaultTiming()
	return &automatic{
		home: d.homeDir, self: self, timing: timing, now: time.Now, started: time.Now(),
		spread: func() time.Duration { return rand.N(timing.Spread + 1) },
		check: func(ctx context.Context) (updater.CheckResult, error) {
			return d.engine.CheckUpdate(ctx, false)
		},
		allowed: func(next string) error { return autoupdate.Check(d.homeDir, self, next) },
		enabled: func(ctx context.Context) (bool, error) {
			setting, err := d.engine.AutomaticUpdates(ctx)
			return setting.On, err
		},
		held:   func() bool { return d.engine.Store().IntegrityHold() != nil },
		busy:   d.busy,
		setOff: d.engine.SetUpdatesOff,
		record: d.engine.LogAutomaticUpdate,
		changed: func() string {
			st := updater.InspectInstallation(d.homeDir)
			if st.InPlace {
				return ""
			}
			return "The installed GRAI has changed. " + st.Problem
		},
		start: func(next string) (func() error, error) { return startUpdate(d.homeDir, self.Path, next) },
		lock: func() (func(), bool) {
			l, err := platform.TryUpdateLock(d.homeDir)
			if err != nil {
				return nil, false
			}
			return func() { _ = l.Close() }, true
		},
	}
}

func (a *automatic) loop(ctx context.Context, stop <-chan struct{}) {
	tick := time.NewTicker(a.timing.Tick)
	defer tick.Stop()
	for {
		a.tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-stop:
			return
		case <-tick.C:
		}
	}
}

// tick does the next step, if there is one.
func (a *automatic) tick(ctx context.Context) {
	if a.busyUpdating() {
		return
	}
	st, works := a.settle(ctx)
	if works {
		return
	}
	a.settleUndo()
	if updater.AutoUpdateDisabled() {
		a.setOff("GRAI_NO_AUTO_UPDATE is set.")
		return
	}
	a.look(ctx, st)
	// Show the reason also while there is no newer release.
	if err := a.allowed(a.latest); err != nil {
		a.setOff(err.Error())
		return
	}
	a.setOff(a.altered)
	now := a.now()
	if a.latest != "" && a.since != a.latest {
		a.since, a.readyAt = a.latest, now.Add(a.spread())
	}
	if a.latest == "" || st.Bad(a.latest) || st.Wait(now) > 0 || a.held() {
		return
	}
	if on, err := a.enabled(ctx); err != nil || !on {
		return
	}
	a.mu.Lock()
	retryAt := a.retryAt
	a.mu.Unlock()
	if now.Before(a.readyAt) || now.Before(retryAt) || a.busy(ctx) != "" {
		return
	}
	a.launch(a.latest)
}

func (a *automatic) busyUpdating() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.running
}

func (a *automatic) launch(next string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	// Reading the whole executable is too much for every look, but the process
	// would refuse a changed one, again and again.
	if a.altered = a.changed(); a.altered != "" {
		a.setOff(a.altered)
		a.retryAt = a.now().Add(updater.DefaultCheckInterval)
		return
	}
	wait, err := a.start(next)
	if err != nil {
		log.Printf("daemon: could not start the automatic update: %v", err)
		a.retryAt = a.now().Add(a.timing.Retry)
		return
	}
	a.running = true
	// The process outlives this daemon when it installs the update, so the
	// shutdown does not wait for it.
	go func() {
		_ = wait()
		a.mu.Lock()
		defer a.mu.Unlock()
		// Still here: GRAI was in use, or the update failed. State says which.
		a.running, a.retryAt = false, a.now().Add(a.timing.Retry)
	}()
}

// look asks for the newest release, which the updater does at most every six
// hours. A release that GRAI refuses is a failed update that the person sees.
func (a *automatic) look(ctx context.Context, st autoupdate.State) {
	now := a.now()
	if now.Before(a.nextCheck) && a.nextCheck.Sub(now) <= updater.DefaultCheckInterval {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	res, err := a.check(ctx)
	if err != nil {
		a.latest = ""
		a.nextCheck = now.Add(min(firstRecheck<<min(a.checkErrors, 8), updater.DefaultCheckInterval))
		a.checkErrors++
		v, reason, refused := updater.RefusedRelease(err)
		if refused && a.allowed(v) == nil && !st.Bad(v) {
			if on, err := a.enabled(ctx); err == nil && on {
				a.save(st.Fail(st, a.self.Version, v, reason, now))
			}
		}
		return
	}
	a.checkErrors = 0
	// The result is cached for the interval. Read it again a little later than
	// that, but notice what a terminal found in between.
	a.nextCheck = now.Add(10 * time.Minute)
	a.latest = ""
	if res.UpdateAvailable && updater.CompareSemver(res.LatestVersion, a.self.Version) > 0 {
		a.latest = trimVersion(res.LatestVersion)
	}
}

func trimVersion(v string) string {
	if len(v) > 0 && v[0] == 'v' {
		return v[1:]
	}
	return v
}

// settle finishes what an earlier update left: the entry in Activity, and the
// result of an update process that was killed. works is true while an update
// process of an earlier daemon still does its work. It alone writes the state
// then, also a verdict that is not the last word.
func (a *automatic) settle(ctx context.Context) (st autoupdate.State, works bool) {
	st, err := autoupdate.Load(a.home)
	if err != nil {
		log.Printf("daemon: cannot read the state of automatic updates: %v", err)
		return st, false
	}
	if st.Outcome == "" || st.Logged && st.Outcome != autoupdate.Installing {
		return st, false
	}
	release, ok := a.lock()
	if !ok {
		return st, true
	}
	defer release()
	// The process can have written its result just before it let go.
	if st, err = autoupdate.Load(a.home); err != nil || st.Outcome == "" || st.Logged {
		return st, false
	}
	if st.Outcome == autoupdate.Installing {
		if a.self.Version == st.To {
			st = st.Succeed(a.now())
		} else {
			st = st.Fail(st, st.From, st.To, "the update stopped before it finished", a.now())
		}
	}
	if a.record(ctx, st) == nil {
		st.Logged = true
	}
	a.save(st)
	return st, false
}

// settleUndo ends the way back from an automatic update once the new release has
// worked for a while, and finishes one that was interrupted.
func (a *automatic) settleUndo() {
	undo := autoupdate.LoadUndo(a.home)
	if undo == nil {
		return
	}
	ours := a.self.Version == undo.To && sameFile(a.self.Path, undo.Installed.Path)
	if ours && a.now().Sub(a.started) < a.timing.Probation {
		return
	}
	release, ok := a.lock()
	if !ok {
		return
	}
	defer release()
	if rec, err := updater.ReadInstallRecord(a.home); err == nil && ours && undo.Applies() && rec.Version != undo.To {
		// The update process was killed before it could write that.
		if _, err := updater.RecordInstallation(a.home, updater.RecordRequest{Path: undo.Installed.Path, Version: undo.To, Source: updater.SourceUpdate}); err != nil {
			log.Printf("daemon: could not record the automatic update: %v", err)
			return
		}
	} else if updater.HasSum(undo.Installed.Path, undo.Installed.SHA256) {
		if err := updater.RestoreInstallation(a.home, undo.Installed); err != nil {
			log.Printf("daemon: could not record the previous release: %v", err)
			return
		}
	}
	undo.Forget(a.home)
}

func (a *automatic) save(st autoupdate.State) {
	if err := autoupdate.Save(a.home, st); err != nil {
		log.Printf("daemon: could not save the state of automatic updates: %v", err)
	}
}

// UpdateLogPath is the output of the last automatic update.
func UpdateLogPath(home string) string {
	return filepath.Join(platform.RunDir(home), "auto-update.log")
}

// startUpdate starts this daemon's own executable, which Check found to be the
// installed one. The new process checks that again with its contents.
func startUpdate(home, exe, next string) (func() error, error) {
	out, err := newLog(home, UpdateLogPath(home))
	if err != nil {
		return nil, err
	}
	defer out.Close()
	cmd := exec.Command(exe, "update", "--unattended", next)
	platform.ConfigureDetached(cmd)
	cmd.Stdout, cmd.Stderr = out, out
	cmd.Env = setEnvVar(os.Environ(), "GRAI_HOME", home)
	cmd.Dir = home
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	log.Printf("daemon: started the automatic update from %s to %s", version.Version, next)
	return cmd.Wait, nil
}
