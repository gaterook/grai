package daemon

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/gaterook/grai/internal/autoupdate"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/vault"
)

// undoUpdate goes back from an automatic update whose daemon does not work: the
// update process was killed before it could do that, or the release fails later.
// It runs in whichever GRAI needs a daemon and holds the start lock, with the
// failure that it met. It reports whether the previous executable is in place
// again.
func undoUpdate(ctx context.Context, home, exe string, failure error) bool {
	undo := autoupdate.LoadUndo(home)
	if undo == nil || !sameFile(exe, undo.Installed.Path) {
		return false
	}
	// A daemon that answers is no reason to go back, whoever started it. One that
	// gives no answer in time does not count as such.
	if _, alive, err := hello(ctx, home); alive && err == nil || ConnectionRefused(err) {
		return false
	}
	// The process that works on the update decides itself.
	lock, err := platform.TryUpdateLock(home)
	if err != nil {
		return false
	}
	defer lock.Close()
	if !undo.Applies() {
		undo.Forget(home) // Somebody installed another GRAI since.
		return false
	}
	st, err := autoupdate.Load(home)
	if err != nil {
		return false
	}
	// A locked keystore stops every release. It is no reason to go back.
	if v, err := vault.OpenWithOptions(home, vault.OpenOptions{ReadOnly: true}); err != nil {
		return false
	} else {
		v.Close()
	}
	st.From, st.To = undo.From, undo.To
	// An earlier try can have left a daemon that hangs with the data open.
	if holder, held, err := platform.EngineLockHolder(home); err != nil {
		return false
	} else if held && orphanControl().stopOrphan(ctx, home, holder) != nil {
		return false
	}
	format, err := dataFormat(ctx, home)
	if err != nil {
		return false // Another process has the data open.
	}
	if format != undo.DataFormat {
		st = st.Return(false, convertedError(failure, undo.From).Error(), time.Now())
		if err := autoupdate.Save(home, st); err == nil {
			undo.Forget(home)
		}
		return false
	}
	// Write the verdict first. A loss of power must not lead to another try.
	if err := autoupdate.Save(home, st.Return(true, failure.Error(), time.Now())); err != nil {
		return false
	}
	if err := undo.GoBack(home); err != nil {
		log.Printf("daemon: could not go back from the automatic update: %v", err)
		st = st.Return(false, fmt.Sprintf("%v. GRAI could not put %s back: %v", failure, undo.From, err), time.Now())
		_ = autoupdate.Save(home, st)
		return false
	}
	return true
}

// orphanControl is a variable for tests, whose daemons have another name.
var orphanControl = systemControl

func sameFile(a, b string) bool {
	x, errX := os.Stat(a)
	y, errY := os.Stat(b)
	return errX == nil && errY == nil && os.SameFile(x, y)
}

var errStopsEarly = errors.New("GRAI stopped several times within minutes of its start")

// spawnOrUndo starts the daemon of exe. If exe came with an automatic update and
// its daemon does not work, it goes back to the previous release and starts
// that one. The caller holds the start lock.
func spawnOrUndo(ctx context.Context, home, exe, installed, replaced string) (Meta, error) {
	caller := exe
	if installed == "" {
		exe = daemonExecutable(ctx, home, caller, replaced)
	}
	undo := autoupdate.LoadUndo(home)
	if undo == nil || installed != "" {
		return spawnDaemon(ctx, home, exe, installed)
	}
	before, err := autoupdate.Load(home)
	if err != nil {
		return spawnDaemon(ctx, home, exe, installed)
	}
	failure := errStopsEarly
	if !undo.StopsEarly() {
		meta, err := spawnDaemon(ctx, home, exe, installed)
		if err == nil || !IsVerdict(err) {
			// Without a verdict the count of its starts decides later.
			return meta, err
		}
		failure = fmt.Errorf("GRAI did not start: %w", err)
		var start *StartError
		if errors.As(err, &start) && start.LastLine != "" {
			failure = errors.New("GRAI stopped at its start: " + start.LastLine)
		}
	}
	// Going back must not end half way because an app stopped waiting.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	back := undoUpdate(ctx, home, exe, failure)
	// Another file can be in place now, also when going back failed half way.
	exe = daemonExecutable(ctx, home, caller, replaced)
	meta, err := spawnDaemon(ctx, home, exe, "")
	if back && IsVerdict(err) {
		// Neither release starts, which says nothing against the new one.
		_ = autoupdate.Save(home, before.Fail(before, undo.From, undo.To, failure.Error(), time.Now()))
	}
	return meta, err
}

// countStart counts a start of the release that an automatic update brought.
// Whoever starts the daemon counts it, because a daemon that hangs cannot.
func countStart(home, exe string, n int) {
	undo := autoupdate.LoadUndo(home)
	if undo == nil || !sameFile(exe, undo.Installed.Path) {
		return
	}
	undo.Starts = max(0, undo.Starts+n)
	if err := undo.Save(home); err != nil {
		log.Printf("daemon: could not count the start after an update: %v", err)
	}
}

// probation returns what a daemon of an automatic update does when it ends on
// purpose: that start does not count.
func (d *Daemon) probation() (ended func()) {
	exe, err := os.Executable()
	if undo := autoupdate.LoadUndo(d.homeDir); err != nil || undo == nil || undo.To != d.meta.Version {
		return func() {}
	}
	return func() { countStart(d.homeDir, exe, -1) }
}
