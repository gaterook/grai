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

func sameFile(a, b string) bool {
	x, errX := os.Stat(a)
	y, errY := os.Stat(b)
	return errX == nil && errY == nil && os.SameFile(x, y)
}

var errStopsEarly = errors.New("GRAI stopped several times within minutes of its start")

// spawnOrUndo starts the daemon of exe. If exe came with an automatic update and
// its daemon does not work, it goes back to the previous release and starts
// that one. The caller holds the start lock.
func spawnOrUndo(ctx context.Context, home, exe, installed string) (Meta, error) {
	if undo := autoupdate.LoadUndo(home); installed == "" && undo != nil && undo.StopsEarly() {
		undoUpdate(ctx, home, exe, errStopsEarly)
	}
	meta, err := spawnDaemon(ctx, home, exe, installed)
	if err == nil || installed != "" || autoupdate.LoadUndo(home) == nil {
		return meta, err
	}
	// Going back must not end half way because an app stopped waiting.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	failure := fmt.Errorf("GRAI did not start: %w", err)
	var start *StartError
	if errors.As(err, &start) && start.LastLine != "" {
		failure = errors.New("GRAI stopped at its start: " + start.LastLine)
	}
	if !undoUpdate(ctx, home, exe, failure) {
		return meta, err
	}
	return spawnDaemon(ctx, home, exe, "")
}

// probation is what a daemon of an automatic update does about its way back. It
// counts its start, and takes that back when it ends on purpose.
func (d *Daemon) probation() (ended func()) {
	if undo := autoupdate.LoadUndo(d.homeDir); undo == nil || undo.To != d.meta.Version {
		return func() {}
	}
	count := func(n int) {
		// The way back can be gone by now, because GRAI proved itself.
		if undo := autoupdate.LoadUndo(d.homeDir); undo != nil {
			undo.Starts = max(0, undo.Starts+n)
			if err := undo.Save(d.homeDir); err != nil {
				log.Printf("daemon: could not count the start after an update: %v", err)
			}
		}
	}
	count(1)
	return func() { count(-1) }
}
