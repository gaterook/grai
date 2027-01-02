package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/autoupdate"
)

// restartingMessage answers what arrives after the daemon agreed to stop for an
// automatic update. It is certain that nothing ran, so the caller may repeat it.
const restartingMessage = "GRAI is restarting to update itself. Nothing ran. Try again in a few seconds."

var errRestarting = errors.New(restartingMessage)

// gate counts the requests of AI apps, terminals, shared calls and GRAI's page.
// An automatic update closes it in the same step in which it finds GRAI idle.
// So a call either runs before the restart, which then waits, or it does not
// run at all and its caller is told so.
type gate struct {
	now    func() time.Time
	timing autoupdate.Timing

	mu      sync.Mutex
	running int
	// lastCall and lastPage are when the last request ended.
	lastCall, lastPage time.Time
	closed             bool
}

func newGate(timing autoupdate.Timing, now func() time.Time) *gate {
	// A start counts as use: GRAI starts because somebody needs it.
	return &gate{now: now, timing: timing, lastCall: now()}
}

func (g *gate) enter(last *time.Time) (leave func(), ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil, false
	}
	g.running++
	return sync.OnceFunc(func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.running--
		if last != nil {
			*last = g.now()
		}
	}), true
}

func (g *gate) enterCall() (leave func(), ok bool) { return g.enter(&g.lastCall) }
func (g *gate) enterPage() (leave func(), ok bool) { return g.enter(&g.lastPage) }

// enterTool admits a tools/call of an AI app. A restart waits for each of them, but
// only one that uses GRAI starts the quiet time again. An app that refreshes its
// list of connections every minute would otherwise keep GRAI from ever updating.
func (g *gate) enterTool(use bool) (leave func(), ok bool) {
	if use {
		return g.enterCall()
	}
	return g.enter(nil)
}

// busy says why GRAI is not idle, or "".
func (g *gate) busy() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.busyLocked()
}

func (g *gate) busyLocked() string {
	now := g.now()
	switch {
	case g.running > 0:
		return "a call runs"
	case within(g.lastCall, now, g.timing.Quiet):
		return "an app or a terminal used GRAI a moment ago"
	case !g.lastPage.IsZero() && within(g.lastPage, now, g.timing.PageQuiet):
		return "GRAI's page was in use a moment ago"
	}
	return ""
}

// within reports whether t is less than d ago. A clock that was set back starts
// the wait again, which is the careful answer.
func within(t, now time.Time, d time.Duration) bool { return now.Sub(t) < d }

// close closes the gate if GRAI is idle and otherwise says why it is not.
func (g *gate) close() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return "GRAI is already restarting"
	}
	if why := g.busyLocked(); why != "" {
		return why
	}
	g.closed = true
	return ""
}

func (g *gate) open() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = false
}

// busy says what an automatic update would interrupt, or "".
func (d *Daemon) busy(ctx context.Context) string {
	if why := d.gate.busy(); why != "" {
		return why
	}
	return d.waiting(ctx)
}

// waiting says what lasts longer than one request, or "".
func (d *Daemon) waiting(ctx context.Context) string {
	if why := d.webSrv.Busy(); why != "" {
		return why
	}
	why, err := d.engine.Busy(ctx)
	if err != nil {
		return "GRAI cannot tell whether it is in use"
	}
	return why
}

// closeWhenIdle ends the acceptance of calls if GRAI is idle. It returns why it
// did not.
func (d *Daemon) closeWhenIdle(ctx context.Context) string {
	// Look before closing, so that the gate almost never opens again.
	if why := d.busy(ctx); why != "" {
		return why
	}
	if d.engine.Store().IntegrityHold() != nil {
		return "the person has to review GRAI's records"
	}
	if setting, err := d.engine.AutomaticUpdates(ctx); err != nil || !setting.On {
		return "automatic updates are off"
	}
	if why := d.gate.close(); why != "" {
		return why
	}
	// Nothing can start now. What started in between shows here.
	if why := d.waiting(ctx); why != "" {
		d.gate.open()
		return why
	}
	return ""
}

// quietMethods are CLI requests that say nothing about use. A status bar may ask
// for the status every minute.
var quietMethods = map[string]bool{"status": true, "update/check": true, "update/automatic": true}

func (d *Daemon) runCLI(ctx context.Context, method string, params json.RawMessage) (any, error) {
	if !quietMethods[method] {
		leave, ok := d.gate.enterCall()
		if !ok {
			return nil, errRestarting
		}
		defer leave()
	}
	return d.dispatchCLI(ctx, method, params)
}
