package ops

import (
	"context"
	"errors"
	"time"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/autoupdate"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/internal/version"
)

// automaticUpdatesKey is in grai.db, so the choice survives updates and a
// normal uninstall. It is missing until the person changes it, which means on.
const automaticUpdatesKey = "updates.automatic"

// The setup changes in Activity about automatic updates.
const (
	changeAutomaticUpdates = "automatic-updates" // the setting
	changeAutomaticUpdate  = "automatic-update"  // a result
)

// aboutUpdates reports whether a setup change is one that no model sees. Its
// reason can quote the output of a daemon that did not start.
func aboutUpdates(event string) bool {
	return event == changeAutomaticUpdates || event == changeAutomaticUpdate
}

// signInCodeWait is how long a person may look for the code in their email.
const signInCodeWait = 15 * time.Minute

// AutomaticUpdates is what the person sees about automatic updates.
type AutomaticUpdates struct {
	On bool `json:"on"`
	// Off says why this GRAI does not update itself even if On is set.
	Off string `json:"off,omitempty"`
	// Text says what happened last.
	Text    string             `json:"text,omitempty"`
	Outcome autoupdate.Outcome `json:"outcome,omitempty"`
	From    string             `json:"from,omitempty"`
	To      string             `json:"to,omitempty"`
	At      time.Time          `json:"at,omitzero"`
}

// AutomaticUpdates reads the setting and the last result. It never asks the
// network.
func (e *Engine) AutomaticUpdates(ctx context.Context) (AutomaticUpdates, error) {
	var out AutomaticUpdates
	setting, err := e.store.GetMeta(ctx, automaticUpdatesKey)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return out, err
	}
	out.On = setting != "off"
	if reason, _ := e.updatesOff.Load().(string); reason != "" {
		out.Off = reason
	}
	if st, err := autoupdate.Load(e.homeDir); err == nil {
		if out.Text = st.Text(version.Version, true, time.Now()); out.Text != "" {
			out.Outcome, out.From, out.To, out.At = st.Outcome, st.From, st.To, st.At
		}
	}
	return out, nil
}

// SetAutomaticUpdates changes the setting for the person: the signed-in page or
// their terminal. No MCP tool leads here.
func (e *Engine) SetAutomaticUpdates(ctx context.Context, on bool, actor string) (AutomaticUpdates, error) {
	current, err := e.AutomaticUpdates(ctx)
	if err != nil || current.On == on {
		return current, err
	}
	name := map[bool]string{true: "on", false: "off"}
	if err := e.store.SetMeta(ctx, automaticUpdatesKey, name[on]); err != nil {
		return current, err
	}
	current.On = on
	err = e.store.AppendSetupChange(ctx, &audit.SetupChangeRow{
		What: changeAutomaticUpdates, Subject: "GRAI", ChangeFrom: name[!on], ChangeTo: name[on], ByActor: actor,
	})
	return current, writeFailure(err)
}

// SetUpdatesOff records why this GRAI does not update itself, or "".
func (e *Engine) SetUpdatesOff(reason string) { e.updatesOff.Store(reason) }

// LogAutomaticUpdate adds the result of an automatic update to Activity.
func (e *Engine) LogAutomaticUpdate(ctx context.Context, st autoupdate.State) error {
	to := "failed"
	switch st.Outcome {
	case autoupdate.Updated:
		to = st.To
	case autoupdate.Returned:
		to = st.From
	}
	return writeFailure(e.store.AppendSetupChange(ctx, &audit.SetupChangeRow{
		What: changeAutomaticUpdate, Subject: "GRAI " + st.To, ChangeFrom: st.From, ChangeTo: to,
		Reason: st.Reason, ByActor: "grai",
	}))
}

// SetCallGate makes calls from other computers of shared connections pass gate.
func (e *Engine) SetCallGate(gate func() (leave func(), ok bool)) { e.callGate.Store(&gate) }

func (e *Engine) enterCall() (leave func(), ok bool) {
	if gate := e.callGate.Load(); gate != nil {
		return (*gate)()
	}
	return func() {}, true
}

// Busy says what a restart would interrupt, or "". It covers what lasts longer
// than one request: a request that waits for the person or runs, a connection in
// preparation, an open form, a sign-in and shared calls.
func (e *Engine) Busy(ctx context.Context) (string, error) {
	for _, status := range []store.ApprovalStatus{store.ApprovalStatusPending, store.ApprovalStatusRunning} {
		rows, err := e.store.ListApprovals(ctx, status, 1)
		if err != nil {
			return "", err
		}
		if len(rows) > 0 {
			return "a request waits for the person or runs", nil
		}
	}
	drafts, err := e.store.ListConnectionDrafts(ctx)
	if err != nil {
		return "", err
	}
	if len(drafts) > 0 {
		return "a connection is being prepared", nil
	}
	if e.tickets.any(e.ticketNow()) {
		return "a connection form is open", nil
	}
	if e.sharing.active.Load() > 0 {
		return "a shared call runs", nil
	}
	if sent := e.sharing.codeSent.Load(); sent != nil && time.Since(*sent) < signInCodeWait {
		return "a sign-in waits for its code", nil
	}
	return "", nil
}

// any reports whether a form can still use its ticket.
func (r *formTickets) any(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range r.byID {
		if now.Before(t.expires) {
			return true
		}
	}
	return false
}
