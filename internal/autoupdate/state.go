package autoupdate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/updater"
)

// Outcome is what became of the last automatic update.
type Outcome string

const (
	// Installing: an update process works on it, or was killed.
	Installing Outcome = "installing"
	// Updated: To runs.
	Updated Outcome = "updated"
	// Failed: nothing changed, and GRAI tries again later.
	Failed Outcome = "failed"
	// Returned: To did not start, and From runs again.
	Returned Outcome = "returned"
	// Stuck: To is installed and does not run, and GRAI could not go back.
	Stuck Outcome = "stuck"
)

const (
	firstPause = time.Hour
	maxPause   = 7 * 24 * time.Hour
	// maxBadVersions bounds the list of releases that did not start here.
	maxBadVersions = 16
	maxStateBytes  = 64 << 10
)

// State is <home>/run/auto-update.json: the result of the last automatic update
// and what follows from it for the next one. The update process writes it, and
// the daemon while no such process runs.
type State struct {
	Outcome Outcome   `json:"outcome,omitempty"`
	From    string    `json:"from,omitempty"`
	To      string    `json:"to,omitempty"`
	At      time.Time `json:"at,omitzero"`
	Reason  string    `json:"reason,omitempty"`
	// Failures counts the failed tries since the last success. NotBefore is
	// when the next one may start.
	Failures  int       `json:"failures,omitempty"`
	NotBefore time.Time `json:"notBefore,omitzero"`
	// BadVersions did not start here. GRAI does not try them again by itself.
	BadVersions []string `json:"badVersions,omitempty"`
	// Logged means that Activity has an entry for this result.
	Logged bool `json:"logged,omitempty"`
}

// StatePath returns the path of the state file.
func StatePath(home string) string {
	return filepath.Join(platform.RunDir(home), "auto-update.json")
}

// Load reads the state. A missing file is an empty state.
func Load(home string) (State, error) {
	var st State
	path := StatePath(home)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if !info.Mode().IsRegular() {
		return st, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return st, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxStateBytes))
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return State{}, fmt.Errorf("%s: %w", path, err)
	}
	// The text goes to a terminal, the page and Activity.
	st.Reason = plain(st.Reason)
	for _, v := range []*string{&st.From, &st.To} {
		if !updater.ReleaseVersion(*v) {
			*v = ""
		}
	}
	if st.To == "" {
		st.Outcome = ""
	}
	return st, nil
}

// Save writes the state atomically, readable only by this user.
func Save(home string, st State) error { return writeJSON(home, StatePath(home), st) }

func writeJSON(home, path string, v any) error {
	// Do not bring back a home that is being removed.
	if _, err := os.Lstat(platform.UninstallMarker(home)); err == nil {
		return errors.New("GRAI is being uninstalled")
	}
	dir := platform.RunDir(home)
	if err := platform.EnsureOwnerDir(dir); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".auto-update-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(b, '\n'))
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil && runtime.GOOS == "windows" {
		err = platform.SetOwnerOnlyACL(tmp.Name(), false)
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	return err
}

// plain makes one short line of text without control characters.
func plain(s string) string {
	s = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if !unicode.IsGraphic(r) {
			return ' '
		}
		return r
	}, s)), " ")
	if r := []rune(s); len(r) > 400 {
		s = string(r[:400]) + "…"
	}
	return s
}

// Begin is the state while an update from one version to another runs.
func (st State) Begin(from, to string, now time.Time) State {
	st.Outcome, st.From, st.To, st.At, st.Reason, st.Logged = Installing, from, to, now.UTC(), "", false
	return st
}

// Succeed is the state after the new release proved to work.
func (st State) Succeed(now time.Time) State {
	st.Outcome, st.At, st.Reason, st.Logged = Updated, now.UTC(), "", false
	st.Failures, st.NotBefore = 0, time.Time{}
	return st
}

// Fail is the state after a try that changed nothing. Every failure doubles the
// wait. Another one for the same reason gets no entry of its own in Activity.
func (st State) Fail(before State, from, to, reason string, now time.Time) State {
	reason = plain(reason)
	st.Logged = before.Logged && before.Outcome == Failed && before.To == to && before.Reason == reason
	st.Outcome, st.From, st.To, st.At, st.Reason = Failed, from, to, now.UTC(), reason
	st.Failures = min(max(st.Failures, 0)+1, 20)
	st.NotBefore = now.Add(min(firstPause<<(st.Failures-1), maxPause)).UTC()
	return st
}

// Return is the state after the new release did not start. running says whether
// the previous one runs again.
func (st State) Return(running bool, reason string, now time.Time) State {
	st.Outcome = Stuck
	if running {
		st.Outcome = Returned
	}
	st.At, st.Reason, st.Logged = now.UTC(), plain(reason), false
	st.Failures, st.NotBefore = 0, time.Time{}
	if !st.Bad(st.To) {
		st.BadVersions = append(slices.Clone(st.BadVersions), st.To)
		st.BadVersions = st.BadVersions[max(0, len(st.BadVersions)-maxBadVersions):]
	}
	return st
}

// Bad reports whether release v did not start here before.
func (st State) Bad(v string) bool { return slices.Contains(st.BadVersions, v) }

// Wait is how long the next try has to wait. A date further away than any pause
// comes from a clock that was wrong.
func (st State) Wait(now time.Time) time.Duration {
	if d := st.NotBefore.Sub(now); d > 0 && d <= maxPause {
		return d
	}
	return 0
}

// Text says what happened last, for the person who has version current. running
// says whether its daemon runs. Text is empty when there is nothing worth
// knowing, for example after a later update.
func (st State) Text(current string, running bool, now time.Time) string {
	newer := updater.CompareSemver(st.To, current) > 0
	switch st.Outcome {
	case Updated:
		if st.To != current {
			return ""
		}
	case Installing:
		if !running {
			return "The update to " + st.To + " did not finish."
		}
		if !newer {
			return ""
		}
	case Failed, Returned:
		if !newer {
			return ""
		}
	case Stuck:
		if running && !newer {
			return "" // It works after all.
		}
	}
	return st.sentence(now)
}

// sentence says what happened, whatever came later.
func (st State) sentence(now time.Time) string {
	reason := strings.TrimSuffix(st.Reason, ".") + "."
	switch st.Outcome {
	case Updated:
		return "Updated to " + st.To + " " + day(st.At, now) + "."
	case Installing:
		return st.To + " is being installed."
	case Failed:
		return st.To + " could not be installed: " + reason
	case Returned:
		return st.To + " did not start, so GRAI went back to " + st.From + ". " + reason
	case Stuck:
		return st.To + " was installed " + day(st.At, now) + " and does not start. " + reason
	}
	return ""
}

func day(at, now time.Time) string {
	at, now = at.Local(), now.Local()
	same := func(a, b time.Time) bool { return a.Format(time.DateOnly) == b.Format(time.DateOnly) }
	switch {
	case same(at, now):
		return "today"
	case same(at, now.AddDate(0, 0, -1)):
		return "yesterday"
	default:
		return "on " + at.Format("2 January 2006")
	}
}
