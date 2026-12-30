package autoupdate

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/updater"
)

// maxEarlyStops is how often the new release may stop unexpectedly before it
// has run for Timing.Probation.
const maxEarlyStops = 3

// Undo is <home>/run/auto-update-undo.json: the way back from an automatic
// update. It exists from the moment before the executables are swapped until the
// new release has worked for a while. The update process uses it. If that
// process was killed, or the new release fails later, whichever GRAI starts next
// uses it (daemon.EnsureDaemon).
//
// A program that can write GRAI's home can write this file. It can only name a
// copy in the folder of the executable, and whoever can write there can replace
// the executable anyway.
type Undo struct {
	From string `json:"from"`
	To   string `json:"to"`
	// NewSum is the SHA-256 of the new executable. If another one is in place,
	// somebody installed it since, and there is nothing to undo.
	NewSum string `json:"newSha256"`
	// Previous is the copy of the previous executable, and Installed its record.
	Previous  string                `json:"previous"`
	Installed updater.InstallRecord `json:"installed"`
	// DataFormat is store.DataFormat before the update.
	DataFormat string `json:"dataFormat"`
	// Starts counts the starts of the new daemon that did not end on purpose.
	Starts int `json:"starts"`
}

func undoPath(home string) string {
	return filepath.Join(platform.RunDir(home), "auto-update-undo.json")
}

// LoadUndo returns the way back, or nil when there is none that GRAI can use.
func LoadUndo(home string) *Undo {
	info, err := os.Lstat(undoPath(home))
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	f, err := os.Open(undoPath(home))
	if err != nil {
		return nil
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxStateBytes))
	var u Undo
	if err != nil || json.Unmarshal(b, &u) != nil || !updater.ReleaseVersion(u.From) || !updater.ReleaseVersion(u.To) ||
		u.Installed.Version != u.From || !updater.IsPrevious(u.Previous, u.Installed.Path) || u.DataFormat == "" {
		return nil
	}
	return &u
}

// Save writes the way back so that it survives a loss of power.
func (u *Undo) Save(home string) error { return writeJSON(home, undoPath(home), u) }

// Applies reports whether the executable of the update is still in place.
func (u *Undo) Applies() bool { return updater.HasSum(u.Installed.Path, u.NewSum) }

// StopsEarly reports whether the new release failed too often after its start.
func (u *Undo) StopsEarly() bool { return u.Starts >= maxEarlyStops }

// GoBack puts the previous executable and its record back. The caller made sure
// that no daemon runs and that the data still has the previous format.
func (u *Undo) GoBack(home string) error {
	if err := updater.PutBinary(u.Previous, u.Installed.SHA256, u.Installed.Path, u.NewSum); err != nil {
		return err
	}
	if err := updater.RestoreInstallation(home, u.Installed); err != nil {
		return err
	}
	u.Forget(home)
	return nil
}

// Forget ends the way back.
func (u *Undo) Forget(home string) {
	_ = os.Remove(undoPath(home))
	_ = os.Remove(u.Previous)
}

// ForgetUndo ends the way back after the person installed a release by hand.
func ForgetUndo(home string) {
	if u := LoadUndo(home); u != nil {
		u.Forget(home)
	} else if err := os.Remove(undoPath(home)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return
	}
}
