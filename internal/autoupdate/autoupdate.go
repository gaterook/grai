// Package autoupdate holds the rules of automatic updates: which GRAI may
// update itself, when it tries again and what the person sees about it.
//
// The daemon of an installed release looks for a newer one. Once GRAI is idle,
// it starts its own executable as `grai update --unattended X.Y.Z`, detached.
// That process does what `grai update --apply` does, with the same code for the
// signature, the digests and the version. A process of its own is the simplest
// thing that outlives the daemon it replaces, and it still runs the previous
// release's code when the new one does not start. It
//
//  1. downloads and checks the release while the daemon goes on working,
//  2. runs the new executable once as `grai update --trial`, which opens the
//     vault and the database without changing them. Every later release has to
//     keep this command,
//  3. asks the daemon to stop, which the daemon refuses unless it is idle,
//  4. writes down the way back (Undo), swaps the executables and starts the new
//     daemon, and
//  5. puts the previous executable back if the new daemon does not become
//     healthy, unless the new one has already changed the layout of GRAI's data.
//
// It holds the start lock from step 3 on, so the bridges of the AI apps wait
// and nothing else starts a daemon in between. Its result is in State. The way
// back stays until the new daemon has worked for Timing.Probation. When it fails
// before, or the update process was killed, the next GRAI that needs a daemon
// goes back.
//
// Automatic installation is off with every override of the source: a feed, a
// repository or a mirror is a choice of the person for a command they run.
package autoupdate

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/gaterook/grai/internal/clients"
	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/updater"
)

// Off is why GRAI does not update itself, as a sentence for the person.
type Off struct{ Reason string }

func (e *Off) Error() string { return e.Reason }

func off(reason string) error { return &Off{Reason: reason} }

// Check reports an *Off unless self may replace itself in home. next is the
// release to install, or "" when none is known yet. Check does not read the
// whole executable. The update itself does, right before it replaces it.
func Check(home string, self updater.Build, next string) error {
	if updater.AutoUpdateDisabled() {
		return off("GRAI_NO_AUTO_UPDATE is set.")
	}
	if !testBuild {
		if !updater.ReleaseBuild(self.Version, self.Commit) || self.TestKey {
			return off("This is a development build.")
		}
		for _, name := range []string{"GRAI_UPDATE_URL", "GRAI_REPO", "GRAI_BASE_URL"} {
			if strings.TrimSpace(os.Getenv(name)) != "" {
				return off(name + " is set.")
			}
		}
	}
	// An installer keeps the mirror it used. The next release is not there.
	if source := packages.LoadSources(home, self.Version).BaseURL; source != "" && !testBuild &&
		strings.TrimSuffix(source, "/") != "https://github.com/gaterook/grai/releases/download/v"+self.Version {
		return off("GRAI was installed from another source.")
	}
	if InBundle(self.Path) {
		if rec, err := updater.ReadInstallRecord(home); err == nil && updater.CompareSemver(rec.Version, self.Version) < 0 {
			return off("GRAI runs from Claude Desktop's extension, which is newer than the installed GRAI " + rec.Version + ". Run grai update --apply.")
		}
		return off("This GRAI is a part of Claude Desktop's extension. Update it there.")
	}
	rec, err := updater.ReadInstallRecord(home)
	if err != nil {
		return off("GRAI does not know which GRAI is installed. Run grai clients refresh with it.")
	}
	mine, err := os.Stat(self.Path)
	if err != nil {
		return off("GRAI cannot find its executable.")
	}
	installed, err := os.Stat(rec.Path)
	if err != nil || !os.SameFile(mine, installed) {
		return off("GRAI runs from " + self.Path + ", but " + rec.Path + " is the installed one.")
	}
	if rec.Version != self.Version {
		return off("GRAI " + rec.Version + " is installed and starts the next time.")
	}
	if rec.Source == updater.SourceDowngrade {
		return off("You went back to " + rec.Version + ". Run grai update --apply to get updates again.")
	}
	if err := updater.Replaceable(rec.Path); err != nil {
		return off("GRAI cannot replace itself: " + strings.TrimPrefix(err.Error(), "updater: ") + ".")
	}
	if stranded(self.Version, next) {
		return off("Claude Desktop has its own copy of GRAI, which only you can update. Run grai update --apply, then update the extension.")
	}
	return nil
}

// InBundle recognizes the executable of a .mcpb, server/grai next to the
// extension's manifest.json, wherever Claude Desktop unpacked it.
func InBundle(exe string) bool {
	dir := filepath.Dir(exe)
	if !strings.EqualFold(filepath.Base(dir), "server") {
		return false
	}
	_, err := os.Lstat(filepath.Join(filepath.Dir(dir), "manifest.json"))
	return err == nil
}

// stranded reports whether the update would leave Claude Desktop's extension
// without a GRAI of its own to start. A copy that is older than the installed
// release refuses to start a daemon (updater.CheckFloor). After the next login
// GRAI would then not work in Claude Desktop until another app or the person
// starts the installed one. A copy that is behind already is no reason to wait,
// and neither is one that starts the installed GRAI itself.
func stranded(current, next string) bool {
	for _, c := range clients.ClientCopies() {
		if c.Client == "claude-desktop" && !c.StartsInstalled() && updater.CompareSemver(c.Version, current) >= 0 &&
			(next == "" || updater.CompareSemver(c.Version, next) < 0) {
			return true
		}
	}
	return false
}
