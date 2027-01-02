package daemon

import (
	"context"
	"errors"
	"log"
	"runtime"

	"github.com/gaterook/grai/internal/autoupdate"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/version"
)

// selfUpdating is the first release that updates itself also beside an older or
// newer extension (clients.ClientCopy.StartsInstalled).
const selfUpdating = "0.7.7"

// Variables for tests, whose programs nobody signed.
var (
	checkInstalled    = updater.CheckInstalled
	canCheckInstalled = runtime.GOOS == "darwin"
)

// daemonExecutable returns the GRAI that runs the daemon for a bridge of exe.
// That is exe itself, except in Claude Desktop's extension. The extension holds a
// whole GRAI that only the person can update. A daemon of that copy would never
// update itself, and once the installed GRAI is newer, the copy may not start one
// at all (updater.CheckFloor). So the extension starts the installed GRAI.
//
// That one may also be older. It gets the version of the extension by itself,
// which the extension could not do for it. But it may not be older than replaced,
// the daemon that the caller has just stopped, or "". A bridge of that release
// would stop the older one and start its own again, and so on.
//
// Every program of this user can write the record that names the installed GRAI.
// The extension therefore starts only a program that GateRook signed and that has
// the recorded version. Where it cannot check that, it starts its own copy as
// before.
func daemonExecutable(ctx context.Context, home, exe, replaced string) string {
	rec, ok := installedFor(home, exe)
	if !ok || replaced != "" && updater.CompareSemver(rec.Version, replaced) < 0 {
		return exe
	}
	if err := checkInstalled(ctx, rec); err != nil {
		if !errors.Is(err, errors.ErrUnsupported) {
			log.Printf("daemon: the extension starts its own GRAI: %v", err)
		}
		return exe
	}
	return rec.Path
}

// installedFor returns the record of the installed GRAI if exe is the program of
// an extension that leaves the work to it.
func installedFor(home, exe string) (updater.InstallRecord, bool) {
	self := updater.CurrentBuild()
	if !autoupdate.InBundle(exe) || !updater.ReleaseBuild(self.Version, self.Commit) {
		return updater.InstallRecord{}, false
	}
	rec, err := updater.ReadInstallRecord(home)
	return rec, err == nil && updater.CompareSemver(rec.Version, selfUpdating) >= 0 && !sameFile(rec.Path, exe)
}

// ofInstalled reports whether a running older daemon may stay although the
// extension exe is newer, because it is one of the installed GRAI.
func ofInstalled(home, exe string, meta Meta) bool {
	if !canCheckInstalled || updater.CompareSemver(meta.Version, version.Version) >= 0 || meta.ProtocolVersion < version.ProtocolVersion {
		return false
	}
	rec, ok := installedFor(home, exe)
	return ok && meta.Version == rec.Version
}

// spawnForCaller starts the daemon for a program exe that needs one, or the
// daemon of a release that was just installed.
func spawnForCaller(ctx context.Context, home, exe, installed, replaced string) (Meta, error) {
	meta, err := spawnOrUndo(ctx, home, exe, installed, replaced)
	var stopped *StartError
	if installed != "" || !errors.As(err, &stopped) || stopped.exe == exe {
		return meta, err
	}
	// The installed GRAI may end at its start, for example because a newer one has
	// converted the data. The extension still has its own, unless that is older.
	rec, readErr := updater.ReadInstallRecord(home)
	if readErr != nil || updater.CompareSemver(rec.Version, version.Version) >= 0 {
		return meta, err
	}
	log.Printf("daemon: the installed GRAI %s does not start, so the extension starts its own: %v", rec.Version, err)
	return spawnDaemon(ctx, home, exe, "")
}
