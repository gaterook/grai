package daemon

import (
	"context"
	"errors"
	"log"

	"github.com/gaterook/grai/internal/autoupdate"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/version"
)

// checkInstalled is a variable for tests, whose programs nobody signed.
var checkInstalled = updater.CheckInstalled

// daemonExecutable returns the GRAI that runs the daemon for a bridge of exe.
// That is exe itself, except in Claude Desktop's extension. The extension holds a
// whole GRAI that only the person can update. A daemon of that copy would never
// update itself, and once the installed GRAI is newer, the copy may not start one
// at all (updater.CheckFloor). So the extension starts the installed GRAI unless
// that one is older.
//
// Every program of this user can write the record that names the installed GRAI.
// The extension therefore starts only a program that GateRook signed and that has
// the recorded version. Where it cannot check that, it starts its own copy as
// before.
func daemonExecutable(ctx context.Context, home, exe string) string {
	self := updater.CurrentBuild()
	if !autoupdate.InBundle(exe) || !updater.ReleaseBuild(self.Version, self.Commit) {
		return exe
	}
	rec, err := updater.ReadInstallRecord(home)
	if err != nil || updater.CompareSemver(rec.Version, version.Version) < 0 || sameFile(rec.Path, exe) {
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
