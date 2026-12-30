package updater

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"time"
)

// programRequirement describes the CLI of a GRAI release in the requirement
// language of macOS: GateRook's Developer ID Application certificate, GRAI's
// identifier (scripts/release.sh) and no permission for debuggers.
const programRequirement = `identifier "com.gaterook.grai" and anchor apple generic` +
	` and certificate 1[field.1.2.840.113635.100.6.2.6] exists` +
	` and certificate leaf[field.1.2.840.113635.100.6.1.13] exists` +
	` and certificate leaf[subject.OU] = "3TQQT549QW"` +
	` and !(entitlement["com.apple.security.get-task-allow"] exists)`

// CheckInstalled returns nil if the CLI that rec names is in place and is a
// release that GateRook signed, so that another copy of GRAI may start it.
//
// It returns errors.ErrUnsupported except on macOS. Elsewhere only the archive
// of a release is signed, not the program in it.
//
// The check cannot hold the file until it runs. A program that can replace the
// file in between can also replace the copy of GRAI that asks.
func CheckInstalled(ctx context.Context, rec InstallRecord) error {
	if runtime.GOOS != "darwin" {
		return errors.ErrUnsupported
	}
	if err := recordInPlace(rec, Build{}); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "--strict", "--all-architectures", "-R="+programRequirement, rec.Path)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("GateRook's signature of %s cannot be confirmed: %w: %s", rec.Path, err, bytes.TrimSpace(out))
	}
	return nil
}
