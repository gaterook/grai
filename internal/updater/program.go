package updater

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"time"

	"github.com/gaterook/grai/internal/version"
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
// release that GateRook signed, so that another copy of GRAI may start it. The
// signature does not say which release it is. An old one can lack protection
// that this one relies on, so the program itself has to confirm the version.
//
// It returns errors.ErrUnsupported except on macOS. Elsewhere only the archive
// of a release is signed, not the program in it.
//
// The check cannot hold the file until it runs. Whoever writes the record also
// chooses the path, so a program that can write GRAI's home and the folder it
// names could replace the file in between.
func CheckInstalled(ctx context.Context, rec InstallRecord) error {
	if runtime.GOOS != "darwin" {
		return errors.ErrUnsupported
	}
	if err := recordInPlace(rec, Build{}); err != nil {
		return err
	}
	// The first start of a program can take seconds, when macOS looks at it or
	// translates it for another processor.
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "--strict", "--all-architectures", "-R="+programRequirement, rec.Path)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("GateRook's signature of %s cannot be confirmed: %w: %s", rec.Path, err, bytes.TrimSpace(out))
	}
	cmd = exec.CommandContext(ctx, rec.Path, "version", "--json")
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	var info version.Info
	if err == nil {
		err = json.Unmarshal(out, &info)
	}
	if err != nil {
		return fmt.Errorf("%s does not say its version: %w", rec.Path, err)
	}
	if info.Version != rec.Version {
		return fmt.Errorf("%s is GRAI %q, not the recorded %s", rec.Path, info.Version, rec.Version)
	}
	if info.ProtocolVersion < version.ProtocolVersion {
		return fmt.Errorf("%s does not understand this GRAI", rec.Path)
	}
	return nil
}
