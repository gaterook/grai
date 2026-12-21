package platform

import (
	"context"
	"errors"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

var errPickerUnavailable = errors.New("system SSH key picker unavailable")

// PickSSHKey returns only the name chosen by the person, or an empty string
// on cancellation. It never opens the file or logs the path or diagnostics.
func PickSSHKey(ctx context.Context) (string, error) {
	cmd, err := sshKeyPickerCommand(ctx)
	if err != nil {
		return "", errPickerUnavailable
	}
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil {
		// Both zenity and kdialog use 1 for Cancel. On macOS and Windows
		// the fixed scripts handle Cancel by returning an empty result.
		var exit *exec.ExitError
		if runtime.GOOS == "linux" && errors.As(err, &exit) && exit.ExitCode() == 1 && len(out) == 0 {
			// An unreachable display can also produce exit code 1. Output
			// keeps a bounded diagnostic on error, never sent to the caller.
			msg := strings.ToLower(string(exit.Stderr))
			if !strings.Contains(msg, "display") && !strings.Contains(msg, "wayland") {
				return "", nil
			}
		}
		return "", errPickerUnavailable
	}
	// POSIX tools add one line feed. Spaces can be part of the file name.
	return strings.TrimSuffix(string(out), "\n"), nil
}
