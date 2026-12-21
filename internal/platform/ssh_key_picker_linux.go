package platform

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
)

func sshKeyPickerCommand(ctx context.Context) (*exec.Cmd, error) {
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return nil, errPickerUnavailable
	}
	const title = "Choose an SSH private key for GRAI"
	start, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(start) {
		return nil, errPickerUnavailable
	}
	ssh := filepath.Join(start, ".ssh")
	if info, err := os.Stat(ssh); err == nil && info.IsDir() {
		start = ssh
	}
	for _, program := range []string{"zenity", "kdialog"} {
		for _, dir := range []string{"/usr/bin", "/usr/local/bin", "/bin"} {
			path := filepath.Join(dir, program)
			info, err := os.Stat(path)
			if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
				continue
			}
			if program == "zenity" {
				return exec.CommandContext(ctx, path, "--file-selection", "--title="+title, "--filename="+start+"/"), nil
			}
			return exec.CommandContext(ctx, path, "--title", title, "--getopenfilename", start+"/"), nil
		}
	}
	return nil, errPickerUnavailable
}
