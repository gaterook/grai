package platform

import (
	"context"
	"os/exec"
)

// Standard Additions can show hidden files and needs no Finder automation.
const sshKeyPickerScript = `
set startFolder to path to home folder
try
    set startFolder to ((startFolder as text) & ".ssh:") as alias
end try
try
    set keyFile to choose file with prompt "Choose an SSH private key for GRAI" default location startFolder with invisibles
    return POSIX path of keyFile
on error number -128
    return ""
end try`

func sshKeyPickerCommand(ctx context.Context) (*exec.Cmd, error) {
	return exec.CommandContext(ctx, "/usr/bin/osascript", "-e", sshKeyPickerScript), nil
}
