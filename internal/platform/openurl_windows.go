//go:build windows

package platform

import (
	"fmt"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// rundll32Path returns rundll32.exe in the Windows system directory, never
// from PATH.
func rundll32Path() (string, error) {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return "", fmt.Errorf("platform: find the Windows system directory: %w", err)
	}
	return filepath.Join(dir, "rundll32.exe"), nil
}

// OpenerKind reports rundll32 from the system directory. Other accounts
// cannot read the command line of a non-elevated user's processes.
func OpenerKind() OpenerInfo {
	p, err := rundll32Path()
	return OpenerInfo{Kind: "rundll32", Path: p, LinkInArgv: true, Err: err}
}

func browserCommand(safeURL string) (*exec.Cmd, error) {
	p, err := rundll32Path()
	if err != nil {
		return nil, err
	}
	return exec.Command(p, "url.dll,FileProtocolHandler", safeURL), nil
}

func systemOpenURL(safeURL string) error {
	cmd, err := browserCommand(safeURL)
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("platform: open browser: %w", err)
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
