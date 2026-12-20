//go:build darwin && !cgo

package platform

import (
	"fmt"
	"os/exec"
)

// darwinOpenPath is macOS's open command, by absolute path.
const darwinOpenPath = "/usr/bin/open"

// OpenerKind reports that builds without cgo start /usr/bin/open, so the link
// is in that process's arguments while the browser starts.
func OpenerKind() OpenerInfo {
	return OpenerInfo{Kind: "open", Path: darwinOpenPath, LinkInArgv: true}
}

func browserCommand(safeURL string) (*exec.Cmd, error) {
	return exec.Command(darwinOpenPath, safeURL), nil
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
