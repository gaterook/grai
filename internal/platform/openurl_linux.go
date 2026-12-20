//go:build linux

package platform

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// xdgOpenPaths are the places where distributions install xdg-open. They are
// tried before PATH, so a PATH set by whoever started GRAI does not choose the
// program when xdg-open is installed normally.
var xdgOpenPaths = []string{"/usr/bin/xdg-open", "/usr/local/bin/xdg-open", "/bin/xdg-open"}

// findXDGOpen returns the first executable xdg-open at the usual places, then
// the one in PATH (only as an absolute path).
func findXDGOpen() (string, error) {
	for _, p := range xdgOpenPaths {
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return p, nil
		}
	}
	p, err := exec.LookPath("xdg-open")
	if err != nil {
		return "", fmt.Errorf("platform: no xdg-open to open a browser with: %w", err)
	}
	if !filepath.IsAbs(p) {
		return "", errors.New("platform: no xdg-open to open a browser with: PATH names a relative directory")
	}
	return p, nil
}

// OpenerKind reports xdg-open, which receives the link in its arguments.
func OpenerKind() OpenerInfo {
	p, err := findXDGOpen()
	return OpenerInfo{Kind: "xdg-open", Path: p, LinkInArgv: true, Err: err}
}

// browserCommand runs xdg-open with GRAI's environment unchanged: xdg-open
// honours BROWSER and the desktop session's settings.
func browserCommand(safeURL string) (*exec.Cmd, error) {
	p, err := findXDGOpen()
	if err != nil {
		return nil, err
	}
	return exec.Command(p, safeURL), nil
}

func systemOpenURL(safeURL string) error {
	cmd, err := browserCommand(safeURL)
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("platform: xdg-open: %w", err)
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
