//go:build windows

package platform

import (
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsOpenerUsesSystemRundll32(t *testing.T) {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := browserCommand("http://127.0.0.1:1/x")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(cmd.Path, filepath.Join(dir, "rundll32.exe")) {
		t.Fatalf("command path %q, want rundll32.exe in %q", cmd.Path, dir)
	}
	if len(cmd.Args) != 3 || cmd.Args[1] != "url.dll,FileProtocolHandler" || cmd.Args[2] != "http://127.0.0.1:1/x" {
		t.Fatalf("command args %q", cmd.Args)
	}
}
