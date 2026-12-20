//go:build darwin && !cgo

package platform

import "testing"

func TestDarwinOpenerWithoutCgoUsesAbsoluteOpen(t *testing.T) {
	cmd, err := browserCommand("http://127.0.0.1:1/x")
	if err != nil {
		t.Fatal(err)
	}
	if cmd.Path != "/usr/bin/open" || len(cmd.Args) != 2 || cmd.Args[1] != "http://127.0.0.1:1/x" {
		t.Fatalf("command = %q %q", cmd.Path, cmd.Args)
	}
	if info := OpenerKind(); info.Kind != "open" || info.Path != "/usr/bin/open" || !info.LinkInArgv {
		t.Fatalf("OpenerKind = %+v", info)
	}
}
