//go:build darwin && cgo

package web

import (
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// A malformed release requirement would reject every signed desktop even
// when the ad hoc development test below succeeds.
func TestGateRookReleaseRequirement(t *testing.T) {
	for _, id := range []string{"com.gaterook.workspace.core", "ai.msrv.gaterook.desktop"} {
		rule := `=identifier "` + id + `"` + gateRookReleaseRequirement
		if out, err := exec.CommandContext(t.Context(), "/usr/bin/csreq", "-r", rule, "-t").CombinedOutput(); err != nil {
			t.Fatalf("invalid requirement for %s: %v, %s", id, err, out)
		}
	}
}

// Exercise the real audit token and code checks with an ad hoc app. No user
// profile, signing certificate or interactive prompt is used.
func TestGateRookDevelopmentPeer(t *testing.T) {
	const run = "-test.run=^TestGateRookDevelopmentPeer$"
	if addr := os.Getenv("GRAI_TEST_CONSOLE_SOCKET"); addr != "" {
		if filepath.Base(os.Args[0]) == "Electron" {
			core := filepath.Join(filepath.Dir(os.Args[0]), "../../../../../../dist/workspace/gaterook-core")
			if out, err := exec.CommandContext(t.Context(), core, run).CombinedOutput(); err != nil {
				t.Fatalf("test child: %v, %s", err, out)
			}
			return
		}
		c, err := net.Dial("unix", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = io.Copy(io.Discard, c)
		return
	}

	if os.Geteuid() == 0 {
		t.Skip("The workspace requires an ordinary desktop user")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	app := filepath.Join(dir, "desktop/.dev/runtime/0123456789abcdef01234567/GateRook.app/Contents/MacOS/Electron")
	core := filepath.Join(dir, "desktop/dist/workspace/gaterook-core")
	for _, to := range []string{app, core} {
		if err := os.MkdirAll(filepath.Dir(to), 0700); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("/bin/cp", os.Args[0], to).CombinedOutput(); err != nil {
			t.Fatalf("copy test program: %v, %s", err, out)
		}
	}
	if out, err := exec.Command("/usr/bin/codesign", "-f", "-s", "-", "-i", "ai.msrv.gaterook.desktop.dev", app).CombinedOutput(); err != nil {
		t.Fatalf("ad hoc test fixture: %v, %s", err, out)
	}
	sock, err := os.MkdirTemp("/tmp", "grai-console-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sock)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(sock, "conn"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	t.Setenv("GRAI_TEST_CONSOLE_SOCKET", ln.Addr().String())
	for _, bin := range []string{app, core} {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, run)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		_ = ln.SetDeadline(time.Now().Add(8 * time.Second))
		c, err := ln.AcceptUnix()
		if err != nil {
			t.Fatal(err)
		}
		peer := inspectGateRook(c)
		_ = c.Close()
		if err := cmd.Wait(); err != nil {
			t.Fatal(err)
		}
		if bin == app {
			if peer.devPath != core || peer.parent != cmd.Process.Pid || peer.pid <= 1 {
				t.Fatalf("development app did not qualify for a human prompt: %+v", peer)
			}
		} else if peer != (gateRookPeer{}) {
			t.Fatal("standalone helper qualified for a prompt")
		}
	}
}
