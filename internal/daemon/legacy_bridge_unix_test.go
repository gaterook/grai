//go:build darwin || linux

package daemon

import (
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/platform"
)

// A copy of this test executable stands in for an old bridge. It connects
// only to the test listener, with no GRAI service or real client involved.
func init() {
	standIns = append(standIns, func() bool {
		sock := os.Getenv("GRAI_TEST_LEGACY_SOCKET")
		if sock == "" || len(os.Args) != 4 || os.Args[1] != "mcp" {
			return false
		}
		c, err := net.DialTimeout("unix", sock, 5*time.Second)
		if err != nil {
			os.Exit(2)
		}
		_, _ = io.Copy(io.Discard, c)
		_ = c.Close()
		return true
	})
}

func TestLegacyBridgeIdentification(t *testing.T) {
	for _, tc := range []struct {
		exe  string
		args []string
		want bool
	}{
		{"/bin/grai", []string{"./server/grai", "mcp", "--client", "codex"}, true},
		{"/bin/grai", []string{"grai", "mcp"}, true},
		{"/bin/other", []string{"grai", "mcp"}, false},
		{"/bin/grai", []string{"other", "mcp"}, false},
		{"/bin/grai", []string{"grai", "daemon", "mcp"}, false},
		{"/bin/grai", []string{"grai", "mcp-server"}, false},
		{"/bin/grai", []string{"grai"}, false},
	} {
		if platform.IsGRAICommand(tc.exe, tc.args, "mcp") != tc.want {
			t.Errorf("unexpected match for %q %q", tc.exe, tc.args)
		}
	}
}

func TestLegacyBridgeSocketPeer(t *testing.T) {
	home := shortTempDir(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	image, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(home, "server"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "server/grai"), image, 0700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(home, "socket")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_ = ln.SetDeadline(time.Now().Add(5 * time.Second))
	self, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer self.Close()
	local, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	if withLegacyBridge(local, func(p *os.Process) bool { return true }) {
		t.Fatal("accepted own process")
	}
	cmd := exec.CommandContext(t.Context(), "./server/grai", "mcp", "--client", "codex")
	cmd.Dir = home
	cmd.Env = append(os.Environ(), "GRAI_TEST_LEGACY_SOCKET="+sock)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	c, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	ok := withLegacyBridge(c, func(p *os.Process) bool { return p.Pid == cmd.Process.Pid })
	_ = c.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("failed to recognize test bridge")
	}
}
