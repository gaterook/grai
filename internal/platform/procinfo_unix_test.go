//go:build linux || darwin

package platform

import (
	"os"
	"os/exec"
	"syscall"
	"testing"
)

// assertStillInProcessTable checks that pid is a zombie: it has exited but
// the kernel still knows it, so kill(pid, 0) succeeds.
func assertStillInProcessTable(t *testing.T, pid int) {
	t.Helper()
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("the unreaped child %d is not a zombie: %v", pid, err)
	}
}

// A process of another user is reported as such, without its command.
func TestProcessCommandOfAnotherUser(t *testing.T) {
	pid := 1
	if os.Geteuid() == 0 {
		child := startHelperWith(t, "wait-stdin", true, func(cmd *exec.Cmd) {
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 4242, Gid: 4242}}
		})
		pid = child.cmd.Process.Pid
	} else if pid == os.Getpid() || processOwnedBySelf(pid) {
		t.Skip("PID 1 runs as this user and the test is not root")
	}
	exe, args, same, err := ProcessCommand(pid)
	if err != nil || same || exe != "" || args != nil {
		t.Fatalf("ProcessCommand(%d) = %q %q same=%v err=%v, want another user's process", pid, exe, args, same, err)
	}
	if ProcessExited(pid) {
		t.Fatalf("ProcessExited(%d) = true for a running process", pid)
	}
}

func processOwnedBySelf(pid int) bool {
	_, _, same, err := ProcessCommand(pid)
	return err == nil && same
}
