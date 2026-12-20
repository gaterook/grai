package platform

import (
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestIsGRAICommand(t *testing.T) {
	for _, tc := range []struct {
		goos string
		exe  string
		args []string
		sub  string
		want bool
	}{
		{"darwin", "/usr/local/bin/grai", []string{"grai", "daemon"}, "daemon", true},
		{"linux", "/home/me/.local/bin/grai", []string{"/home/me/.local/bin/grai", "mcp", "--x"}, "mcp", true},
		{"linux", "/usr/local/bin/grai", []string{"grai", "mcp"}, "daemon", false},
		{"linux", "/usr/local/bin/grai", []string{"grai"}, "daemon", false},
		{"linux", "/usr/local/bin/grai", nil, "daemon", false},
		{"linux", "/usr/local/bin/grai", []string{"grai", ""}, "", false},
		{"linux", "/usr/bin/python3", []string{"grai", "daemon"}, "daemon", false},
		{"linux", "/usr/local/bin/grai", []string{"python3", "daemon"}, "daemon", false},
		{"linux", "/usr/local/bin/grai-helper", []string{"grai-helper", "daemon"}, "daemon", false},
		{"linux", "/usr/local/bin/GRAI", []string{"GRAI", "daemon"}, "daemon", false},
		{"linux", "/usr/local/bin/grai.exe", []string{"grai.exe", "daemon"}, "daemon", false},
		{"linux", `C:\grai`, []string{`C:\grai`, "daemon"}, "daemon", false},
		{"windows", `C:\Program Files\GRAI\GRAI.EXE`, []string{"grai.exe", "daemon"}, "daemon", true},
		{"windows", `C:\Users\me\bin\grai.exe`, []string{`C:/Users/me/bin/grai.exe`, "mcp"}, "mcp", true},
		{"windows", `C:\Users\me\bin\grai`, []string{"grai", "daemon"}, "daemon", false},
		{"windows", `C:\Users\me\bin\grai.exe`, []string{"grai.exe", "Daemon"}, "daemon", false},
		{"windows", `C:\Users\me\bin\notgrai.exe`, []string{"grai.exe", "daemon"}, "daemon", false},
	} {
		if got := isGRAICommand(tc.goos, tc.exe, tc.args, tc.sub); got != tc.want {
			t.Errorf("isGRAICommand(%s, %q, %q, %q) = %v, want %v", tc.goos, tc.exe, tc.args, tc.sub, got, tc.want)
		}
	}
}

func sameExecutable(t *testing.T, a, b string) bool {
	t.Helper()
	ia, err := os.Stat(a)
	if err != nil {
		t.Fatalf("stat %q: %v", a, err)
	}
	ib, err := os.Stat(b)
	if err != nil {
		t.Fatalf("stat %q: %v", b, err)
	}
	return os.SameFile(ia, ib)
}

func TestProcessCommandOfThisProcess(t *testing.T) {
	exe, args, same, err := ProcessCommand(os.Getpid())
	if err != nil || !same {
		t.Fatalf("ProcessCommand(self): same=%v err=%v", same, err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if !sameExecutable(t, exe, self) {
		t.Fatalf("exe = %q, want %q", exe, self)
	}
	if !slices.Equal(args, os.Args) {
		t.Fatalf("args = %q, want %q", args, os.Args)
	}
	if ProcessExited(os.Getpid()) {
		t.Fatal("ProcessExited(self) = true")
	}
}

// A child's arguments come back exactly, with spaces, empty arguments and
// non-ASCII text, and never with its environment.
func TestProcessCommandOfAChild(t *testing.T) {
	const marker = "grai-env-marker-7f3a"
	extra := []string{"two words", "naïve", "", "--flag=x y", `quote"inside`}
	child := startHelperWith(t, "wait-stdin", true, func(cmd *exec.Cmd) {
		cmd.Env = append(cmd.Env, "GRAI_PLATFORM_TEST_SECRET="+marker)
	}, extra...)
	exe, args, same, err := ProcessCommand(child.cmd.Process.Pid)
	if err != nil || !same {
		t.Fatalf("ProcessCommand(child): same=%v err=%v", same, err)
	}
	if !sameExecutable(t, exe, child.cmd.Path) {
		t.Fatalf("exe = %q, want %q", exe, child.cmd.Path)
	}
	want := append([]string{child.cmd.Args[0], "-test.run=^$"}, extra...)
	if !slices.Equal(args, want) {
		t.Fatalf("args = %q\nwant   %q", args, want)
	}
	for _, a := range args {
		if strings.Contains(a, marker) {
			t.Fatalf("the environment leaked into the arguments: %q", args)
		}
	}
	if ProcessExited(child.cmd.Process.Pid) {
		t.Fatal("ProcessExited(live child) = true")
	}
	if err := child.stop(); err != nil {
		t.Fatal(err)
	}
}

// startExitingChild starts a helper that exits at once and is not waited for.
func startExitingChild(t *testing.T) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"=exit")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Wait()
		}
	})
	return cmd
}

// waitExited polls ProcessExited until it says true or 20 seconds pass.
func waitExited(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !ProcessExited(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("ProcessExited(%d) stayed false", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// An exited child that nobody has waited for yet (a zombie on Unix, a process
// whose handle is still open on Windows) counts as exited.
func TestProcessExitedForAnUnreapedChild(t *testing.T) {
	cmd := startExitingChild(t)
	pid := cmd.Process.Pid
	waitExited(t, pid)
	assertStillInProcessTable(t, pid)
	if _, _, _, err := ProcessCommand(pid); !errors.Is(err, ErrNoProcess) {
		t.Fatalf("ProcessCommand(exited child) err = %v, want ErrNoProcess", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("helper: %v", err)
	}
	if !ProcessExited(pid) {
		t.Fatal("ProcessExited(reaped child) = false")
	}
	if _, _, _, err := ProcessCommand(pid); !errors.Is(err, ErrNoProcess) {
		t.Fatalf("ProcessCommand(reaped child) err = %v, want ErrNoProcess", err)
	}
}

func TestProcessCommandRejectsInvalidPIDs(t *testing.T) {
	for _, pid := range []int{0, -1, -4242} {
		if _, _, _, err := ProcessCommand(pid); !errors.Is(err, ErrNoProcess) {
			t.Errorf("ProcessCommand(%d) err = %v, want ErrNoProcess", pid, err)
		}
		if !ProcessExited(pid) {
			t.Errorf("ProcessExited(%d) = false", pid)
		}
	}
}
