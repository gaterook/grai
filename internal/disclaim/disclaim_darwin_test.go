//go:build darwin && cgo

package disclaim

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// report is what the daemon of these tests says about itself and about a program that it
// started in a session of its own, like an MCP server.
type report struct {
	Refused, Exe, Input, Mark string
	Args                      []string
	PID                       int
	Server                    struct {
		Answers       int
		Input, Screen bool
	}
}

// It asks macOS who answers for it and whether it may type in other apps and see the
// screen. These questions change nothing, open no window and leave no trace in System
// Settings.
const server = `import ctypes, json, os
services = ctypes.CDLL('/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices')
may = [services.CGPreflightPostEventAccess, services.CGPreflightScreenCaptureAccess]
for ask in may: ask.restype = ctypes.c_bool
answers = ctypes.CDLL(None).responsibility_get_pid_responsible_for_pid(os.getpid())
print(json.dumps({'Answers': answers, 'Input': may[0](), 'Screen': may[1]()}))`

// The test program is the daemon here, because its first argument is what counts.
func TestMain(m *testing.M) {
	if len(os.Args) < 2 || os.Args[1] != "daemon" {
		os.Exit(m.Run())
	}
	if len(os.Args) > 2 && os.Args[2] == "app" {
		// It answers for itself and stays, like an app, and starts a daemon that has a mark
		// but did not give up anything.
		cmd := exec.Command("/bin/sh", "-c", `GRAI_DISCLAIMED=$$ exec "$0" daemon`, os.Args[0])
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		_ = cmd.Run()
		os.Exit(cmd.ProcessState.ExitCode())
	}
	r := report{Args: os.Args, PID: os.Getpid()}
	if err := Check(); err != nil {
		r.Refused = err.Error()
	}
	r.Mark = os.Getenv("GRAI_DISCLAIMED")
	r.Exe, _ = os.Executable()
	input, _ := io.ReadAll(os.Stdin)
	r.Input = string(input)
	cmd := exec.Command("/usr/bin/python3", "-I", "-c", server)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	out, err := cmd.Output()
	if err == nil {
		err = json.Unmarshal(out, &r.Server)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	_ = json.NewEncoder(os.Stdout).Encode(r)
	os.Exit(7)
}

func start(t *testing.T, cmd *exec.Cmd) report {
	t.Helper()
	cmd.Stdin = strings.NewReader("input")
	out, err := cmd.Output()
	var exit *exec.ExitError
	var r report
	if !errors.As(err, &exit) || exit.ExitCode() != 7 || len(exit.Stderr) != 0 || json.Unmarshal(out, &r) != nil {
		t.Fatalf("%v %s %+v", err, out, exit)
	}
	return r
}

func TestDaemonAnswersForItself(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// A mark that another process left behind must not count.
	for _, mark := range []string{"", "GRAI_DISCLAIMED=1"} {
		cmd := exec.Command(exe, "daemon", "--foreground", "two words")
		cmd.Env = append(os.Environ(), mark)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		r := start(t, cmd)
		if r.Refused != "" || r.Server.Answers != r.PID {
			t.Errorf("another program answers for it: %+v", r)
		}
		if r.Server.Input || r.Server.Screen {
			t.Errorf("it has the permissions of another app: %+v", r)
		}
		if r.PID != cmd.Process.Pid || r.Exe != exe || r.Input != "input" || r.Mark != "" || !slices.Equal(r.Args, cmd.Args) {
			t.Errorf("the process changed: %+v", r)
		}
	}
}

// A daemon that is still a part of another app must not start.
func TestCheckRefusesThePermissionsOfAnotherApp(t *testing.T) {
	if Check() == nil {
		t.Error("allowed the test program itself")
	}
	cmd := exec.Command(os.Args[0], "daemon", "app")
	r := start(t, cmd)
	if r.Refused == "" || r.PID == cmd.Process.Pid || r.Server.Answers != cmd.Process.Pid {
		t.Errorf("allowed a daemon with a mark alone: %+v", r)
	}
}
