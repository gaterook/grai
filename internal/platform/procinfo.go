package platform

import (
	"errors"
	"runtime"
	"strings"
)

// ErrNoProcess is returned by ProcessCommand for a process that does not
// exist or has exited, including a zombie that its parent has not reaped.
var ErrNoProcess = errors.New("platform: no such process")

// ProcessCommand describes the running process pid: its executable path, its
// argument vector (argv[0] first) and whether it runs as this process's user.
// For a process of another user it returns sameUser false with no executable
// or arguments, and nil error. A process that does not exist, has exited or
// is a zombie gives ErrNoProcess.
//
// A process can rewrite its own arguments, and a PID can be reused, so the
// answer identifies a process only together with other evidence (the engine
// lock's holder record, a pinned process handle). Arguments never include the
// environment.
func ProcessCommand(pid int) (exe string, args []string, sameUser bool, err error) {
	if pid <= 0 {
		return "", nil, false, ErrNoProcess
	}
	return processCommand(pid)
}

// ProcessExited reports whether pid no longer runs: true for a process that
// does not exist, has exited or is a zombie (an exited child that its parent
// has not reaped yet), and for pid <= 0. It is false for a live process and
// whenever the system does not say.
func ProcessExited(pid int) bool {
	if pid <= 0 {
		return true
	}
	return processExited(pid)
}

// IsGRAICommand reports whether exe and args are GRAI's own command for the
// given subcommand: the executable and argv[0] are both named grai (grai.exe
// on Windows, in any letter case), and argv[1] is subcommand.
func IsGRAICommand(exe string, args []string, subcommand string) bool {
	return isGRAICommand(runtime.GOOS, exe, args, subcommand)
}

func isGRAICommand(goos, exe string, args []string, subcommand string) bool {
	if subcommand == "" || len(args) < 2 || args[1] != subcommand {
		return false
	}
	return isGRAIExecutable(goos, exe) && isGRAIExecutable(goos, args[0])
}

func isGRAIExecutable(goos, path string) bool {
	if goos == "windows" {
		if i := strings.LastIndexAny(path, `\/`); i >= 0 {
			path = path[i+1:]
		}
		return strings.EqualFold(path, "grai.exe")
	}
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		path = path[i+1:]
	}
	return path == "grai"
}
