//go:build windows

package platform

import (
	"errors"
	"fmt"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// openProcess opens pid with the given rights, mapping "no such process" to
// ErrNoProcess.
func openProcess(pid int, access uint32) (windows.Handle, error) {
	if pid > int(^uint32(0)) {
		return 0, ErrNoProcess
	}
	h, err := windows.OpenProcess(access, false, uint32(pid))
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return 0, ErrNoProcess
		}
		return 0, fmt.Errorf("platform: open process %d: %w", pid, err)
	}
	return h, nil
}

// handleExited reports whether the process behind h has ended. A handle can
// outlive its process, so OpenProcess succeeding proves nothing on its own.
func handleExited(h windows.Handle) bool {
	state, err := windows.WaitForSingleObject(h, 0)
	return err == nil && state == windows.WAIT_OBJECT_0
}

// processUserIsSelf reports whether the process behind h runs as this
// process's user.
func processUserIsSelf(h windows.Handle) (bool, error) {
	var token windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token); err != nil {
		return false, err
	}
	defer token.Close()
	peer, err := token.GetTokenUser()
	if err != nil {
		return false, err
	}
	self, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false, err
	}
	return windows.EqualSid(peer.User.Sid, self.User.Sid), nil
}

func processCommand(pid int) (string, []string, bool, error) {
	h, err := openProcess(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE)
	if err != nil {
		return "", nil, false, err
	}
	defer windows.CloseHandle(h)
	if handleExited(h) {
		return "", nil, false, ErrNoProcess
	}
	same, err := processUserIsSelf(h)
	if err != nil {
		return "", nil, false, fmt.Errorf("platform: inspect the user of process %d: %w", pid, err)
	}
	if !same {
		return "", nil, false, nil
	}
	var image [32768]uint16
	n := uint32(len(image))
	if err := windows.QueryFullProcessImageName(h, 0, &image[0], &n); err != nil {
		return "", nil, true, fmt.Errorf("platform: read the executable of process %d: %w", pid, err)
	}
	args, err := processCommandLine(h)
	if err != nil {
		return "", nil, true, fmt.Errorf("platform: read the command of process %d: %w", pid, err)
	}
	return windows.UTF16ToString(image[:n]), args, true, nil
}

// processCommandLine reads the command line of the process behind h and
// splits it the way the C runtime does.
func processCommandLine(h windows.Handle) ([]string, error) {
	// ProcessCommandLineInformation returns a UNICODE_STRING followed by its text.
	var cmd struct {
		header windows.NTUnicodeString
		text   [32768]uint16
	}
	var used uint32
	if err := windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, unsafe.Pointer(&cmd), uint32(unsafe.Sizeof(cmd)), &used); err != nil {
		return nil, err
	}
	if cmd.header.Buffer != &cmd.text[0] || cmd.header.Length%2 != 0 ||
		uint32(unsafe.Sizeof(cmd.header))+uint32(cmd.header.Length) > used {
		return nil, errors.New("unexpected command line layout")
	}
	return windows.DecomposeCommandLine(string(utf16.Decode(cmd.text[:cmd.header.Length/2])))
}

func processExited(pid int) bool {
	h, err := openProcess(pid, windows.SYNCHRONIZE)
	if errors.Is(err, ErrNoProcess) {
		return true
	}
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	return handleExited(h)
}
