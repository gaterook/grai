//go:build windows

package daemon

import (
	"net"
	"path/filepath"
	"strings"
	"unicode/utf16"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// The caller holds sessMu, keeping the server side of this session open.
// Pin the peer with one handle for both inspection and termination.
func stopLegacyBridge(conn net.Conn) bool {
	pipe, ok := conn.(interface {
		winio.PipeConn
		Fd() uintptr
		IsClosed() bool
	})
	if !ok || pipe.IsClosed() {
		return false
	}
	h := windows.Handle(pipe.Fd())
	var pid uint32
	if windows.GetNamedPipeClientProcessId(h, &pid) != nil || pid == 0 || pid == windows.GetCurrentProcessId() {
		return false
	}
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(p)
	var token windows.Token
	if windows.OpenProcessToken(p, windows.TOKEN_QUERY, &token) != nil {
		return false
	}
	defer token.Close()
	peer, err := token.GetTokenUser()
	if err != nil {
		return false
	}
	self, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !windows.EqualSid(peer.User.Sid, self.User.Sid) || !isBridgeProcess(p) {
		return false
	}

	// Reject a disconnected or busy pipe, including a PID recycled before OpenProcess.
	var current, pending uint32
	peek := windows.NewLazySystemDLL("kernel32.dll").NewProc("PeekNamedPipe")
	if windows.GetNamedPipeClientProcessId(h, &current) != nil || current != pid || peek.Find() != nil {
		return false
	}
	live, _, _ := peek.Call(uintptr(h), 0, 0, 0, uintptr(unsafe.Pointer(&pending)), 0)
	if live == 0 || pending != 0 || pipe.IsClosed() || windows.TerminateProcess(p, 0) != nil {
		return false
	}
	state, err := windows.WaitForSingleObject(p, 1000)
	return err == nil && state == windows.WAIT_OBJECT_0
}

func isBridgeProcess(p windows.Handle) bool {
	var image [32768]uint16
	n := uint32(len(image))
	if windows.QueryFullProcessImageName(p, 0, &image[0], &n) != nil ||
		!strings.EqualFold(filepath.Base(windows.UTF16ToString(image[:n])), "grai.exe") {
		return false
	}

	// ProcessCommandLineInformation returns a UNICODE_STRING followed by its text.
	var cmd struct {
		header windows.NTUnicodeString
		text   [32768]uint16
	}
	var used uint32
	if windows.NtQueryInformationProcess(p, windows.ProcessCommandLineInformation, unsafe.Pointer(&cmd), uint32(unsafe.Sizeof(cmd)), &used) != nil ||
		cmd.header.Buffer != &cmd.text[0] || cmd.header.Length%2 != 0 ||
		uint32(unsafe.Sizeof(cmd.header))+uint32(cmd.header.Length) > used {
		return false
	}
	argv, err := windows.DecomposeCommandLine(string(utf16.Decode(cmd.text[:cmd.header.Length/2])))
	return err == nil && len(argv) >= 2 && strings.EqualFold(filepath.Base(argv[0]), "grai.exe") && argv[1] == "mcp"
}
