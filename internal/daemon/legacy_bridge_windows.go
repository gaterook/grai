//go:build windows

package daemon

import (
	"net"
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
	if !isBridgeProcess(int(pid)) {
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
