//go:build windows

package platform

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// ListenDaemon creates a local Windows Named Pipe (`\\.\pipe\grai-<sha256(home)[:16]>`)
// protected by an owner-only DACL ("D:P(A;;GA;;;OW)").
func ListenDaemon(home string) (net.Listener, string, error) {
	if err := EnsureOwnerDir(RunDir(home)); err != nil {
		return nil, "", err
	}
	pipeName := PipeName(home)
	ln, err := winio.ListenPipe(pipeName, &winio.PipeConfig{
		SecurityDescriptor: "D:P(A;;GA;;;OW)",
		InputBufferSize:    65536,
		OutputBufferSize:   65536,
	})
	if err != nil {
		return nil, "", fmt.Errorf("platform: listen pipe %s: %w", pipeName, err)
	}
	return ln, pipeName, nil
}

// DialDaemon connects to the local Windows Named Pipe for home.
func DialDaemon(home string, timeout time.Duration) (net.Conn, error) {
	pipeName := PipeName(home)
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	conn, err := winio.DialPipe(pipeName, &timeout)
	if err != nil {
		return nil, fmt.Errorf("platform: dial pipe %s: %w", pipeName, err)
	}
	return conn, nil
}

type windowsFileLock struct {
	f *os.File
}

func (l *windowsFileLock) Close() error {
	if l.f == nil {
		return nil
	}
	f := l.f
	l.f = nil
	var ol windows.Overlapped
	_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &ol)
	return f.Close()
}

// AcquireStartLock acquires an exclusive Windows file lock on <home>/run/daemon.lock via LockFileEx.
func AcquireStartLock(home string) (io.Closer, error) {
	return acquireWindowsFileLock(home, LockPath(home))
}

// AcquireBindLock acquires an exclusive Windows file lock on <home>/run/daemon-bind.lock via LockFileEx.
func AcquireBindLock(home string) (io.Closer, error) {
	return acquireWindowsFileLock(home, BindLockPath(home))
}

func acquireWindowsFileLock(home, lockPath string) (io.Closer, error) {
	if err := EnsureOwnerDir(RunDir(home)); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(lockPath); err == nil {
		if isReparseOrSymlink(lockPath, info) {
			return nil, fmt.Errorf("%w: %s", ErrSymlink, lockPath)
		}
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("platform: open lock file %s: %w", lockPath, err)
	}
	var ol windows.Overlapped
	if err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ol); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("platform: LockFileEx %s: %w", lockPath, err)
	}
	return &windowsFileLock{f: f}, nil
}

// ConfigureDetached configures cmd to run detached without a console window on Windows.
func ConfigureDetached(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS | windows.CREATE_NO_WINDOW
}

// OpenBrowser opens an http or https URL in the default Windows browser.
func OpenBrowser(rawURL string) error {
	safeURL, err := validateBrowserURL(rawURL)
	if err != nil {
		return err
	}
	cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", safeURL)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("platform: open browser: %w", err)
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// CheckOwnerOnly verifies on Windows that path is not a symlink or NTFS reparse point
// and matches isDir vs regular file without failing on POSIX mode bits.
func CheckOwnerOnly(path string, isDir bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if isReparseOrSymlink(path, info) {
		return fmt.Errorf("%w: %s", ErrSymlink, path)
	}
	if isDir {
		if !info.IsDir() {
			return fmt.Errorf("%w: %s", ErrNotDirectory, path)
		}
	} else {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: %s", ErrNotRegularFile, path)
		}
	}
	return nil
}

func isReparseOrSymlink(path string, info os.FileInfo) bool {
	if info.Mode()&os.ModeSymlink != 0 {
		return true
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		return false
	}
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

func clientPathsForHome(userHome string) ClientConfigPaths {
	codexHome, codexCfg, claudeCodeDir, claudeCodeCfg, cursorCfg := commonClientPaths(userHome)
	appData := strings.TrimSpace(os.Getenv("APPDATA"))
	if appData == "" && userHome != "" {
		appData = filepath.Join(userHome, "AppData", "Roaming")
	}
	out := ClientConfigPaths{
		CodexHome:        codexHome,
		CodexConfig:      codexCfg,
		ClaudeCodeDir:    claudeCodeDir,
		ClaudeCodeConfig: claudeCodeCfg,
		CursorConfig:     cursorCfg,
	}
	if appData != "" {
		claudeBase := filepath.Join(appData, "Claude")
		out.ClaudeDesktopConfig = filepath.Join(claudeBase, "claude_desktop_config.json")
		out.ClaudeDesktopExtensionsDir = filepath.Join(claudeBase, "Claude Extensions")
	}
	return out
}
