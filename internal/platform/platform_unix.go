//go:build unix

package platform

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// ListenDaemon binds a 0600 Unix domain socket at <home>/run/daemon.sock.
// If a stale socket file exists, it probes connectivity before unlinking it;
// if another daemon is actively listening, ErrDaemonAlreadyRunning is returned.
func ListenDaemon(home string) (net.Listener, string, error) {
	runDir := RunDir(home)
	if err := EnsureOwnerDir(runDir); err != nil {
		return nil, "", err
	}
	sockPath := SocketPath(home)

	if info, err := os.Lstat(sockPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, "", fmt.Errorf("%w: %s", ErrSymlink, sockPath)
		}
		if info.Mode()&os.ModeSocket == 0 {
			return nil, "", fmt.Errorf("platform: %s exists and is not a socket", sockPath)
		}
		// Probe whether an existing daemon is still alive on this socket.
		if conn, derr := net.DialTimeout("unix", sockPath, 150*time.Millisecond); derr == nil {
			_ = conn.Close()
			return nil, "", fmt.Errorf("%w: %s", ErrDaemonAlreadyRunning, sockPath)
		}
		// Safe to remove stale socket.
		if rerr := os.Remove(sockPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return nil, "", fmt.Errorf("platform: remove stale socket %s: %w", sockPath, rerr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, "", fmt.Errorf("platform: stat socket %s: %w", sockPath, err)
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, "", fmt.Errorf("platform: listen unix %s: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		return nil, "", fmt.Errorf("platform: chmod socket %s: %w", sockPath, err)
	}
	return ln, sockPath, nil
}

// DialDaemon connects to the daemon Unix domain socket at <home>/run/daemon.sock.
func DialDaemon(home string, timeout time.Duration) (net.Conn, error) {
	sockPath := SocketPath(home)
	if info, err := os.Lstat(sockPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: %s", ErrSymlink, sockPath)
		}
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	conn, err := net.DialTimeout("unix", sockPath, timeout)
	if err != nil {
		return nil, fmt.Errorf("platform: dial unix %s: %w", sockPath, err)
	}
	return conn, nil
}

// ConfigureDetached configures cmd to run in a new session detached from the caller's controlling terminal.
func ConfigureDetached(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setsid = true
}

// CheckOwnerOnly verifies that path is not a symlink, matches isDir vs regular file,
// has no group/other permission bits (0700/0600 max), and is owned by the current effective UID.
func CheckOwnerOnly(path string, isDir bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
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
	if info.Mode().Perm()&0o077 != 0 {
		want := "0600"
		if isDir {
			want = "0700"
		}
		return fmt.Errorf("%w: %s has mode %04o (expected %s)", ErrBadPermissions, path, info.Mode().Perm(), want)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if int(st.Uid) != os.Geteuid() {
			return fmt.Errorf("%w: %s owned by uid %d (current euid %d)", ErrWrongOwner, path, st.Uid, os.Geteuid())
		}
	}
	return nil
}

// SetOwnerOnlyACL enforces 0700 (dir) or 0600 (file) permissions on Unix after rejecting symlinks.
func SetOwnerOnlyACL(path string, isDir bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s", ErrSymlink, path)
	}
	mode := os.FileMode(0o600)
	if isDir {
		mode = 0o700
	}
	return os.Chmod(path, mode)
}

// daemonServerPID returns the PID of the process at the other end of a daemon
// socket connection, or 0 when the kernel does not report it.
func daemonServerPID(conn net.Conn) int {
	peer, err := SocketPeer(conn)
	if err != nil {
		return 0
	}
	return peer.PID
}
