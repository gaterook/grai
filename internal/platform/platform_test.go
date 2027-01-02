package platform

import (
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func shortTempDir(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "windows" {
		dir, err := os.MkdirTemp("/tmp", "grai-p-")
		if err == nil {
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			return dir
		}
	}
	return t.TempDir()
}

func TestGraiHomeAndDerivedPaths(t *testing.T) {
	custom := filepath.Join(t.TempDir(), "custom-grai")
	t.Setenv("GRAI_HOME", custom)

	got, err := GraiHome()
	if err != nil {
		t.Fatalf("GraiHome: %v", err)
	}
	want, _ := filepath.Abs(custom)
	if got != want {
		t.Fatalf("GraiHome = %q, want %q", got, want)
	}

	if RunDir(got) != filepath.Join(got, "run") {
		t.Fatalf("unexpected RunDir: %q", RunDir(got))
	}
	if RuntimeDir(got) != filepath.Join(got, "runtime") {
		t.Fatalf("unexpected RuntimeDir: %q", RuntimeDir(got))
	}
	if DaemonMetaPath(got) != filepath.Join(got, "run", "daemon.json") {
		t.Fatalf("unexpected DaemonMetaPath: %q", DaemonMetaPath(got))
	}
	if LockPath(got) != filepath.Join(got, "run", "daemon.lock") {
		t.Fatalf("unexpected LockPath: %q", LockPath(got))
	}

	pipe := PipeName(got)
	if !strings.HasPrefix(pipe, `\\.\pipe\grai-`) || len(pipe) != len(`\\.\pipe\grai-`)+16 {
		t.Fatalf("unexpected PipeName format: %q", pipe)
	}
	if PipeName(got) != pipe {
		t.Fatal("PipeName must be deterministic")
	}

	// Default when GRAI_HOME is unset.
	t.Setenv("GRAI_HOME", "")
	defHome, err := GraiHome()
	if err != nil {
		t.Fatalf("default GraiHome: %v", err)
	}
	if !strings.HasSuffix(defHome, filepath.Join("", ".grai")) {
		t.Fatalf("default GraiHome = %q, expected .grai suffix", defHome)
	}
}

func TestListenAndDialDaemonIPCAndStaleCleanup(t *testing.T) {
	home := shortTempDir(t)

	ln, addr, err := ListenDaemon(home)
	if err != nil {
		t.Fatalf("ListenDaemon: %v", err)
	}
	if addr == "" {
		t.Fatal("expected non-empty listen address")
	}

	if runtime.GOOS != "windows" {
		fi, err := os.Lstat(addr)
		if err != nil {
			t.Fatalf("stat socket: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("socket perm = %04o, want 0600", fi.Mode().Perm())
		}
	}

	// Echo server goroutine accepting multiple connections until listener closes.
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	// Second ListenDaemon while first is live must fail cleanly.
	if runtime.GOOS != "windows" {
		if ln2, _, err := ListenDaemon(home); !errors.Is(err, ErrDaemonAlreadyRunning) {
			if ln2 != nil {
				_ = ln2.Close()
			}
			t.Fatalf("expected ErrDaemonAlreadyRunning, got %v", err)
		}
	}

	conn, err := DialDaemon(home, 2*time.Second)
	if err != nil {
		t.Fatalf("DialDaemon: %v", err)
	}
	msg := "hello-grai-ipc"
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatalf("write: %v", err)
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	_ = conn.Close()
	if string(buf) != msg {
		t.Fatalf("echo = %q, want %q", buf, msg)
	}
	_ = ln.Close()
	<-srvDone

	// Verify stale socket cleanup on Unix.
	if runtime.GOOS != "windows" {
		staleLn, err := net.Listen("unix", SocketPath(home))
		if err != nil {
			t.Fatalf("create stale socket: %v", err)
		}
		if ul, ok := staleLn.(*net.UnixListener); ok {
			ul.SetUnlinkOnClose(false)
		}
		_ = staleLn.Close()

		ln3, _, err := ListenDaemon(home)
		if err != nil {
			t.Fatalf("ListenDaemon should clean up stale socket: %v", err)
		}
		_ = ln3.Close()
	}
}

func TestAcquireStartLockExclusivity(t *testing.T) {
	home := shortTempDir(t)

	lock1, err := AcquireStartLock(home)
	if err != nil {
		t.Fatalf("AcquireStartLock 1: %v", err)
	}

	acquired := make(chan io.Closer, 1)
	go func() {
		l2, err := AcquireStartLock(home)
		if err != nil {
			return
		}
		acquired <- l2
	}()

	select {
	case l2 := <-acquired:
		_ = l2.Close()
		_ = lock1.Close()
		t.Fatal("second lock acquired while first lock still held")
	case <-time.After(150 * time.Millisecond):
		// Expected: blocked waiting for lock1.
	}

	if err := lock1.Close(); err != nil {
		t.Fatalf("close lock1: %v", err)
	}

	select {
	case l2 := <-acquired:
		_ = l2.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("second lock did not unblock after first lock closed")
	}
}

func TestCheckOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	ownerDir := filepath.Join(dir, "secure-dir")
	if err := EnsureOwnerDir(ownerDir); err != nil {
		t.Fatalf("EnsureOwnerDir: %v", err)
	}
	if err := CheckOwnerOnly(ownerDir, true); err != nil {
		t.Fatalf("CheckOwnerOnly dir: %v", err)
	}
	if err := CheckOwnerOnly(ownerDir, false); !errors.Is(err, ErrNotRegularFile) {
		t.Fatalf("expected ErrNotRegularFile for dir checked as file, got %v", err)
	}

	filePath := filepath.Join(ownerDir, "secret.bin")
	if err := os.WriteFile(filePath, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckOwnerOnly(filePath, false); err != nil {
		t.Fatalf("CheckOwnerOnly file: %v", err)
	}
	if err := CheckOwnerOnly(filePath, true); !errors.Is(err, ErrNotDirectory) {
		t.Fatalf("expected ErrNotDirectory for file checked as dir, got %v", err)
	}

	// Reject symlinks.
	sym := filepath.Join(ownerDir, "link")
	if err := os.Symlink(filePath, sym); err == nil {
		if err := CheckOwnerOnly(sym, false); !errors.Is(err, ErrSymlink) {
			t.Fatalf("expected ErrSymlink, got %v", err)
		}
	}

	// On Unix, reject group/other writable or readable modes.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(filePath, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := CheckOwnerOnly(filePath, false); !errors.Is(err, ErrBadPermissions) {
			t.Fatalf("expected ErrBadPermissions for 0644 file, got %v", err)
		}
		if err := os.Chmod(ownerDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := CheckOwnerOnly(ownerDir, true); !errors.Is(err, ErrBadPermissions) {
			t.Fatalf("expected ErrBadPermissions for 0755 dir, got %v", err)
		}
	}
}

func TestConfigureDetachedAndClientPathsAndBrowserValidation(t *testing.T) {
	cmd := exec.Command("echo", "ok")
	ConfigureDetached(cmd)
	if cmd.SysProcAttr == nil {
		t.Fatal("ConfigureDetached did not initialize SysProcAttr")
	}

	customCodex := filepath.Join(t.TempDir(), "my-codex")
	t.Setenv("CODEX_HOME", customCodex)
	paths := ClientPaths()
	if paths.CodexHome != customCodex {
		t.Fatalf("CodexHome = %q, want %q", paths.CodexHome, customCodex)
	}
	if paths.CodexConfig != filepath.Join(customCodex, "config.toml") {
		t.Fatalf("CodexConfig = %q", paths.CodexConfig)
	}
	if paths.ClaudeDesktopConfig == "" || paths.ClaudeDesktopExtensionsDir == "" || paths.ClaudeCodeDir == "" || paths.CursorConfig == "" ||
		paths.AntigravityConfig == "" || paths.AntigravityOldConfig == "" {
		t.Fatalf("incomplete ClientPaths: %+v", paths)
	}

	// OpenBrowser must reject non-http(s) URLs.
	for _, bad := range []string{"", "file:///etc/passwd", "javascript:alert(1)", "ftp://example.com"} {
		if err := OpenBrowser(bad); !errors.Is(err, ErrInvalidBrowserURL) {
			t.Fatalf("OpenBrowser(%q) = %v, want ErrInvalidBrowserURL", bad, err)
		}
	}
}
