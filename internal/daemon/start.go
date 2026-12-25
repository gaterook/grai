package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/platform"
)

// hello asks the listener directly. PIDs can differ across namespaces.
// Legacy daemons close an unknown handshake without sending a reply.
func hello(ctx context.Context, home string) (Meta, bool, error) {
	var live Meta
	if err := ctx.Err(); err != nil {
		return live, false, err
	}
	conn, err := platform.DialDaemon(home, 250*time.Millisecond)
	if err != nil {
		return live, false, endpointError(home, err)
	}
	defer conn.Close()
	deadline := time.Now().Add(500 * time.Millisecond)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	_ = conn.SetDeadline(deadline)
	if err := json.NewEncoder(conn).Encode(handshakeMsg{Channel: "hello"}); err != nil {
		return Meta{}, false, err
	}
	if err := json.NewDecoder(io.LimitReader(conn, 64<<10)).Decode(&live); err != nil && !errors.Is(err, io.EOF) {
		return Meta{}, false, err
	}
	return live, true, nil
}

var errMetaMismatch = errors.New("daemon: the listening GRAI instance does not match daemon.json")

func probeDaemon(ctx context.Context, home string) (Meta, bool, error) {
	live, connected, err := hello(ctx, home)
	if err != nil || !connected {
		return Meta{}, false, err
	}
	meta, err := ReadMeta(home)
	if err != nil || meta.PID <= 0 || meta.Instance != live.Instance {
		return Meta{}, false, errMetaMismatch
	}
	if live.Instance != "" {
		return live, true, nil
	}
	return meta, true, nil
}

// A running daemon repairs its metadata every five seconds. Wait for that
// instead of starting a competing daemon against an answering endpoint.
func probeAfterRepair(ctx context.Context, home string) (Meta, bool, error) {
	deadline := time.Now().Add(6 * time.Second)
	for {
		meta, alive, err := probeDaemon(ctx, home)
		if !errors.Is(err, errMetaMismatch) || time.Now().After(deadline) {
			return meta, alive, err
		}
		if err := waitPoll(ctx); err != nil {
			return Meta{}, false, err
		}
	}
}

const startLogLimit = 64 << 10

func startLogPath(home string) string {
	return filepath.Join(platform.RunDir(home), "daemon-start.log")
}

// Create a fresh file rather than following or truncating an existing link.
// The caller holds the start lock.
func newStartLog(home string) (*os.File, error) {
	if err := platform.EnsureOwnerDir(platform.RunDir(home)); err != nil {
		return nil, err
	}
	path := startLogPath(home)
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("daemon: %s is not a regular file", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := platform.SetOwnerOnlyACL(path, false); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// Bound writes from the daemon itself. Passing an io.Writer to exec.Cmd
// instead of a file would break stderr when the short-lived CLI exits.
type limitedLog struct {
	mu   sync.Mutex
	file *os.File
	left int
}

func (w *limitedLog) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := min(w.left, len(b))
	if n != 0 {
		wrote, err := w.file.Write(b[:n])
		w.left -= wrote
		if err != nil {
			return wrote, err
		}
	}
	return len(b), nil
}

// StartLogWriter recognizes only stderr inherited from a detached launch.
// An interactive foreground daemon continues to log to the terminal.
func StartLogWriter(home string, stderr *os.File) io.Writer {
	file, err := stderr.Stat()
	if err != nil || !file.Mode().IsRegular() {
		return nil
	}
	path, err := os.Lstat(startLogPath(home))
	if err != nil || !os.SameFile(file, path) {
		return nil
	}
	return &limitedLog{file: stderr, left: startLogLimit}
}

// Error never includes log contents. Only the CLI's terminal output may
// display LastLine. A model-facing bridge only gets the path.
type StartError struct {
	Path     string
	LastLine string
}

func (e *StartError) Error() string {
	return fmt.Sprintf("GRAI daemon did not start. See %s.", e.Path)
}

func startError(f *os.File) *StartError {
	data := make([]byte, startLogLimit)
	n, _ := f.ReadAt(data, 0)
	line := strings.TrimSpace(string(data[:n]))
	line = line[strings.LastIndexByte(line, '\n')+1:]
	return &StartError{Path: f.Name(), LastLine: line[:min(len(line), 1024)]}
}

func spawnDaemon(ctx context.Context, home, exe, installed string) (Meta, error) {
	if err := ctx.Err(); err != nil {
		return Meta{}, err
	}
	logFile, err := newStartLog(home)
	if err != nil {
		return Meta{}, fmt.Errorf("daemon: create startup log: %w", err)
	}
	// On macOS the daemon gives up the permissions of this process by itself, because an
	// older GRAI can start it too. See internal/disclaim.
	cmd := exec.Command(exe, "daemon", "--foreground")
	platform.ConfigureDetached(cmd)
	cmd.Stderr = logFile
	cmd.Env = setEnvVar(os.Environ(), "GRAI_HOME", home)
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return Meta{}, fmt.Errorf("daemon: spawn detached daemon (%s): %w", exe, err)
	}
	// The child holds its own descriptor. Drop ours as soon as startup
	// finishes so a long-lived bridge cannot keep the log open on Windows.
	defer logFile.Close()
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	wait, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	for {
		meta, alive, err := probeDaemon(wait, home)
		if err != nil && !errors.Is(err, errMetaMismatch) {
			return Meta{}, err
		}
		if alive && ((installed == "" && !needsRestart(meta)) || (installed != "" && meta.Version == installed)) {
			return meta, nil
		}
		select {
		case <-exited:
			if stat, err := logFile.Stat(); err == nil && stat.Size() > startLogLimit {
				_ = logFile.Truncate(startLogLimit)
			}
			return Meta{}, startError(logFile)
		case <-wait.Done():
			return Meta{}, fmt.Errorf("daemon: waiting for GRAI at %s: %w", platform.DaemonAddress(home), wait.Err())
		case <-time.After(30 * time.Millisecond):
		}
	}
}
