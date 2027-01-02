package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/autoupdate"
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
func newStartLog(home string) (*os.File, error) { return newLog(home, startLogPath(home)) }

func newLog(home, path string) (*os.File, error) {
	if err := platform.EnsureOwnerDir(platform.RunDir(home)); err != nil {
		return nil, err
	}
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
	exe      string // what was started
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

// undoPatience is how long the daemon of an automatic update that nobody watches
// may take to answer. Codex gives a bridge 60 seconds. The end of a daemon that
// hangs and the start of the previous release have to fit in there too. It is a
// variable for tests.
var undoPatience = 30 * time.Second

func spawnDaemon(ctx context.Context, home, exe, installed string) (Meta, error) {
	if err := ctx.Err(); err != nil {
		return Meta{}, err
	}
	d, err := launchDaemon(home, exe)
	if err != nil {
		return Meta{}, err
	}
	// The child holds its own descriptor. Drop ours as soon as startup
	// finishes so a long-lived bridge cannot keep the log open on Windows.
	defer d.log.Close()
	limit := 20 * time.Second
	// A daemon that hangs after an automatic update would keep the data open and
	// GRAI from going back, so it gets its time whatever the caller does, and is
	// then stopped. Any other one may just be slow.
	undo := autoupdate.LoadUndo(home)
	if undo != nil {
		limit, ctx = undoPatience, context.WithoutCancel(ctx)
	}
	wait, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	for {
		meta, alive, err := probeDaemon(wait, home)
		if ConnectionRefused(err) {
			return Meta{}, err
		}
		// Every other error is an answer that came too late or not at all.
		if err == nil && alive && ((installed == "" && !outdated(home, exe, meta)) || (installed != "" && meta.Version == installed)) {
			return meta, nil
		}
		select {
		case <-d.exited:
			if stat, err := d.log.Stat(); err == nil && stat.Size() > startLogLimit {
				_ = d.log.Truncate(startLogLimit)
			}
			failed := startError(d.log)
			failed.exe = exe
			return Meta{}, d.blame(failed)
		case <-wait.Done():
			err := fmt.Errorf("daemon: waiting for GRAI at %s: %w", platform.DaemonAddress(home), wait.Err())
			if undo != nil {
				err = &verdict{errors.Join(err, d.stop())}
			}
			return Meta{}, err
		case <-time.After(30 * time.Millisecond):
		}
	}
}
