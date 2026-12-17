package extmcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gaterook/grai/internal/vault"
)

type stdioOutcome struct {
	result json.RawMessage
	err    error
}

type stdioTransport struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser

	writeMu sync.Mutex
	nextID  atomic.Int64

	mu         sync.Mutex
	pending    map[int64]chan stdioOutcome
	closed     bool
	closeErr   error
	doneCh     chan struct{}
	waitDoneCh chan struct{}

	stderrMu    sync.Mutex
	stderrLines []string
}

func startStdioTransport(ctx context.Context, cfg Config, secrets SecretResolver) (*stdioTransport, error) {
	env, err := buildSubprocessEnv(ctx, cfg, secrets)
	if err != nil {
		return nil, err
	}

	cmd := exec.Command(cfg.Command, cfg.Args...)
	if cfg.Cwd != "" {
		cmd.Dir = cfg.Cwd
	}
	cmd.Env = env

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("extmcp: stdio stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("extmcp: stdio stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, fmt.Errorf("extmcp: stdio stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = stderr.Close()
		return nil, fmt.Errorf("extmcp: start stdio command %q: %w", cfg.Command, err)
	}

	t := &stdioTransport{
		cmd:        cmd,
		stdin:      stdin,
		stdout:     stdout,
		pending:    make(map[int64]chan stdioOutcome),
		doneCh:     make(chan struct{}),
		waitDoneCh: make(chan struct{}),
	}

	go t.drainStderr(stderr)
	go t.readLoop()
	go func() {
		defer close(t.waitDoneCh)
		_ = cmd.Wait()
	}()

	return t, nil
}

func buildSubprocessEnv(ctx context.Context, cfg Config, secrets SecretResolver) ([]string, error) {
	envMap := make(map[string]string)

	// Minimal baseline OS environment so runtimes (node, python, go, binaries) work reliably.
	if runtime.GOOS == "windows" {
		for _, k := range []string{"SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "PATH", "USERPROFILE", "TEMP", "TMP", "APPDATA", "LOCALAPPDATA"} {
			if v, ok := os.LookupEnv(k); ok {
				envMap[k] = v
			}
		}
	} else {
		for _, k := range []string{"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "USER"} {
			if v, ok := os.LookupEnv(k); ok {
				envMap[k] = v
			}
		}
		if _, ok := envMap["PATH"]; !ok {
			envMap["PATH"] = "/usr/local/bin:/usr/bin:/bin"
		}
		if _, ok := envMap["LANG"]; !ok {
			envMap["LANG"] = "C.UTF-8"
		}
	}

	for _, k := range cfg.InheritEnv {
		if v, ok := os.LookupEnv(k); ok {
			envMap[k] = v
		}
	}
	for k, v := range cfg.Env {
		envMap[k] = v
	}

	// Resolve secrets per launch; never log resolved values and wipe temporary byte slices.
	if len(cfg.SecretEnv) > 0 {
		if secrets == nil {
			return nil, fmt.Errorf("%w: secretEnv configured without SecretResolver", ErrInvalidConfig)
		}
		keys := make([]string, 0, len(cfg.SecretEnv))
		for k := range cfg.SecretEnv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, envName := range keys {
			field := cfg.SecretEnv[envName]
			raw, err := secrets.ResolveSecret(ctx, field)
			if err != nil {
				return nil, fmt.Errorf("extmcp: resolve secret env %q: %w", envName, err)
			}
			envMap[envName] = string(raw)
			vault.ZeroBytes(raw)
		}
	}

	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+envMap[k])
	}
	return out, nil
}

func (t *stdioTransport) SetProtocolVersion(string) {}

func (t *stdioTransport) Request(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id := t.nextID.Add(1)
	ch := make(chan stdioOutcome, 1)

	t.mu.Lock()
	if t.closed {
		err := t.closeErr
		t.mu.Unlock()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrTransportClosed, err)
		}
		return nil, ErrTransportClosed
	}
	t.pending[id] = ch
	t.mu.Unlock()

	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			t.removePending(id)
			return nil, err
		}
		rawParams = b
	}

	msg := rpcMessage{
		JSONRPC: "2.0",
		ID:      &id,
		Method:  method,
		Params:  rawParams,
	}
	if err := t.writeMessage(msg); err != nil {
		t.removePending(id)
		return nil, err
	}

	select {
	case out := <-ch:
		return out.result, out.err
	case <-ctx.Done():
		t.removePending(id)
		_ = t.Notify(context.Background(), "notifications/cancelled", map[string]any{
			"requestId": id,
			"reason":    ctx.Err().Error(),
		})
		return nil, ctx.Err()
	}
}

func (t *stdioTransport) Notify(_ context.Context, method string, params any) error {
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		rawParams = b
	}
	return t.writeMessage(rpcMessage{
		JSONRPC: "2.0",
		Method:  method,
		Params:  rawParams,
	})
}

func (t *stdioTransport) writeMessage(msg rpcMessage) error {
	frame, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if len(frame) > maxFrameBytes {
		return fmt.Errorf("extmcp: frame exceeds %d bytes", maxFrameBytes)
	}
	frame = append(frame, '\n')

	t.writeMu.Lock()
	defer t.writeMu.Unlock()

	t.mu.Lock()
	closed := t.closed
	t.mu.Unlock()
	if closed {
		return ErrTransportClosed
	}
	if _, err := t.stdin.Write(frame); err != nil {
		return fmt.Errorf("%w: %v", ErrTransportClosed, err)
	}
	return nil
}

func (t *stdioTransport) readLoop() {
	reader := bufio.NewReaderSize(t.stdout, 64*1024)
	var readErr error
	for {
		line, err := readBoundedLine(reader, maxFrameBytes)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				readErr = err
			}
			break
		}
		t.dispatchLine(line)
	}
	t.finish(readErr)
}

func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var out []byte
	for {
		frag, isPrefix, err := r.ReadLine()
		if err != nil {
			if len(out) > 0 && errors.Is(err, io.EOF) {
				return out, nil
			}
			return nil, err
		}
		if len(out)+len(frag) > maxBytes {
			return nil, fmt.Errorf("extmcp: upstream frame exceeds %d bytes", maxBytes)
		}
		out = append(out, frag...)
		if !isPrefix {
			return out, nil
		}
	}
}

func (t *stdioTransport) dispatchLine(line []byte) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return
	}
	var msg rpcMessage
	if err := json.Unmarshal(trimmed, &msg); err != nil {
		return
	}
	// Handle server-initiated ping requests cleanly.
	if msg.Method == "ping" && msg.ID != nil {
		_ = t.writeMessage(rpcMessage{
			JSONRPC: "2.0",
			ID:      msg.ID,
			Result:  json.RawMessage(`{}`),
		})
		return
	}
	if msg.ID != nil && msg.Method == "" {
		ch := t.removePending(*msg.ID)
		if ch == nil {
			return
		}
		if msg.Error != nil {
			ch <- stdioOutcome{err: msg.Error}
			return
		}
		res := append(json.RawMessage(nil), msg.Result...)
		ch <- stdioOutcome{result: res}
	}
}

func (t *stdioTransport) removePending(id int64) chan stdioOutcome {
	t.mu.Lock()
	defer t.mu.Unlock()
	ch := t.pending[id]
	delete(t.pending, id)
	return ch
}

func (t *stdioTransport) drainStderr(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 32*1024)
	for sc.Scan() {
		line := sc.Text()
		if len(line) > 512 {
			line = line[:512]
		}
		t.stderrMu.Lock()
		if len(t.stderrLines) >= 32 {
			t.stderrLines = t.stderrLines[1:]
		}
		t.stderrLines = append(t.stderrLines, line)
		t.stderrMu.Unlock()
	}
}

func (t *stdioTransport) finish(cause error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	t.closeErr = cause
	pending := make([]chan stdioOutcome, 0, len(t.pending))
	for id, ch := range t.pending {
		pending = append(pending, ch)
		delete(t.pending, id)
	}
	t.mu.Unlock()

	err := ErrTransportClosed
	if cause != nil {
		err = fmt.Errorf("%w: %v", ErrTransportClosed, cause)
	}
	for _, ch := range pending {
		ch <- stdioOutcome{err: err}
	}
	close(t.doneCh)
}

// Close closes stdin, waits briefly for clean exit, kills if needed, and always reaps the child process.
func (t *stdioTransport) Close() error {
	t.mu.Lock()
	alreadyClosed := t.closed
	t.mu.Unlock()

	_ = t.stdin.Close()

	select {
	case <-t.waitDoneCh:
	case <-time.After(1500 * time.Millisecond):
		if t.cmd != nil && t.cmd.Process != nil {
			_ = t.cmd.Process.Kill()
		}
		select {
		case <-t.waitDoneCh:
		case <-time.After(2 * time.Second):
		}
	}

	_ = t.stdout.Close()
	if !alreadyClosed {
		t.finish(nil)
	}
	<-t.doneCh
	return nil
}

func (t *stdioTransport) stderrSummary() string {
	t.stderrMu.Lock()
	defer t.stderrMu.Unlock()
	if len(t.stderrLines) == 0 {
		return ""
	}
	return strings.Join(t.stderrLines, "\n")
}
