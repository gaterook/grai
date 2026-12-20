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
	cmd   *exec.Cmd
	stdin io.WriteCloser
	// stdout and stderr are the read ends of the server's output pipes. GRAI
	// owns them, unlike pipes from cmd.StdoutPipe, which Wait closes as soon
	// as the server exits: an answer written just before the exit was then
	// lost. They are closed exitDrainDelay after the exit, or by Close.
	stdout *os.File
	stderr *os.File

	// writeSem lets one frame be written at a time; a writer waits for it no longer than
	// its context allows.
	writeSem  chan struct{}
	answering atomic.Int32 // replies to server requests on their way
	nextID    atomic.Int64

	mu       sync.Mutex
	pending  map[int64]chan stdioOutcome
	closed   bool
	closeErr error
	// exited is set once the server process has exited. Its last answers
	// may still be in the pipe, and calls already sent still get them, but
	// the transport is no longer alive.
	exited     bool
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
	stdout, stdoutW, err := os.Pipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("extmcp: stdio stdout pipe: %w", err)
	}
	stderr, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = stdoutW.Close()
		return nil, fmt.Errorf("extmcp: stdio stderr pipe: %w", err)
	}
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW

	err = cmd.Start()
	// The server holds its own copies of the write ends; with these closed,
	// the readers see the pipes end once it and its children have exited.
	_ = stdoutW.Close()
	_ = stderrW.Close()
	if err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = stderr.Close()
		return nil, fmt.Errorf("extmcp: start stdio command %q: %w", cfg.Command, err)
	}

	t := &stdioTransport{
		cmd:        cmd,
		stdin:      stdin,
		stdout:     stdout,
		stderr:     stderr,
		pending:    make(map[int64]chan stdioOutcome),
		writeSem:   make(chan struct{}, 1),
		doneCh:     make(chan struct{}),
		waitDoneCh: make(chan struct{}),
	}

	go t.drainStderr(stderr)
	go t.readLoop()
	go func() {
		_ = cmd.Wait()
		t.mu.Lock()
		t.exited = true
		t.mu.Unlock()
		close(t.waitDoneCh)
		// What the server wrote before it exited is still in the pipes, and
		// the readers drain it before they see the pipes end. A process the
		// server started may hold the pipes open; they are closed
		// exitDrainDelay after the exit, so the readers end in any case.
		time.AfterFunc(exitDrainDelay, t.closePipes)
	}()

	return t, nil
}

// exitDrainDelay is how long after a server's exit its output pipes stay open
// for the readers to drain what it wrote before it exited.
const exitDrainDelay = 2 * time.Second

func (t *stdioTransport) closePipes() {
	_ = t.stdout.Close()
	_ = t.stderr.Close()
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

func (t *stdioTransport) Alive() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return !t.closed && !t.exited
}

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
	if err := t.writeMessage(ctx, msg); err != nil {
		t.removePending(id)
		return nil, err
	}

	select {
	case out := <-ch:
		return out.result, out.err
	case <-ctx.Done():
		t.removePending(id)
		reason := ctx.Err().Error()
		go func() {
			nctx, cancel := context.WithTimeout(context.Background(), answerWriteTimeout)
			defer cancel()
			_ = t.Notify(nctx, "notifications/cancelled", map[string]any{"requestId": id, "reason": reason})
		}()
		return nil, ctx.Err()
	}
}

func (t *stdioTransport) Notify(ctx context.Context, method string, params any) error {
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		rawParams = b
	}
	return t.writeMessage(ctx, rpcMessage{
		JSONRPC: "2.0",
		Method:  method,
		Params:  rawParams,
	})
}

const (
	// maxPendingAnswers replies to server requests may wait to be written at a time; a
	// server that sends more while it doesn't read its input gets no more replies.
	maxPendingAnswers = 16
	// answerWriteTimeout bounds writing a reply or a cancellation notice.
	answerWriteTimeout = 5 * time.Second
)

// answer sends a reply to a server request without holding up the read loop.
func (t *stdioTransport) answer(msg any) {
	for {
		n := t.answering.Load()
		if n >= maxPendingAnswers {
			return
		}
		if t.answering.CompareAndSwap(n, n+1) {
			break
		}
	}
	go func() {
		defer t.answering.Add(-1)
		ctx, cancel := context.WithTimeout(context.Background(), answerWriteTimeout)
		defer cancel()
		_ = t.writeMessage(ctx, msg)
	}()
}

// writeMessage writes one frame, waiting no longer than ctx allows. A frame that can't be
// written in that time means the server stopped reading its input: the transport ends, so
// the stuck write and every waiting call return, and the next request starts the server
// again.
func (t *stdioTransport) writeMessage(ctx context.Context, msg any) error {
	frame, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if len(frame) > maxFrameBytes {
		return fmt.Errorf("extmcp: frame exceeds %d bytes", maxFrameBytes)
	}
	frame = append(frame, '\n')

	select {
	case t.writeSem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	t.mu.Lock()
	closed := t.closed
	t.mu.Unlock()
	if closed {
		<-t.writeSem
		return ErrTransportClosed
	}
	written := make(chan error, 1)
	go func() {
		_, err := t.stdin.Write(frame)
		<-t.writeSem
		written <- err
	}()
	select {
	case err := <-written:
		if err != nil {
			return fmt.Errorf("%w: %v", ErrTransportClosed, err)
		}
		return nil
	case <-ctx.Done():
		go func() { _ = t.Close() }()
		return fmt.Errorf("%w: the server stopped reading its input", ErrTransportClosed)
	}
}

// testHookReadLine, when set, runs before the read loop reads each line.
var testHookReadLine atomic.Pointer[func()]

func (t *stdioTransport) readLoop() {
	reader := bufio.NewReaderSize(t.stdout, 64*1024)
	var readErr error
	for {
		if hook := testHookReadLine.Load(); hook != nil {
			(*hook)()
		}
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
	// A request from the server (its id may be a string) is answered at once: a ping
	// with an empty result, anything else (roots, sampling, elicitation: GRAI offers
	// none) with an error, so the server never waits for an answer that won't come.
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	if json.Unmarshal(trimmed, &req) == nil && req.Method != "" {
		if id := bytes.TrimSpace(req.ID); len(id) > 0 && string(id) != "null" {
			answer := map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(id)}
			if req.Method == "ping" {
				answer["result"] = json.RawMessage(`{}`)
			} else {
				answer["error"] = RPCError{Code: -32601, Message: "Method not found: GRAI does not offer " + truncateSnippet(req.Method, 80)}
			}
			t.answer(answer)
		}
		return
	}
	var msg rpcMessage
	if err := json.Unmarshal(trimmed, &msg); err != nil {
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

const (
	// keptStderrLines lines of a server's standard error are kept, the last
	// ones, each cut to keptStderrBytes bytes.
	keptStderrLines = 32
	keptStderrBytes = 512
)

// drainStderr reads the server's standard error until it ends and keeps its
// last lines. It never stops earlier: once nobody reads the pipe, the server's
// next write blocks, and with it the server. A line of any length is read to
// its end; only its start is kept.
func (t *stdioTransport) drainStderr(r io.Reader) {
	// A line longer than the buffer is longer than its kept start and line
	// break together, so it is kept as the start of what the buffer holds.
	br := bufio.NewReaderSize(r, 4096)
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			t.keepStderrLine(line)
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = br.ReadSlice('\n')
			}
		} else if len(line) > 0 {
			line = bytes.TrimSuffix(line, []byte{'\n'})
			t.keepStderrLine(bytes.TrimSuffix(line, []byte{'\r'}))
		}
		if err != nil {
			return
		}
	}
}

func (t *stdioTransport) keepStderrLine(line []byte) {
	kept := string(line[:min(len(line), keptStderrBytes)])
	t.stderrMu.Lock()
	defer t.stderrMu.Unlock()
	if len(t.stderrLines) >= keptStderrLines {
		t.stderrLines = t.stderrLines[1:]
	}
	t.stderrLines = append(t.stderrLines, kept)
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

	t.closePipes()
	t.finish(nil)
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
