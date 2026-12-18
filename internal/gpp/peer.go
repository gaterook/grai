package gpp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"runtime"
	"runtime/debug"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// ErrPeerClosed indicates that the remote peer closed its stream or violated framing.
var ErrPeerClosed = errors.New("gpp: peer closed")

// PeerHandler processes incoming requests and notifications from the remote side.
type PeerHandler interface {
	// HandleRequest runs in its own goroutine per incoming request.
	// Returning *RPCError sends a JSON-RPC error response; any other error sends -32603.
	HandleRequest(ctx context.Context, method string, params json.RawMessage) (any, error)
	// HandleNotification runs synchronously on the reader goroutine in strict frame order.
	// Because it runs before the next frame is read, a taint/add notification sent before
	// a response is guaranteed to be processed before that response is delivered to its caller.
	HandleNotification(method string, params json.RawMessage)
}

// PeerOptions configures a JsonRpcPeer.
type PeerOptions struct {
	// HostIDs causes outgoing request IDs to use string form ("h1", "h2", ...).
	// Core peers use false (numeric IDs 1, 2, ...).
	HostIDs bool
	// MaxFrameBytes caps frame length (excluding '\n'). Defaults to MaxFrameBytes (8 MiB).
	MaxFrameBytes int
	// MaxIncoming limits concurrent incoming requests. Defaults to 64.
	MaxIncoming int
	// WriteTimeout bounds writing a single frame if set.
	WriteTimeout time.Duration
	// OnStrayLine receives non-JSON-object stdout lines (truncated to 200 runes).
	OnStrayLine func(line string)
}

type pendingCall struct {
	ch chan rpcOutcome
}

type rpcOutcome struct {
	result json.RawMessage
	err    error
}

// JsonRpcPeer implements bidirectional GPP/1 JSON-RPC 2.0 over NDJSON streams.
type JsonRpcPeer struct {
	in      io.Reader
	out     io.Writer
	closer  func()
	handler PeerHandler
	opts    PeerOptions

	writeMu sync.Mutex
	nextID  atomic.Int64

	mu      sync.Mutex
	pending map[string]*pendingCall
	running map[string]context.CancelFunc
	closed  bool
	closeCh chan struct{}
	closeErr error

	inFlight atomic.Int64
	wg       sync.WaitGroup
}

// NewPeer creates a JsonRpcPeer. Call Start() to begin reading frames.
func NewPeer(in io.Reader, out io.Writer, handler PeerHandler, opts PeerOptions) *JsonRpcPeer {
	if opts.MaxFrameBytes <= 0 {
		opts.MaxFrameBytes = MaxFrameBytes
	}
	if opts.MaxIncoming <= 0 {
		opts.MaxIncoming = 64
	}
	return &JsonRpcPeer{
		in:      in,
		out:     out,
		handler: handler,
		opts:    opts,
		pending: make(map[string]*pendingCall),
		running: make(map[string]context.CancelFunc),
		closeCh: make(chan struct{}),
	}
}

// Start launches the reader loop goroutine.
func (p *JsonRpcPeer) Start() *JsonRpcPeer {
	go p.readLoop()
	return p
}

// Closed returns a channel that closes when the peer's read loop finishes.
func (p *JsonRpcPeer) Closed() <-chan struct{} {
	return p.closeCh
}

// CloseErr returns the error that terminated the read loop (nil on clean EOF).
func (p *JsonRpcPeer) CloseErr() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closeErr
}

// InFlight returns the number of incoming requests currently executing.
func (p *JsonRpcPeer) InFlight() int64 {
	return p.inFlight.Load()
}

// Close marks the peer closed and cancels all running incoming requests.
func (p *JsonRpcPeer) Close() {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
	}
	cancels := make([]context.CancelFunc, 0, len(p.running))
	for _, c := range p.running {
		cancels = append(cancels, c)
	}
	p.mu.Unlock()
	for _, c := range cancels {
		c()
	}
	if c, ok := p.out.(io.Closer); ok {
		_ = c.Close()
	}
	if c, ok := p.in.(io.Closer); ok {
		_ = c.Close()
	}
}

// Call sends a JSON-RPC request and waits for its result or context cancellation.
// If ctx is cancelled before a response arrives, a $/cancel notification is sent automatically.
func (p *JsonRpcPeer) Call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id := p.allocID()
	key := id.Key()
	call := &pendingCall{ch: make(chan rpcOutcome, 1)}

	p.mu.Lock()
	if p.closed {
		err := p.closeErr
		p.mu.Unlock()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrPeerClosed, err)
		}
		return nil, ErrPeerClosed
	}
	p.pending[key] = call
	p.mu.Unlock()

	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			p.removePending(key)
			return nil, err
		}
		rawParams = b
	}

	env := Envelope{
		JSONRPC: "2.0",
		ID:      &id,
		Method:  method,
		Params:  rawParams,
	}
	if err := p.writeFrame(env); err != nil {
		p.removePending(key)
		if errors.Is(err, errOversizedFrame) {
			return nil, &RPCError{
				Code:    ErrCodeInvalidParams,
				Message: fmt.Sprintf("The request %s is larger than %d bytes: it wasn't sent", method, p.opts.MaxFrameBytes),
			}
		}
		return nil, err
	}

	select {
	case outcome := <-call.ch:
		return outcome.result, outcome.err
	case <-ctx.Done():
		p.removePending(key)
		reason := "cancelled"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			reason = "deadline"
		}
		_ = p.Notify(MethodCancel, CancelParams{ID: id, Reason: reason})
		return nil, ctx.Err()
	}
}

// Notify sends a JSON-RPC notification (no ID, no response).
// Oversized notifications are dropped without breaking the conversation.
func (p *JsonRpcPeer) Notify(method string, params any) error {
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		rawParams = b
	}
	env := Envelope{
		JSONRPC: "2.0",
		Method:  method,
		Params:  rawParams,
	}
	err := p.writeFrame(env)
	if errors.Is(err, errOversizedFrame) {
		return nil
	}
	return err
}

func (p *JsonRpcPeer) allocID() RequestID {
	n := p.nextID.Add(1)
	if p.opts.HostIDs {
		return StrID("h" + strconv.FormatInt(n, 10))
	}
	return NumID(n)
}

func (p *JsonRpcPeer) removePending(key string) *pendingCall {
	p.mu.Lock()
	defer p.mu.Unlock()
	c := p.pending[key]
	delete(p.pending, key)
	return c
}

var errOversizedFrame = errors.New("gpp: frame exceeds maxFrameBytes")

func (p *JsonRpcPeer) writeFrame(env Envelope) error {
	frame, err := json.Marshal(env)
	if err != nil {
		return err
	}
	defer wipeBytes(frame)

	if len(frame) > p.opts.MaxFrameBytes {
		return errOversizedFrame
	}
	buf := make([]byte, len(frame)+1)
	copy(buf, frame)
	buf[len(frame)] = '\n'
	defer wipeBytes(buf)

	p.writeMu.Lock()
	defer p.writeMu.Unlock()

	p.mu.Lock()
	isClosed := p.closed
	p.mu.Unlock()
	if isClosed {
		return ErrPeerClosed
	}

	if p.opts.WriteTimeout > 0 {
		type writeResult struct{ err error }
		done := make(chan writeResult, 1)
		go func() {
			_, werr := p.out.Write(buf)
			done <- writeResult{err: werr}
		}()
		select {
		case res := <-done:
			if res.err != nil {
				return fmt.Errorf("%w: %v", ErrPeerClosed, res.err)
			}
			return nil
		case <-time.After(p.opts.WriteTimeout):
			p.Close()
			return fmt.Errorf("%w: write timeout after %s", ErrPeerClosed, p.opts.WriteTimeout)
		}
	}

	if _, err := p.out.Write(buf); err != nil {
		return fmt.Errorf("%w: %v", ErrPeerClosed, err)
	}
	return nil
}

func (p *JsonRpcPeer) readLoop() {
	reader := bufio.NewReaderSize(p.in, 64*1024)
	var readErr error

	for {
		line, err := readLineBounded(reader, p.opts.MaxFrameBytes)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				readErr = err
			}
			break
		}
		p.dispatch(line)
		wipeBytes(line)
	}

	p.finish(readErr)
}

// readLineBounded reads one '\n'-delimited frame without allowing unbounded memory growth.
// Returns errOversizedFrame if a line exceeds maxBytes.
func readLineBounded(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var out []byte
	for {
		frag, isPrefix, err := r.ReadLine()
		if err != nil {
			if len(out) > 0 && errors.Is(err, io.EOF) {
				return out, nil
			}
			wipeBytes(out)
			return nil, err
		}
		if len(out)+len(frag) > maxBytes {
			wipeBytes(out)
			return nil, errOversizedFrame
		}
		out = append(out, frag...)
		if !isPrefix {
			return out, nil
		}
	}
}

func (p *JsonRpcPeer) dispatch(line []byte) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return
	}
	if trimmed[0] != '{' {
		p.reportStray(trimmed)
		return
	}
	var env Envelope
	if err := json.Unmarshal(trimmed, &env); err != nil {
		p.reportStray(trimmed)
		return
	}

	// Incoming request or notification.
	if env.Method != "" {
		if env.ID == nil {
			p.onNotification(env.Method, env.Params)
		} else {
			p.startIncoming(*env.ID, env.Method, env.Params)
		}
		return
	}

	// Incoming response.
	if env.ID != nil && (len(env.Result) > 0 || env.Error != nil) {
		c := p.removePending(env.ID.Key())
		if c == nil {
			return // late answer for cancelled request
		}
		if env.Error != nil {
			c.ch <- rpcOutcome{err: env.Error}
		} else {
			// Copy result out because line will be wiped right after dispatch.
			res := make([]byte, len(env.Result))
			copy(res, env.Result)
			c.ch <- rpcOutcome{result: res}
		}
		return
	}

	p.reportStray(trimmed)
}

func (p *JsonRpcPeer) onNotification(method string, params json.RawMessage) {
	if method == MethodCancel {
		var cp CancelParams
		if err := json.Unmarshal(params, &cp); err == nil {
			p.mu.Lock()
			cancel := p.running[cp.ID.Key()]
			p.mu.Unlock()
			if cancel != nil {
				cancel()
			}
		}
		return
	}
	if p.handler != nil {
		// Copy params so handler owns memory past buffer wipe.
		cp := append(json.RawMessage(nil), params...)
		// A notification that makes the handler panic is dropped: the other side must not
		// be able to end this process with one message.
		func() {
			defer func() {
				if r := recover(); r != nil {
					logPanic(method, r)
				}
			}()
			p.handler.HandleNotification(method, cp)
		}()
	}
}

func (p *JsonRpcPeer) startIncoming(id RequestID, method string, params json.RawMessage) {
	if int(p.inFlight.Load()) >= p.opts.MaxIncoming {
		p.respondError(id, ErrCodeHostBusy, fmt.Sprintf("Too many requests at once (%d)", p.opts.MaxIncoming), nil)
		return
	}
	key := id.Key()
	ctx, cancel := context.WithCancel(context.Background())

	p.mu.Lock()
	if _, dup := p.running[key]; dup {
		p.mu.Unlock()
		cancel()
		p.respondError(id, ErrCodeInvalidRequest, "A request with this id is still running", nil)
		return
	}
	p.running[key] = cancel
	p.mu.Unlock()

	p.inFlight.Add(1)
	p.wg.Add(1)
	paramsCopy := append(json.RawMessage(nil), params...)

	go func() {
		defer func() {
			cancel()
			p.mu.Lock()
			delete(p.running, key)
			p.mu.Unlock()
			p.inFlight.Add(-1)
			p.wg.Done()
		}()
		// A request that makes the handler panic (a driver decoding a hostile server's
		// answer, say) fails alone instead of ending the process and every call in it.
		defer func() {
			if r := recover(); r != nil {
				logPanic(method, r)
				p.respondError(id, ErrCodeInternalError, "The connector failed while handling this request.", nil)
			}
		}()
		if p.handler == nil {
			p.respondError(id, ErrCodeMethodNotFound, "Unknown method: "+method, nil)
			return
		}
		res, err := p.handler.HandleRequest(ctx, method, paramsCopy)
		if err != nil {
			var rpcErr *RPCError
			if errors.As(err, &rpcErr) {
				p.respondError(id, rpcErr.Code, rpcErr.Message, rpcErr.Data)
				return
			}
			if ctx.Err() != nil {
				p.respondError(id, ErrCodeCancelled, "Cancelled", nil)
				return
			}
			p.respondError(id, ErrCodeInternalError, err.Error(), nil)
			return
		}
		if ctx.Err() != nil && res == nil {
			p.respondError(id, ErrCodeCancelled, "Cancelled", nil)
			return
		}
		p.respondResult(id, method, res)
	}()
}

// logPanic writes a recovered panic's type and stack to the local log for diagnosis; the
// panic value itself may hold data, so it is not written.
func logPanic(method string, r any) {
	log.Printf("gpp: the handler for %q panicked (%T)\n%s", method, r, debug.Stack())
}

func (p *JsonRpcPeer) respondResult(id RequestID, method string, res any) {
	var raw json.RawMessage
	if res == nil {
		raw = json.RawMessage("null")
	} else if r, ok := res.(json.RawMessage); ok {
		raw = r
	} else {
		b, err := json.Marshal(res)
		if err != nil {
			p.respondError(id, ErrCodeInternalError, "marshal result: "+err.Error(), nil)
			return
		}
		defer wipeBytes(b)
		raw = b
	}
	env := Envelope{
		JSONRPC: "2.0",
		ID:      &id,
		Result:  raw,
	}
	if err := p.writeFrame(env); errors.Is(err, errOversizedFrame) {
		p.respondError(id, ErrCodeInternalError, fmt.Sprintf("The answer to %s is larger than %d bytes", method, p.opts.MaxFrameBytes), nil)
	}
}

func (p *JsonRpcPeer) respondError(id RequestID, code int, msg string, data json.RawMessage) {
	if msg == "" {
		msg = "Error"
	}
	env := Envelope{
		JSONRPC: "2.0",
		ID:      &id,
		Error: &RPCError{
			Code:    code,
			Message: msg,
			Data:    data,
		},
	}
	if err := p.writeFrame(env); errors.Is(err, errOversizedFrame) {
		if len(msg) > 1000 {
			msg = string([]rune(msg)[:1000]) + "…"
		}
		env.Error.Message = msg
		env.Error.Data = nil
		_ = p.writeFrame(env)
	}
}

func (p *JsonRpcPeer) reportStray(raw []byte) {
	if p.opts.OnStrayLine == nil {
		return
	}
	s := string(raw)
	runes := []rune(s)
	if len(runes) > 200 {
		s = string(runes[:200])
	}
	p.opts.OnStrayLine(s)
}

func (p *JsonRpcPeer) finish(cause error) {
	p.mu.Lock()
	p.closed = true
	p.closeErr = cause
	pendingCopy := make([]*pendingCall, 0, len(p.pending))
	for k, c := range p.pending {
		pendingCopy = append(pendingCopy, c)
		delete(p.pending, k)
	}
	cancels := make([]context.CancelFunc, 0, len(p.running))
	for _, cancel := range p.running {
		cancels = append(cancels, cancel)
	}
	p.mu.Unlock()

	err := ErrPeerClosed
	if cause != nil {
		err = fmt.Errorf("%w: %v", ErrPeerClosed, cause)
	}
	for _, c := range pendingCopy {
		c.ch <- rpcOutcome{err: err}
	}
	for _, cancel := range cancels {
		cancel()
	}
	close(p.closeCh)
}

func wipeBytes(b []byte) {
	if len(b) == 0 {
		return
	}
	clear(b)
	runtime.KeepAlive(b)
}
