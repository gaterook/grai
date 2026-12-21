package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/vault"
)

// ErrRecordNotSaved marks a write that is committed in grai.db while GRAI
// couldn't update its outside record (see RecordNotSavedError).
var ErrRecordNotSaved = errors.New("store: the outside integrity record wasn't saved")

// RecordNotSavedError is returned by a security-relevant write whose change is
// committed in grai.db, but whose outside record write failed. Until a record
// write succeeds, restoring grai.db from a copy taken before the change may go
// unnoticed, so the person must learn of it.
type RecordNotSavedError struct {
	Where string
	Err   error
}

func (e *RecordNotSavedError) Error() string {
	return fmt.Sprintf("GRAI saved the change, but couldn't update its outside record in %s (%v); until it can, a copy of grai.db from before the change could be put back unnoticed", e.Where, e.Err)
}

func (e *RecordNotSavedError) Unwrap() error { return e.Err }

// Is makes errors.Is(err, ErrRecordNotSaved) true.
func (e *RecordNotSavedError) Is(target error) bool { return target == ErrRecordNotSaved }

// startupWrite keeps GRAI starting when a startup write is committed but the
// outside record couldn't be written: the status shows the failure and the
// recorder tries again.
func startupWrite(err error) error {
	if errors.Is(err, ErrRecordNotSaved) {
		return nil
	}
	return err
}

// RecordStatus describes the outside record for status and doctor.
type RecordStatus struct {
	Name      string `json:"name"`
	Where     string `json:"where"`
	Seq       int64  `json:"seq"`
	Pending   bool   `json:"pending"`
	Paused    bool   `json:"paused"`
	Failures  int    `json:"failures"`
	LastError string `json:"lastError,omitempty"`
}

// recorder copies GRAI's integrity head to the outside record: at most once a
// second in the background, at once for security-relevant writes, and a last
// time when the store closes. Before a record whose registry changed it writes
// the recorded registry (regs), which the record's rows digest authenticates.
type recorder struct {
	rs     vault.RecordStore
	regs   vault.RecordStore
	minGap time.Duration
	maxGap time.Duration
	// onWritten runs, outside the recorder's lock, after a background write
	// succeeded; the store seals its head with it.
	onWritten func()

	mu         sync.Mutex
	pending    []byte
	pendingSeq int64
	// reg is the recorded registry of the newest offered head; regWritten is
	// the SHA-256 of the last one written.
	reg        []byte
	regWritten string
	written    []byte // the bytes this process wrote last (or found at startup)
	writtenSeq int64
	writtenAt  time.Time
	confirmed  *recordPointer
	paused     bool
	failures   int
	lastErr    string
	nextTry    time.Time

	wake      chan struct{}
	stop      chan struct{}
	done      chan struct{}
	startOnce sync.Once
	stopOnce  sync.Once
}

func newRecorder(rs, regs vault.RecordStore, minGap time.Duration) *recorder {
	return &recorder{
		rs:     rs,
		regs:   regs,
		minGap: minGap,
		maxGap: 60 * time.Second,
		wake:   make(chan struct{}, 1),
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
}

func recordSHA(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// start runs the background writer.
func (r *recorder) start() {
	r.startOnce.Do(func() { go r.run() })
}

func (r *recorder) run() {
	defer close(r.done)
	for {
		delay, due := r.nextWrite()
		if !due {
			select {
			case <-r.wake:
				continue
			case <-r.stop:
				return
			}
		}
		t := time.NewTimer(delay)
		select {
		case <-t.C:
			if r.writePending() && r.onWritten != nil {
				r.onWritten()
			}
		case <-r.wake:
			t.Stop()
		case <-r.stop:
			t.Stop()
			return
		}
	}
}

// nextWrite says whether a write is due and how long to wait for it.
func (r *recorder) nextWrite() (time.Duration, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.paused || r.pending == nil || r.pendingSeq <= r.writtenSeq {
		return 0, false
	}
	at := r.writtenAt.Add(r.minGap)
	if r.nextTry.After(at) {
		at = r.nextTry
	}
	d := time.Until(at)
	if d < 0 {
		d = 0
	}
	return d, true
}

// offer hands the recorder a newer head to write in the background, with its
// recorded registry when the registry changed (nil: unchanged).
func (r *recorder) offer(b []byte, seq int64, reg []byte) {
	r.mu.Lock()
	if seq > r.pendingSeq {
		r.pending, r.pendingSeq = b, seq
		if reg != nil {
			r.reg = reg
		}
	}
	r.mu.Unlock()
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// writePending writes the newest offered head; it reports a successful write.
func (r *recorder) writePending() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.paused || r.pending == nil || r.pendingSeq <= r.writtenSeq {
		return false
	}
	return r.storeLocked() == nil
}

// writeNow writes b (or a newer offered head) before returning: for
// security-relevant writes and at startup. A paused recorder writes nothing.
func (r *recorder) writeNow(b []byte, seq int64, reg []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if seq > r.pendingSeq {
		r.pending, r.pendingSeq = b, seq
		if reg != nil {
			r.reg = reg
		}
	}
	if r.paused || r.pendingSeq <= r.writtenSeq {
		return nil
	}
	return r.storeLocked()
}

// setRegistry sets the recorded registry of the current head at startup; the
// next record write writes it first.
func (r *recorder) setRegistry(reg []byte) {
	r.mu.Lock()
	r.reg = reg
	r.mu.Unlock()
}

func (r *recorder) storeLocked() error {
	b, seq := r.pending, r.pendingSeq
	err := r.storeRegistryLocked()
	if err == nil {
		err = r.rs.Store(b)
	}
	if err != nil {
		r.failures++
		r.lastErr = err.Error()
		base := r.minGap
		if base <= 0 {
			base = time.Second
		}
		backoff := base << min(r.failures, 6)
		if backoff > r.maxGap {
			backoff = r.maxGap
		}
		r.nextTry = time.Now().Add(backoff)
		return &RecordNotSavedError{Where: r.rs.Where(), Err: err}
	}
	r.written, r.writtenSeq, r.writtenAt = b, seq, time.Now()
	r.confirmed = &recordPointer{Seq: seq, SHA: recordSHA(b)}
	r.failures, r.lastErr, r.nextTry = 0, "", time.Time{}
	return nil
}

// storeRegistryLocked writes the recorded registry when it changed since the
// last write, so that a record never names a registry that isn't there.
func (r *recorder) storeRegistryLocked() error {
	if r.regs == nil || r.reg == nil {
		return nil
	}
	sum := recordSHA(r.reg)
	if sum == r.regWritten {
		return nil
	}
	if err := r.regs.Store(r.reg); err != nil {
		return fmt.Errorf("recorded registry: %w", err)
	}
	r.regWritten = sum
	return nil
}

// confirmedPointer is the last record write that succeeded.
func (r *recorder) confirmedPointer() *recordPointer {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.confirmed == nil {
		return nil
	}
	p := *r.confirmed
	return &p
}

// found notes the record GRAI found at startup and trusted, so the runtime
// check knows it as GRAI's own.
func (r *recorder) found(b []byte, seq int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.written, r.writtenSeq = b, seq
}

func (r *recorder) setPaused(p bool) {
	r.mu.Lock()
	r.paused = p
	r.mu.Unlock()
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// load reads the record. At startup it retries a read that fails for another
// reason than a missing record, so that a passing lock is not mistaken for a
// problem.
func (r *recorder) load(tries int, gap time.Duration) ([]byte, error) {
	var (
		b   []byte
		err error
	)
	for i := 0; i < max(tries, 1); i++ {
		if i > 0 && gap > 0 {
			time.Sleep(gap)
		}
		b, err = r.rs.Load()
		if err == nil || errors.Is(err, vault.ErrRecordNotFound) {
			return b, err
		}
	}
	return nil, err
}

func (r *recorder) status() RecordStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	return RecordStatus{
		Name:      r.rs.Name(),
		Where:     r.rs.Where(),
		Seq:       r.writtenSeq,
		Pending:   r.pending != nil && r.pendingSeq > r.writtenSeq,
		Paused:    r.paused,
		Failures:  r.failures,
		LastError: r.lastErr,
	}
}

// close stops the background writer and writes the newest head one last
// time, waiting at most limit for it.
func (r *recorder) close(limit time.Duration) {
	r.stopOnce.Do(func() {
		close(r.stop)
		r.startOnce.Do(func() { close(r.done) })
		<-r.done
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			r.writePending()
		}()
		select {
		case <-finished:
		case <-time.After(limit):
		}
	})
}
