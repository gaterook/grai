package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

var (
	// ErrHomeInUse is matched by HomeInUseError: another process holds the engine lock.
	ErrHomeInUse = errors.New("platform: GRAI home is in use by another GRAI process")
	// ErrEngineLockMoved is returned by EngineLock.CheckPath when run/engine.lock
	// no longer names the file whose lock this process holds.
	ErrEngineLockMoved = errors.New("platform: run/engine.lock was removed or replaced")
)

// errLockBusy is what pollLock returns when the wait ended with the lock still held.
var errLockBusy = errors.New("platform: lock is busy")

const (
	// holderRecordMax bounds what EngineLockHolder reads from the lock file.
	holderRecordMax = 512
	// holderReadWait is how long EngineLockHolder waits for a new holder to write its record.
	holderReadWait = 500 * time.Millisecond
)

var (
	holderRolePattern     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	holderInstancePattern = regexp.MustCompile(`^[0-9a-f]{8,64}$`)
)

// EngineLockPath returns the engine lock path (<home>/run/engine.lock).
func EngineLockPath(home string) string {
	return filepath.Join(RunDir(home), "engine.lock")
}

// LockHolder is the record a process writes into run/engine.lock while it
// holds the engine lock. Any process of the user can write that file, so a
// holder read back is a hint for messages and for verified termination, never
// proof of identity: PID is 0 and Instance and Role are empty when the record
// is missing or malformed.
type LockHolder struct {
	PID       int       `json:"pid"`
	Instance  string    `json:"instance,omitempty"`
	Role      string    `json:"role,omitempty"`
	StartedAt time.Time `json:"startedAt"`
}

// EngineLockOptions configures AcquireEngineLock.
type EngineLockOptions struct {
	// Wait is how long to wait for a busy lock. Zero tries once.
	Wait time.Duration
	// Instance is the holder's instance id: 8 to 64 lowercase hex digits, or empty.
	Instance string
	// Role names the holder, such as "daemon" or "doctor": a lowercase word, or empty.
	Role string
	// OnBusy, when set and Wait is positive, is called once with the current
	// holder before AcquireEngineLock starts waiting.
	OnBusy func(LockHolder)
}

// HomeInUseError reports that another process holds the engine lock of Home.
// PID and Role come from the holder's record; PID is 0 when it is unknown.
type HomeInUseError struct {
	Home string
	PID  int
	Role string
}

func (e *HomeInUseError) Error() string {
	switch {
	case e.PID > 0 && e.Role != "":
		return fmt.Sprintf("GRAI's home %s is in use by GRAI process %d (%s). Wait for it to stop or run grai stop.", e.Home, e.PID, e.Role)
	case e.PID > 0:
		return fmt.Sprintf("GRAI's home %s is in use by GRAI process %d. Wait for it to stop or run grai stop.", e.Home, e.PID)
	default:
		return fmt.Sprintf("GRAI's home %s is in use by another GRAI process. Wait for it to stop or run grai stop.", e.Home)
	}
}

// Is makes errors.Is(err, ErrHomeInUse) true for a HomeInUseError.
func (e *HomeInUseError) Is(target error) bool { return target == ErrHomeInUse }

// EngineLock is the exclusive per-home lock that a process holds for as long
// as it has GRAI's engine (vault and database) open. The kernel releases it
// when the process ends; child processes never inherit it.
type EngineLock struct {
	mu     sync.Mutex
	f      *os.File
	path   string
	holder LockHolder
}

// AcquireEngineLock takes the engine lock of home (<home>/run/engine.lock) and
// writes this process's holder record into it. When another process holds the
// lock it retries for opts.Wait, then returns a *HomeInUseError naming the
// holder; if ctx ends first, the error wraps ctx.Err() as well.
//
// Unix uses flock on the open file, so two acquisitions in one process exclude
// each other as well. Windows locks one byte at offset 2^32, which keeps the
// holder record at offset 0 readable while the lock is held.
func AcquireEngineLock(ctx context.Context, home string, opts EngineLockOptions) (*EngineLock, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Role != "" && !holderRolePattern.MatchString(opts.Role) {
		return nil, fmt.Errorf("platform: invalid engine lock role %q", opts.Role)
	}
	if opts.Instance != "" && !holderInstancePattern.MatchString(opts.Instance) {
		return nil, errors.New("platform: engine lock instance must be 8 to 64 lowercase hex digits")
	}
	if err := EnsureOwnerDir(RunDir(home)); err != nil {
		return nil, err
	}
	path := EngineLockPath(home)
	f, err := openLockFile(path, true)
	if err != nil {
		return nil, err
	}
	var onBusy func()
	if opts.OnBusy != nil && opts.Wait > 0 {
		onBusy = func() { opts.OnBusy(readHolderFrom(f)) }
	}
	if err := pollLock(ctx, opts.Wait, func() (bool, error) { return tryLockEngine(f) }, onBusy); err != nil {
		holder := readHolderFrom(f)
		_ = f.Close()
		if errors.Is(err, errLockBusy) || ctx.Err() != nil {
			inUse := &HomeInUseError{Home: home, PID: holder.PID, Role: holder.Role}
			if ctx.Err() != nil {
				return nil, fmt.Errorf("%w (%w)", inUse, ctx.Err())
			}
			return nil, inUse
		}
		return nil, fmt.Errorf("platform: lock %s: %w", path, err)
	}
	holder := LockHolder{PID: os.Getpid(), Instance: opts.Instance, Role: opts.Role, StartedAt: time.Now().UTC().Truncate(time.Second)}
	if err := writeHolderRecord(f, holder); err != nil {
		_ = unlockEngine(f)
		_ = f.Close()
		return nil, fmt.Errorf("platform: write %s: %w", path, err)
	}
	return &EngineLock{f: f, path: path, holder: holder}, nil
}

// Holder returns the record this process wrote when it took the lock.
func (l *EngineLock) Holder() LockHolder { return l.holder }

// Path returns the lock file's path.
func (l *EngineLock) Path() string { return l.path }

// CheckPath returns ErrEngineLockMoved when run/engine.lock no longer names the
// file whose lock this process holds, because it was removed or replaced. A
// second process could then lock the new file and open a second engine, so a
// holder that sees this error must stop.
func (l *EngineLock) CheckPath() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return errors.New("platform: engine lock is released")
	}
	held, err := l.f.Stat()
	if err != nil {
		return fmt.Errorf("platform: stat held engine lock: %w", err)
	}
	current, err := os.Lstat(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return ErrEngineLockMoved
	}
	if err != nil {
		return fmt.Errorf("platform: stat %s: %w", l.path, err)
	}
	if !os.SameFile(held, current) {
		return ErrEngineLockMoved
	}
	return nil
}

// Close empties the holder record, so that nothing acts on a stale PID, and
// releases the lock. It is safe to call more than once.
func (l *EngineLock) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	f := l.f
	l.f = nil
	truncErr := f.Truncate(0)
	unlockErr := unlockEngine(f)
	closeErr := f.Close()
	return errors.Join(truncErr, unlockErr, closeErr)
}

// EngineLockHolder reports whether another process holds the engine lock of
// home and, when it does, the holder's record. A missing lock file means not
// held. While a new holder has not written its record yet, it retries for up to
// half a second and then reports held with an unknown holder (PID 0).
func EngineLockHolder(home string) (LockHolder, bool, error) {
	f, err := openLockFile(EngineLockPath(home), false)
	if errors.Is(err, os.ErrNotExist) {
		return LockHolder{}, false, nil
	}
	if err != nil {
		return LockHolder{}, false, err
	}
	defer f.Close()
	deadline := time.Now().Add(holderReadWait)
	for {
		acquired, err := tryLockEngine(f)
		if err != nil {
			return LockHolder{}, false, err
		}
		if acquired {
			_ = unlockEngine(f)
			return LockHolder{}, false, nil
		}
		if holder := readHolderFrom(f); holder.PID > 0 || time.Now().After(deadline) {
			return holder, true, nil
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func writeHolderRecord(f *os.File, holder LockHolder) error {
	data, err := json.Marshal(holder)
	if err != nil {
		return err
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	_, err = f.WriteAt(append(data, '\n'), 0)
	return err
}

// readHolderFrom reads and checks the holder record at the start of f.
func readHolderFrom(f *os.File) LockHolder {
	buf := make([]byte, holderRecordMax)
	n, err := f.ReadAt(buf, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return LockHolder{}
	}
	return parseHolderRecord(buf[:n])
}

// parseHolderRecord keeps only fields that have the form GRAI writes, so text
// another program planted in the record never reaches a message.
func parseHolderRecord(data []byte) LockHolder {
	var raw LockHolder
	if err := json.Unmarshal(data, &raw); err != nil {
		return LockHolder{}
	}
	if raw.PID <= 0 || raw.PID > 1<<31-1 {
		return LockHolder{}
	}
	out := LockHolder{PID: raw.PID, StartedAt: raw.StartedAt}
	if holderRolePattern.MatchString(raw.Role) {
		out.Role = raw.Role
	}
	if holderInstancePattern.MatchString(raw.Instance) {
		out.Instance = raw.Instance
	}
	return out
}

// pollLock calls try until it acquires the lock (nil), try fails, wait has
// passed (errLockBusy) or ctx ends (ctx.Err()). wait <= 0 tries once; a
// negative wait is the same as zero. onBusy, when set, runs once after the
// first busy attempt.
func pollLock(ctx context.Context, wait time.Duration, try func() (bool, error), onBusy func()) error {
	deadline := time.Now().Add(wait)
	delay := 5 * time.Millisecond
	for first := true; ; first = false {
		acquired, err := try()
		if err != nil {
			return err
		}
		if acquired {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if wait <= 0 || !time.Now().Before(deadline) {
			return errLockBusy
		}
		if first && onBusy != nil {
			onBusy()
		}
		sleep := delay
		if remaining := time.Until(deadline); remaining < sleep {
			sleep = remaining
		}
		timer := time.NewTimer(sleep)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		if delay < 50*time.Millisecond {
			delay *= 2
		}
	}
}

// waitForever is the wait of a lock that is polled until its context ends.
const waitForever = time.Duration(1<<63 - 1)
