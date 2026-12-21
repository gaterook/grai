package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"time"

	"github.com/gaterook/grai/internal/platform"
)

// StopResult distinguishes an absent daemon, a clean shutdown and recovery
// of a daemon that held the home but could no longer answer an RPC.
type StopResult struct {
	PID            int
	Unreachable    bool
	BridgesStopped bool
}

type processControl struct {
	verify func(int) bool
	signal func(*os.Process, os.Signal) error
}

func systemControl() processControl {
	return processControl{verify: verifiedDaemon, signal: (*os.Process).Signal}
}

// Stop waits for the daemon that answered shutdown, not a successor that
// might already be serving the same home. Uninstall holds both start locks.
func Stop(ctx context.Context, home string, uninstall bool) (StopResult, error) {
	return stop(ctx, home, uninstall, systemControl())
}

func stop(ctx context.Context, home string, uninstall bool, control processControl) (StopResult, error) {
	var result StopResult
	var reply struct {
		Meta
		BridgesStopped bool
	}
	rpcCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err := CallCLIIfRunning(rpcCtx, home, "shutdown", map[string]bool{"uninstall": uninstall}, &reply)
	if err == nil {
		if reply.PID <= 0 {
			return result, errors.New("daemon: shutdown reply did not identify the daemon")
		}
		result.PID, result.BridgesStopped = reply.PID, reply.BridgesStopped
		return result, waitUntilStopped(ctx, home, reply.Meta, engineWait, control)
	}
	if refusal := endpointError(home, err); refusal != nil {
		return result, refusal
	}
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	holder, held, lockErr := platform.EngineLockHolder(home)
	if lockErr != nil {
		return result, lockErr
	}
	if !held {
		if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ECONNREFUSED) {
			return result, err
		}
		// Legacy daemons have no lock. One can be closing the database
		// even though no listener remains.
		return result, waitForLegacy(ctx, home)
	}
	result.PID, result.Unreachable = holder.PID, true
	return result, control.stopOrphan(ctx, home, holder)
}

// Never trust a PID from daemon.json or the lock file by itself. Pin the
// process where the OS supports it and verify both the command and the live
// lock record again before every signal, including escalation.
func (control processControl) stopOrphan(ctx context.Context, home string, expected platform.LockHolder) error {
	pid := expected.PID
	unverified := fmt.Errorf("GRAI's home is in use by PID %d, which grai stop cannot identify as a GRAI daemon. GRAI did not stop it.", pid)
	if pid <= 1 || pid == os.Getpid() || expected.Role != "daemon" || expected.Instance == "" {
		return unverified
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return unverified
	}
	defer p.Release()
	for _, sig := range []os.Signal{syscall.SIGTERM, os.Kill} {
		delay := 10 * time.Second
		if sig == os.Kill {
			delay = 5 * time.Second
		} else if runtime.GOOS == "windows" {
			continue
		}
		valid := control.verify(pid)
		current, held, err := platform.EngineLockHolder(home)
		if err != nil {
			return err
		}
		if !held {
			return nil
		}
		if current != expected || !valid {
			return unverified
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := control.signal(p, sig); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return fmt.Errorf("stop unreachable GRAI daemon %d: %w", pid, err)
		}
		deadline := time.Now().Add(delay)
		for {
			current, held, err = platform.EngineLockHolder(home)
			if err != nil {
				return err
			}
			if !held || current.Instance != "" && current.Instance != expected.Instance {
				return nil
			}
			if time.Now().After(deadline) {
				break
			}
			if err := waitPoll(ctx); err != nil {
				return err
			}
		}
	}
	return fmt.Errorf("GRAI daemon %d was asked to stop and is still stopping.", pid)
}

func waitPoll(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(30 * time.Millisecond):
		return nil
	}
}

// A killed daemon can leave its metadata behind. A failed dial alone is
// equally inconclusive: the listener closes before the final database flush.
func waitUntilStopped(ctx context.Context, home string, old Meta, timeout time.Duration, control processControl) error {
	deadline := time.Now().Add(timeout)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		h, held, err := platform.EngineLockHolder(home)
		if err != nil {
			return err
		}
		ours := held && (h.Instance == "" || h.Instance == old.Instance)
		if !ours {
			live, connected, err := hello(ctx, home)
			if err != nil {
				return err
			}
			if !connected || live.Instance != "" && live.Instance != old.Instance {
				if old.Instance != "" || platform.ProcessExited(old.PID) {
					return nil
				}
				if _, err := os.Lstat(platform.DaemonMetaPath(home)); errors.Is(err, os.ErrNotExist) {
					// The last legacy unlink follows removal of daemon.json.
					// A PID reused afterwards must not hold up a restart forever.
					shorter := time.Now().Add(2 * time.Second)
					if shorter.Before(deadline) {
						deadline = shorter
					}
				}
			}
		}
		if time.Now().After(deadline) {
			if ours && old.Instance != "" && h.Instance == old.Instance && h.PID == old.PID {
				return control.stopOrphan(ctx, home, h)
			}
			return fmt.Errorf("GRAI daemon %d was asked to stop and is still stopping.", old.PID)
		}
		if err := waitPoll(ctx); err != nil {
			return err
		}
	}
}
