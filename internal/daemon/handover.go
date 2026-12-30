package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"time"

	"github.com/gaterook/grai/internal/autoupdate"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/store"
)

// HandoverResult says which executable is in place after a Handover and
// whether its daemon runs.
type HandoverResult int

const (
	// NotNow: GRAI is in use or not running. Nothing changed.
	NotNow HandoverResult = iota
	// NotInstalled: the new release could not be put in place. The previous one
	// goes on.
	NotInstalled
	// HandedOver: the new daemon works.
	HandedOver
	// WentBack: the new daemon did not work, and the previous executable is in
	// place again. Its daemon runs, or starts with the next use.
	WentBack
	// NoWayBack: the new daemon does not work, and its executable stays, because
	// going back is not safe or failed.
	NoWayBack
)

// Handover replaces an idle daemon and its executable, and undoes that when the
// new daemon does not become healthy. It holds the start lock all the time, so
// no bridge starts either executable in between.
type Handover struct {
	Home, Target string
	From, To     string // versions
	// Install puts the new executable in place and records it. It changes
	// nothing when it fails. GoBack does the reverse.
	Install, GoBack func() error
	Timing          autoupdate.Timing
}

// Run returns a sentence without a full stop as the error of every result but
// HandedOver.
func (h Handover) Run(ctx context.Context) (HandoverResult, error) {
	waiting, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	lock, err := platform.AcquireStartLockContext(waiting, h.Home)
	if err != nil {
		return NotNow, err
	}
	defer lock.Close()
	old, alive, err := probeAfterRepair(waiting, h.Home)
	if err != nil {
		return NotNow, err
	}
	if !alive || old.Version != h.From {
		return NotNow, errors.New("the GRAI to replace does not run any more")
	}
	var stopping Meta
	if err := CallCLIIfRunning(waiting, h.Home, "drain_restart", map[string]bool{"whenIdle": true}, &stopping); err != nil {
		return NotNow, err
	}
	// GRAI is stopping. A signal must not end this process half way and leave
	// the computer without a daemon.
	ctx = context.WithoutCancel(ctx)
	if stopping.PID == 0 {
		stopping = old
	}
	if err := waitUntilStopped(ctx, h.Home, stopping, engineWait, systemControl()); err != nil {
		return NotInstalled, h.resume(ctx, fmt.Errorf("the running GRAI did not stop: %w", err))
	}
	before, err := h.dataFormat(ctx)
	if err != nil {
		return NotInstalled, h.resume(ctx, fmt.Errorf("GRAI could not check its data: %w", err))
	}
	if err := h.Install(); err != nil {
		return NotInstalled, h.resume(ctx, err)
	}
	failure := h.start(ctx, h.To)
	if failure == nil {
		return HandedOver, nil
	}
	after, err := h.dataFormat(ctx)
	switch {
	case err != nil:
		return NoWayBack, fmt.Errorf("%w. GRAI could not check its data and did not go back to %s: %w", failure, h.From, err)
	case after != before:
		// An older GRAI must never open data that a newer one has converted.
		return NoWayBack, fmt.Errorf("%w. It has already converted GRAI's data, so GRAI did not go back to %s", failure, h.From)
	}
	if err := h.GoBack(); err != nil {
		return NoWayBack, fmt.Errorf("%w. GRAI could not put %s back: %w", failure, h.From, err)
	}
	return WentBack, h.resume(ctx, failure)
}

// resume starts the previous release again after a failure.
func (h Handover) resume(ctx context.Context, failure error) error {
	if err := h.start(ctx, h.From); err != nil {
		return fmt.Errorf("%w. GRAI stopped and tries to start with the next use: %w", failure, err)
	}
	return failure
}

func (h Handover) dataFormat(ctx context.Context) (string, error) {
	lock, err := platform.AcquireEngineLock(ctx, h.Home, platform.EngineLockOptions{Wait: engineWait, Role: "update"})
	if err != nil {
		return "", err
	}
	defer lock.Close()
	return store.DataFormat(ctx, h.Home)
}

// start starts the daemon of the executable in place and waits until it works:
// it answers as version, its vault and database are open, and it stays that way
// for a moment. A daemon that does not is stopped.
func (h Handover) start(ctx context.Context, version string) error {
	d, err := launchDaemon(h.Home, h.Target)
	if err != nil {
		return err
	}
	defer d.log.Close()
	err = h.healthy(ctx, d, version)
	if err != nil {
		if stopErr := d.stop(); stopErr != nil {
			return fmt.Errorf("%w. It also did not stop: %w", err, stopErr)
		}
	}
	return err
}

func (h Handover) healthy(ctx context.Context, d *launched, version string) error {
	// The margin is for the last question to a daemon that answered late.
	ctx, cancel := context.WithTimeout(ctx, h.Timing.Start+h.Timing.Watch+15*time.Second)
	defer cancel()
	var instance string
	var worksSince time.Time
	for deadline := time.Now().Add(h.Timing.Start); ; {
		meta, alive, err := probeDaemon(ctx, h.Home)
		if err != nil && !errors.Is(err, errMetaMismatch) && ctx.Err() == nil {
			return err
		}
		works := alive && meta.Version == version && (instance == "" || meta.Instance == instance)
		if works && instance == "" {
			var st Status
			rpc, stop := context.WithTimeout(ctx, 10*time.Second)
			err := CallCLIIfRunning(rpc, h.Home, "status", nil, &st)
			stop()
			if works = err == nil && st.Running && st.Version == version; works {
				instance, worksSince = meta.Instance, time.Now()
			}
		}
		switch {
		case instance != "" && !works:
			return fmt.Errorf("GRAI %s stopped right after its start", version)
		case works && time.Since(worksSince) >= h.Timing.Watch:
			return nil
		}
		if d.ended() && !works {
			// Only the person sees this text. It can hold a path.
			if e := startError(d.log); e.LastLine != "" {
				return fmt.Errorf("GRAI %s stopped at its start: %s", version, e.LastLine)
			}
			return fmt.Errorf("GRAI %s stopped at its start", version)
		}
		if ctx.Err() != nil || instance == "" && time.Now().After(deadline) {
			return fmt.Errorf("GRAI %s did not answer within %s", version, h.Timing.Start)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// launched is a daemon process that this process started.
type launched struct {
	cmd    *exec.Cmd
	log    *os.File
	exited chan struct{}
}

func launchDaemon(home, exe string) (*launched, error) {
	logFile, err := newStartLog(home)
	if err != nil {
		return nil, fmt.Errorf("daemon: create startup log: %w", err)
	}
	// On macOS the daemon gives up the permissions of this process by itself, because an
	// older GRAI can start it too. See internal/disclaim.
	cmd := exec.Command(exe, "daemon", "--foreground")
	platform.ConfigureDetached(cmd)
	cmd.Stderr = logFile
	cmd.Env = setEnvVar(os.Environ(), "GRAI_HOME", home)
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return nil, fmt.Errorf("daemon: spawn detached daemon (%s): %w", exe, err)
	}
	d := &launched{cmd: cmd, log: logFile, exited: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(d.exited)
	}()
	return d, nil
}

func (d *launched) ended() bool {
	select {
	case <-d.exited:
		return true
	default:
		return false
	}
}

// stop ends the daemon and returns once the process is gone.
func (d *launched) stop() error {
	for _, sig := range []os.Signal{syscall.SIGTERM, os.Kill} {
		if sig == syscall.SIGTERM && runtime.GOOS == "windows" {
			continue
		}
		_ = d.cmd.Process.Signal(sig)
		select {
		case <-d.exited:
			return nil
		case <-time.After(shutdownLimit + 3*time.Second):
		}
	}
	return fmt.Errorf("process %d still runs", d.cmd.Process.Pid)
}
