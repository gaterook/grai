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
	// NotNow: GRAI is in use or does not run, or somebody else installed a GRAI
	// at the same time. This update changed nothing that stays.
	NotNow HandoverResult = iota
	// NotInstalled: the previous executable is in place. Nothing shows that the
	// new release is at fault, so it may be tried again.
	NotInstalled
	// HandedOver: the new daemon works.
	HandedOver
	// WentBack: the new daemon did not work, and the previous one works again.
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
	// Check refuses the update as long as the daemon still runs, for example
	// because the executable is not the recorded one any more.
	Check func() error
	// Install puts the new executable in place and records it. dataFormat is the
	// format of the data that the previous release left. Install changes nothing
	// when it fails. GoBack does the reverse after the new release failed.
	Install func(dataFormat string) error
	GoBack  func(failure error) error
	Timing  autoupdate.Timing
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
	if err := h.Check(); err != nil {
		return NotInstalled, err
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
	before, err := dataFormat(ctx, h.Home)
	if err != nil {
		return NotInstalled, h.resume(ctx, fmt.Errorf("GRAI could not check its data: %w", err))
	}
	if err := h.Install(before); err != nil {
		return NotInstalled, h.resume(ctx, err)
	}
	failure := h.start(ctx, h.To)
	var other *otherGRAI
	switch {
	case failure == nil:
		return HandedOver, nil
	case errors.As(failure, &other):
		return NotNow, failure
	}
	after, err := dataFormat(ctx, h.Home)
	switch {
	case err != nil:
		return NoWayBack, fmt.Errorf("%w. GRAI could not check its data and did not go back to %s: %w", failure, h.From, err)
	case after != before:
		return NoWayBack, convertedError(failure, h.From)
	}
	if err := h.GoBack(failure); err != nil {
		return NoWayBack, fmt.Errorf("%w. GRAI could not put %s back: %w", failure, h.From, err)
	}
	if err := h.start(ctx, ""); err != nil {
		// The same trouble with both releases, such as a locked keystore or a full
		// disk, says nothing against the new one.
		return NotInstalled, fmt.Errorf("%w. GRAI %s does not start at the moment either: %w", failure, h.From, err)
	}
	if !IsVerdict(failure) {
		return NotInstalled, failure
	}
	return WentBack, failure
}

// verdict is a failure that is the fault of the release: its daemon ended by
// itself with an error, or gave no answer for all the time it had. A signal, a
// cancelled caller or a file that cannot be written says nothing about it.
type verdict struct{ error }

func (v *verdict) Unwrap() error { return v.error }

// IsVerdict reports whether err speaks against the release that did not start.
func IsVerdict(err error) bool {
	var v *verdict
	return errors.As(err, &v)
}

// blame makes the end of the daemon a verdict if it ended by itself.
func (d *launched) blame(err error) error {
	if d.cmd.ProcessState.ExitCode() > 0 {
		return &verdict{err}
	}
	return err
}

// convertedError refuses the way back: an older GRAI must never open data that
// a newer one has converted.
func convertedError(failure error, from string) error {
	return fmt.Errorf("%w. It has already converted GRAI's data, so GRAI did not go back to %s", failure, from)
}

// resume starts the executable in place again after a failure. Any GRAI that
// works is right: somebody can have installed another one meanwhile.
func (h Handover) resume(ctx context.Context, failure error) error {
	if err := h.start(ctx, ""); err != nil {
		return fmt.Errorf("%w. GRAI stopped and tries to start with the next use: %w", failure, err)
	}
	return failure
}

func dataFormat(ctx context.Context, home string) (string, error) {
	lock, err := platform.AcquireEngineLock(ctx, home, platform.EngineLockOptions{Wait: engineWait, Role: "update"})
	if err != nil {
		return "", err
	}
	defer lock.Close()
	return store.DataFormat(ctx, home)
}

// otherGRAI means that a daemon of another version works where this update
// expected its own. Somebody installed it meanwhile.
type otherGRAI struct{ version string }

func (e *otherGRAI) Error() string { return "GRAI " + e.version + " was installed meanwhile" }

// start starts the daemon of the executable in place and waits until it works:
// it answers as version (or as any version for ""), its vault and database are
// open, and it stays that way for a moment. A daemon that does not is stopped.
// One that answers never is, whoever started it.
func (h Handover) start(ctx context.Context, version string) error {
	d, err := launchDaemon(h.Home, h.Target)
	if err != nil {
		return err
	}
	defer d.log.Close()
	err = h.watch(ctx, d, version)
	var other *otherGRAI
	if err != nil && !errors.As(err, &other) {
		if stopErr := d.stop(); stopErr != nil {
			return fmt.Errorf("%w. It also did not stop: %w", err, stopErr)
		}
	}
	return err
}

func (h Handover) watch(ctx context.Context, d *launched, version string) error {
	name := "GRAI " + version
	if version == "" {
		name = "GRAI " + h.From
	}
	var instance string // the daemon that worked
	var since, heard time.Time
	for deadline := time.Now().Add(h.Timing.Start); ; time.Sleep(100 * time.Millisecond) {
		ended := d.ended()
		meta, alive, err := probeDaemon(ctx, h.Home)
		if ConnectionRefused(err) {
			return err
		}
		// Every other error is an answer that came too late or not at all.
		alive = alive && err == nil
		now := time.Now()
		switch {
		case alive && instance == "" && h.answers(ctx, meta.Version):
			if version != "" && meta.Version != version {
				return &otherGRAI{meta.Version}
			}
			instance, since, heard = meta.Instance, now, now
		case alive && instance != "" && meta.Instance != instance:
			return nil // Somebody restarted it, and it works.
		case alive && instance != "":
			heard = now
		case instance != "" && ended && d.cmd.ProcessState.Success():
			return nil // grai stop, a new installation or the end of the session
		case ended && instance != "":
			return d.blame(fmt.Errorf("%s stopped right after its start", name))
		case ended:
			// Only the person sees this text. It can hold a path.
			if e := startError(d.log); e.LastLine != "" {
				return d.blame(fmt.Errorf("%s stopped at its start: %s", name, e.LastLine))
			}
			return d.blame(fmt.Errorf("%s stopped at its start", name))
		case instance == "" && now.After(deadline):
			return &verdict{fmt.Errorf("%s did not answer within %s", name, h.Timing.Start)}
		case instance != "" && now.Sub(heard) > h.Timing.Silence:
			return &verdict{fmt.Errorf("%s stopped answering right after its start", name)}
		}
		if instance != "" && heard.Equal(now) && now.Sub(since) >= h.Timing.Watch {
			return nil
		}
	}
}

// answers asks for the status, which needs the vault and the database.
func (h Handover) answers(ctx context.Context, version string) bool {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var st Status
	err := CallCLIIfRunning(ctx, h.Home, "status", nil, &st)
	return err == nil && st.Running && st.Version == version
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
	countStart(home, exe, 1)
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
