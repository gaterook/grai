package daemon

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"runtime"
	"time"

	"github.com/gaterook/grai/internal/platform"
)

const (
	shutdownLimit = 12 * time.Second
	engineWait    = 15 * time.Second
)

func verifiedDaemon(pid int) bool {
	if pid <= 1 || pid == os.Getpid() || platform.ProcessExited(pid) {
		return false
	}
	exe, args, sameUser, err := platform.ProcessCommand(pid)
	return err == nil && sameUser && platform.IsGRAICommand(exe, args, "daemon")
}

// A pre-lock daemon can still be closing its engine after its listener
// disappears. Old clients do not wait for it before starting this process.
func waitForLegacy(ctx context.Context, home string) error {
	old, err := ReadMeta(home)
	if err != nil || old.Instance != "" || !verifiedDaemon(old.PID) {
		return nil
	}
	wait, cancel := context.WithTimeout(ctx, shutdownLimit)
	defer cancel()
	for !platform.ProcessExited(old.PID) {
		select {
		case <-wait.Done():
			return fmt.Errorf("daemon: waiting for previous GRAI daemon %d: %w", old.PID, wait.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
	return nil
}

// ConnectionRefused identifies an unsafe endpoint. Callers must report this
// refusal instead of treating it as a stopped daemon.
func ConnectionRefused(err error) bool {
	return errors.Is(err, platform.ErrForeignDaemon) || errors.Is(err, platform.ErrUnverifiedDaemon) ||
		errors.Is(err, platform.ErrPipeNameHeld) || errors.Is(err, platform.ErrSymlink)
}

func endpointError(home string, err error) error {
	if ConnectionRefused(err) {
		return err
	}
	if errors.Is(err, platform.ErrPipeBusy) {
		_, held, lockErr := platform.EngineLockHolder(home)
		if lockErr != nil {
			return lockErr
		}
		if !held {
			return &platform.PipeNameHeldError{Name: platform.PipeName(home)}
		}
	}
	return nil
}

// listen records the socket before serving it. Close must never unlink a
// successor's socket. The first call precedes publication; repairs hold mu.
func (d *Daemon) listen() error {
	ln, _, err := platform.ListenDaemon(d.homeDir)
	if err != nil {
		return err
	}
	if socket, ok := ln.(*net.UnixListener); ok {
		socket.SetUnlinkOnClose(false)
		info, err := os.Lstat(platform.SocketPath(d.homeDir))
		if err != nil || info.Mode()&os.ModeSocket == 0 {
			_ = ln.Close()
			return errors.New("daemon socket disappeared or changed while listening")
		}
		d.socket = info
	}
	d.ln = ln
	return nil
}

func (d *Daemon) unlinkSocketIfOwned() {
	if d.socket != nil {
		path := platform.SocketPath(d.homeDir)
		if info, err := os.Lstat(path); err == nil && os.SameFile(info, d.socket) {
			_ = os.Remove(path)
		}
	}
}

func (d *Daemon) removeMetaIfOwned() {
	if m, err := ReadMeta(d.homeDir); err == nil && m.PID == d.meta.PID && m.Instance == d.meta.Instance {
		_ = os.Remove(platform.DaemonMetaPath(d.homeDir))
	}
}

// Every listener has its own accept loop. Replacing one does not shut down
// the daemon. The stopping flag serializes the last Add with connWG.Wait.
func (d *Daemon) accept(ctx context.Context, ln net.Listener) {
	for {
		c, err := ln.Accept()
		d.mu.Lock()
		if d.stopping || d.ln != ln {
			d.mu.Unlock()
			if c != nil {
				_ = c.Close()
			}
			return
		}
		if err != nil {
			d.mu.Unlock()
			log.Printf("daemon: accept: %v", err)
			d.fail(fmt.Errorf("daemon: accept: %w", err))
			return
		}
		d.conns[c] = struct{}{}
		d.connWG.Add(1)
		d.mu.Unlock()
		go func() {
			defer d.connWG.Done()
			d.handleConn(ctx, c)
			d.mu.Lock()
			delete(d.conns, c)
			d.mu.Unlock()
		}()
	}
}

func (d *Daemon) repair(ctx context.Context) {
	d.mu.Lock()
	err := d.repairLocked(ctx)
	d.mu.Unlock()
	if err != nil {
		log.Printf("daemon: cannot maintain exclusive access, shutting down: %v", err)
		d.fail(fmt.Errorf("daemon: cannot maintain exclusive access: %w", err))
	}
}

func (d *Daemon) repairLocked(ctx context.Context) error {
	if d.stopping {
		return nil
	}
	if err := d.engine.CheckEngineLock(); err != nil {
		return err
	}
	if meta, err := ReadMeta(d.homeDir); err != nil || meta.Instance != d.meta.Instance || meta.PID != d.meta.PID {
		if err := writeMetaAtomic(platform.DaemonMetaPath(d.homeDir), d.meta); err != nil {
			return err
		}
	}
	if d.socket == nil {
		return nil // Windows
	}
	path := platform.SocketPath(d.homeDir)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		old := d.ln
		if err := d.listen(); err != nil {
			return err
		}
		go d.accept(ctx, d.ln)
		_ = old.Close()
		return nil
	}
	if err == nil && !os.SameFile(info, d.socket) {
		log.Printf("daemon: another file owns %s, leaving it alone", path)
	}
	return err
}

// fail stops the daemon because it cannot go on. Its process then ends with an
// error, unlike after a request to stop.
func (d *Daemon) fail(why error) {
	d.mu.Lock()
	if !d.stopping {
		d.fault = why
	}
	d.mu.Unlock()
	d.initiateShutdown()
}

func (d *Daemon) failed() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.fault
}

func (d *Daemon) initiateShutdown() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopping {
		return
	}
	d.stopping = true
	close(d.stopCh)
	d.unlinkSocketIfOwned()
	if runtime.GOOS != "windows" {
		_ = d.ln.Close()
	}
	// Interrupt reads while allowing a running command to finish writing
	// its reply. Even a client that never sent a handshake must release IPC.
	for c := range d.conns {
		_ = c.SetReadDeadline(time.Now())
	}
}

func (d *Daemon) shutdown(cancel context.CancelFunc, cfg RunConfig) error {
	limit, exit := shutdownLimit, os.Exit
	if cfg.testWatchdogExit != nil {
		limit, exit = cfg.testWatchdogLimit, cfg.testWatchdogExit
	}
	watchdog := time.AfterFunc(limit, func() {
		log.Printf("daemon: shutdown exceeded %s, exiting", limit)
		exit(1)
	})
	defer watchdog.Stop()

	if runtime.GOOS == "windows" {
		// go-winio owns the first pipe handle until listener.Close. Consume
		// the outstanding Accept now. The stopping flag rejects this last
		// connection and keeps the name reserved until engine.Close returns.
		if c, err := platform.DialDaemon(d.homeDir, 150*time.Millisecond); err == nil {
			_ = c.Close()
		}
		defer d.ln.Close()
	}
	drained := make(chan struct{})
	go func() {
		d.connWG.Wait()
		close(drained)
	}()
	select {
	case <-drained:
	case <-time.After(5 * time.Second):
	}
	cancel()
	d.mu.Lock()
	for c := range d.conns {
		_ = c.Close()
	}
	d.mu.Unlock()
	<-drained
	d.backgroundWG.Wait()
	shutCtx, cancelShut := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelShut()
	_ = d.webSrv.Close(shutCtx)
	d.removeMetaIfOwned()
	if cfg.testHookBeforeEngineClose != nil {
		cfg.testHookBeforeEngineClose()
	}
	return d.engine.Close(shutCtx)
}
