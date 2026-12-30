package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/autoupdate"
	"github.com/gaterook/grai/internal/clients"
	"github.com/gaterook/grai/internal/daemon"
	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/vault"
)

func (a *App) cmdUninstall(ctx context.Context, args []string) error {
	fs := a.newFlagSet("uninstall")
	purge := fs.Bool("purge", false, "Permanently delete connections, secrets, audit history and plugin data")
	fs.Usage = func() {
		fmt.Fprintln(a.Stdout, "Usage: grai uninstall [--purge]")
		fmt.Fprintln(a.Stdout, "Stops GRAI, its MCP bridges and package downloads, then removes this executable, managed client registrations, connector packages and the private runtime.")
		fmt.Fprintln(a.Stdout, "Local data is kept by default. --purge permanently deletes it without prompting.")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: grai uninstall [--purge]")
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	// Only uninstall the invoked binary. PATH and GRAI_BIN_DIR may refer to
	// a different installation by the time this command is run.
	exe := a.ExePath
	name := filepath.Base(exe)
	if !filepath.IsAbs(exe) || (name != "grai" && !strings.EqualFold(name, "grai.exe")) {
		return fmt.Errorf("run uninstall from the installed grai executable, got %q", exe)
	}
	info, err := os.Lstat(exe)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to remove a non-regular executable: %s", exe)
	}
	home := filepath.Clean(a.HomeDir)
	root, err := uninstallHome(home)
	if err != nil {
		return err
	}
	err = a.uninstall(ctx, root, *purge, info)
	if root != nil {
		if err == nil {
			err = finishCleanup(root, *purge)
		}
		if closeErr := root.Close(); err == nil {
			err = closeErr
		}
	}
	if err != nil {
		return err
	}
	if root != nil && *purge {
		// Remove an empty home only. A custom GRAI_HOME may have other uses.
		if err := os.Remove(home); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	if *purge {
		fmt.Fprintf(a.Stdout, "GRAI uninstalled. Local GRAI data purged from %s.\n", home)
	} else {
		fmt.Fprintf(a.Stdout, "GRAI uninstalled. Local data preserved in %s.\n", home)
	}
	return nil
}

// Serialize with both automatic startup and foreground daemon launches.
func (a *App) uninstall(ctx context.Context, root *os.Root, purge bool, info os.FileInfo) (result error) {
	home := a.HomeDir
	if root != nil {
		// Take all three locks even for an offline installation. An engine
		// must not open the database or vault while they are being removed.
		if _, err := root.Lstat("run"); errors.Is(err, os.ErrNotExist) {
			if err := platform.EnsureOwnerDir(platform.RunDir(home)); err != nil {
				return err
			}
		}
		if err := platform.CheckOwnerOnly(platform.RunDir(home), true); err != nil {
			return err
		}
		start, err := platform.AcquireStartLockContext(ctx, home)
		if err != nil {
			return err
		}
		defer start.Close()
		bind, err := platform.AcquireBindLock(home)
		if err != nil {
			return err
		}
		defer bind.Close()
		// Tell the stdio bridges to exit on disconnect instead of respawning
		// the daemon. Keep both startup locks until all launchers are gone.
		marker := platform.UninstallMarker(home)
		if err := os.Mkdir(marker, 0700); err != nil {
			// Recover a marker left by an interrupted uninstall. The
			// startup locks exclude any other live uninstaller.
			if !errors.Is(err, os.ErrExist) || platform.CheckOwnerOnly(marker, true) != nil {
				return err
			}
		}
		defer func() {
			if result != nil {
				_ = os.Remove(marker)
			}
		}()
		if err := stopForUninstall(ctx, home); err != nil {
			return err
		}
		// An update that is at work sees the marker and ends.
		update, err := platform.TryUpdateLock(home)
		if errors.Is(err, platform.ErrLockBusy) {
			fmt.Fprintln(a.Stdout, "Waiting for an update to end.")
			wait, cancel := context.WithTimeout(ctx, 2*time.Minute)
			update, err = platform.AcquireUpdateLock(wait, home)
			cancel()
			if errors.Is(err, context.DeadlineExceeded) {
				return errors.New("an update is still at work, so GRAI was not removed. Try again when it has ended")
			}
		}
		if err != nil {
			return err
		}
		defer update.Close()
		autoupdate.ForgetUndo(home)
		engine, err := platform.AcquireEngineLock(ctx, home, platform.EngineLockOptions{Role: "uninstall"})
		if err != nil {
			return err
		}
		defer engine.Close()
	}
	notes, err := clients.Disconnect(ctx, clients.Options{HomeDir: home, BinaryPath: a.ExePath})
	for _, note := range notes {
		fmt.Fprintln(a.Stdout, note)
	}
	if err != nil {
		return err
	}
	if root != nil {
		if err := packages.Cleanup(ctx, root); err != nil {
			return err
		}
		if err := removeInstallation(root, purge); err != nil {
			return err
		}
	}
	current, err := os.Lstat(a.ExePath)
	if err != nil || !os.SameFile(info, current) {
		return fmt.Errorf("executable changed during uninstall, preserved %s", a.ExePath)
	}
	return removeExecutable(a.ExePath)
}

// Never recursively remove GRAI_HOME itself. It may be a custom directory
// containing unrelated files, or an environment variable set by mistake.
func uninstallHome(home string) (*os.Root, error) {
	if !filepath.IsAbs(home) || home == filepath.Dir(home) {
		return nil, fmt.Errorf("unsafe GRAI_HOME: %q", home)
	}
	info, err := os.Lstat(home)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	user, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	userInfo, err := os.Stat(user)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || os.SameFile(info, userInfo) {
		return nil, fmt.Errorf("unsafe GRAI_HOME: %q", home)
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		return nil, err
	}
	for _, rel := range []string{"runtime", "runtime/modules", "run", "vault", "plugins", "clients", "plugin-data", "plugins/codex", "plugins/claude-code", "clients/claude-desktop",
		"packages", "packages/archives", "packages/active", "packages/locks"} {
		fi, err := root.Lstat(rel)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !fi.IsDir() {
			_ = root.Close()
			return nil, fmt.Errorf("unsafe GRAI installation directory: %s", filepath.Join(home, rel))
		}
	}
	// A custom home can be a project, an application directory, or a typo.
	// Require evidence of an installation before touching any of its contents.
	if packages.Installed(root) {
		return root, nil
	}
	for _, marker := range []string{"grai.db", "vault/keyring.json", "vault/keyring.pending", "runtime/plugin-host.jar",
		"plugins/codex/plugins/grai/.mcp.json", "plugins/claude-code/plugins/grai/.mcp.json",
		"clients/claude-desktop/grai.mcpb", "run/update-state.json"} {
		if fi, err := root.Lstat(marker); err == nil && fi.Mode().IsRegular() {
			return root, nil
		}
	}
	entries, err := os.ReadDir(home)
	if err == nil && len(entries) == 0 {
		return root, nil
	}
	_ = root.Close()
	return nil, fmt.Errorf("no GRAI installation recognized in %q, check GRAI_HOME", home)
}

// A package-only installation may have a home path longer than the Unix
// socket limit. Skip the dial only if there is no evidence of a live engine.
func stopForUninstall(ctx context.Context, home string) error {
	_, metaErr := os.Lstat(platform.DaemonMetaPath(home))
	_, socketErr := os.Lstat(platform.SocketPath(home))
	if runtime.GOOS != "windows" && errors.Is(metaErr, os.ErrNotExist) && errors.Is(socketErr, os.ErrNotExist) {
		if _, held, err := platform.EngineLockHolder(home); err != nil || !held {
			return err
		}
	}
	result, err := daemon.Stop(ctx, home, true)
	if err != nil {
		return fmt.Errorf("stop GRAI daemon: %w", err)
	}
	// Keep both startup locks through a reconnect window if the stopped
	// daemon could not confirm its legacy bridges exited.
	if result.PID != 0 && !result.BridgesStopped {
		return daemon.WaitForLegacyBridges(ctx)
	}
	return nil
}

func removeInstallation(root *os.Root, purge bool) error {
	home := root.Name()
	for _, client := range []string{"codex", "claude-code"} {
		stage := filepath.Join("plugins", client)
		if clients.IsGRAIMarketplace(filepath.Join(home, stage), client) {
			if err := root.RemoveAll(stage); err != nil {
				return err
			}
		}
	}
	files := []string{"clients/claude-desktop/grai.mcpb", "run/update-state.json", "run/daemon.sock"}
	// The installer manages the JARs and its private jre, but may have
	// backed up a previous Java installation next to them.
	if host, err := root.Lstat("runtime/plugin-host.jar"); err == nil && host.Mode().IsRegular() {
		modules, err := fs.Glob(root.FS(), "runtime/modules/*.jar")
		if err != nil {
			return err
		}
		files = append(files, modules...)
		files = append(files, "runtime/plugin-host.jar")
		if err := root.RemoveAll("runtime/jre"); err != nil {
			return err
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if purge {
		files = append(files, "run/mcpb-cli-installed")
		// A standalone runtime install is not proof that an arbitrary vault
		// or plugin-data directory in a custom home belongs to GRAI.
		_, keyErr := root.Lstat("vault/keyring.json")
		// A crash during the first launch can leave only the pending
		// metadata. Let the vault authenticate it before removing files.
		if errors.Is(keyErr, os.ErrNotExist) {
			_, keyErr = root.Lstat("vault/keyring.pending")
		}
		if keyErr != nil && !errors.Is(keyErr, os.ErrNotExist) {
			return keyErr
		}
		if keyErr == nil {
			if err := vault.DeleteMasterKey(home); err != nil {
				return err
			}
			files = append(files, "vault/master.key", "vault/master.key.dpapi", "vault/keyring.json", "vault/keyring.pending", "vault/integrity-record.json", "vault/integrity-registry.json")
		}
		if db, err := root.Lstat("grai.db"); err == nil && db.Mode().IsRegular() {
			files = append(files, "grai.db", "grai.db-wal", "grai.db-shm", "grai.db-journal")
			if err := root.RemoveAll("plugin-data"); err != nil {
				return err
			}
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for _, path := range files {
		if err := root.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Windows requires us to close lock handles before deleting them.
// os.ErrExist matches non-empty directories on all three platforms.
func finishCleanup(root *os.Root, purge bool) error {
	for _, lock := range []string{"run/daemon.lock", "run/daemon-bind.lock", "run/engine.lock", "run/daemon-start.log", "run/installed.json", "run/daemon.json", "run/uninstalling",
		"run/update.lock", "run/auto-update.json", "run/auto-update-undo.json", "run/auto-update.log"} {
		err := root.Remove(lock)
		for try := 0; err != nil && !errors.Is(err, os.ErrNotExist) && try < 20; try++ {
			// A process that ends still has its log open on Windows.
			time.Sleep(100 * time.Millisecond)
			err = root.Remove(lock)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	dirs := []string{"run", "clients/claude-desktop", "clients", "plugins", "runtime/modules", "runtime"}
	if purge {
		dirs = append(dirs, "vault")
	}
	for _, dir := range dirs {
		if err := root.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	return nil
}
