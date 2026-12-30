package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/autoupdate"
	"github.com/gaterook/grai/internal/daemon"
	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/version"
	"golang.org/x/term"
)

const (
	unattendedLimit = time.Hour
	trialLimit      = time.Minute
)

// unattendedUpdate installs release v without a person. The daemon starts it
// (see package autoupdate). It installs with the code of `grai update --apply`
// and refuses more: every rule of autoupdate.Check, an unsigned release, any
// version but v and a daemon in use. Its output goes to run/auto-update.log.
func (a *App) unattendedUpdate(ctx context.Context, v string) error {
	ctx, cancel := context.WithTimeout(ctx, unattendedLimit)
	defer cancel()
	go a.endWithUninstall(ctx, cancel)
	self := updater.CurrentBuild()
	if !updater.ReleaseVersion(v) || updater.CompareSemver(v, self.Version) <= 0 {
		return fmt.Errorf("%q is not a newer release", v)
	}
	lock, err := platform.TryUpdateLock(a.HomeDir)
	if err != nil {
		return fmt.Errorf("another update runs: %w", err)
	}
	defer lock.Close()
	if autoupdate.LoadUndo(a.HomeDir) != nil {
		return errors.New("the last update has not proved itself yet")
	}
	if err := autoupdate.Check(a.HomeDir, self, v); err != nil {
		return err
	}
	// Check compared versions and files. This also compares the contents.
	installed := updater.InspectInstallation(a.HomeDir)
	if !installed.InPlace {
		return errors.New("the installed GRAI has changed. " + installed.Problem)
	}
	before, err := autoupdate.Load(a.HomeDir)
	if err != nil {
		return err
	}
	if before.Bad(v) {
		return fmt.Errorf("GRAI %s did not start here before", v)
	}
	updater.CleanupStaged(installed.Record.Path)

	st := before.Begin(self.Version, v, time.Now())
	if err := autoupdate.Save(a.HomeDir, st); err != nil {
		return err // Without a state nobody would learn about a failure.
	}
	result, err := a.replaceUnattended(ctx, st, *installed.Record, v)
	switch result {
	case daemon.NotNow:
		// Nothing happened. The daemon tries again when GRAI is idle.
		st = before
	case daemon.NotInstalled:
		st = st.Fail(before, self.Version, v, failureText(err), time.Now())
	case daemon.HandedOver:
		st = st.Succeed(time.Now())
	default:
		st = st.Return(result == daemon.WentBack, failureText(err), time.Now())
	}
	if saveErr := autoupdate.Save(a.HomeDir, st); saveErr != nil {
		err = errors.Join(err, saveErr)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Updated GRAI %s to %s\n", self.Version, v)
	a.finishUnattended(ctx, installed.Record.Path, func() { _ = lock.Close() })
	return nil
}

// failureText is an error for the person: the reason of a refused release, or
// the error without the name of a Go package.
func failureText(err error) string {
	if _, reason, ok := updater.RefusedRelease(err); ok {
		return reason
	}
	text := err.Error()
	for _, prefix := range []string{"updater: ", "daemon: ", "store: ", "platform: "} {
		text = strings.ReplaceAll(text, prefix, "")
	}
	return text
}

func (a *App) replaceUnattended(ctx context.Context, st autoupdate.State, installed updater.InstallRecord, v string) (daemon.HandoverResult, error) {
	upd := updater.New(updater.Options{CurrentVersion: version.Version, GraiHome: a.HomeDir})
	prepared, err := upd.PrepareRelease(ctx, updater.ReleaseRequest{Target: installed.Path, Version: v})
	if err != nil {
		return daemon.NotInstalled, err
	}
	if !prepared.Result.SignatureVerified || prepared.Result.Downgrade || prepared.Result.NewVersion != v {
		return daemon.NotInstalled, errors.New("the release is not a signed newer one")
	}
	staged, err := prepared.Stage()
	if err != nil {
		return daemon.NotInstalled, err
	}
	defer staged.Close()
	if err := a.tryBinary(ctx, staged.Path, v); err != nil {
		return daemon.NotInstalled, err
	}
	undo := &autoupdate.Undo{From: installed.Version, To: v, NewSum: staged.Sum, Installed: installed}
	return daemon.Handover{
		Home: a.HomeDir, Target: installed.Path, From: installed.Version, To: v,
		Check: func() error {
			if !updater.HasSum(installed.Path, installed.SHA256) {
				return errors.New("the installed GRAI has changed")
			}
			return ctx.Err()
		},
		Install: func(dataFormat string) error {
			undo.DataFormat = dataFormat
			var err error
			if undo.Previous, err = staged.KeepPrevious(installed.SHA256); err != nil {
				return err
			}
			// The way back is on the disk before anything changes.
			if err := undo.Save(a.HomeDir); err != nil {
				undo.Forget(a.HomeDir)
				return err
			}
			if err := staged.Commit(installed.SHA256); err != nil {
				undo.Forget(a.HomeDir)
				return err
			}
			if _, err := updater.RecordInstallation(a.HomeDir, updater.RecordRequest{Path: installed.Path, Version: v, Source: updater.SourceUpdate}); err != nil {
				return errors.Join(err, undo.GoBack(a.HomeDir))
			}
			return nil
		},
		GoBack: func(failure error) error {
			// Write the verdict first. A loss of power must not lead to another
			// try of a release that does not work.
			verdict := st.Return(true, failureText(failure), time.Now())
			if !daemon.IsVerdict(failure) {
				verdict = st.Fail(st, st.From, st.To, failureText(failure), time.Now())
			}
			if err := autoupdate.Save(a.HomeDir, verdict); err != nil {
				return err
			}
			return undo.GoBack(a.HomeDir)
		},
		Timing: autoupdate.DefaultTiming(),
	}.Run(ctx)
}

// endWithUninstall stops an update when the person removes GRAI meanwhile.
func (a *App) endWithUninstall(ctx context.Context, cancel context.CancelFunc) {
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if _, err := os.Lstat(platform.UninstallMarker(a.HomeDir)); err == nil {
				cancel()
				return
			}
		}
	}
}

// tryBinary runs the new executable once before anything changes. It shows that
// this computer runs it at all, with its processor, system version and
// signature, and that it can open the vault right now. A locked keystore would
// otherwise stop both releases after the daemon ended.
func (a *App) tryBinary(ctx context.Context, path, v string) error {
	ctx, cancel := context.WithTimeout(ctx, trialLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "update", "--trial")
	cmd.Env = append(os.Environ(), "GRAI_HOME="+a.HomeDir)
	cmd.WaitDelay = 5 * time.Second
	platform.ConfigureDetached(cmd)
	out, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && len(exit.Stderr) > 0 {
			lines := strings.Split(strings.TrimSpace(string(exit.Stderr)), "\n")
			err = errors.New(strings.TrimPrefix(lines[len(lines)-1], "Error: "))
		}
		return fmt.Errorf("GRAI %s does not work on this computer now: %w", v, err)
	}
	var info version.Info
	if err := json.Unmarshal(out, &info); err != nil || info.Version != v {
		return fmt.Errorf("the executable of the release is not GRAI %s", v)
	}
	return nil
}

// trial is what an update runs of a release that is not installed yet. It opens
// the vault and the database without changing them, also while a daemon runs.
// Earlier releases rely on this command and its answer.
func (a *App) trial(ctx context.Context) error {
	eng, err := ops.OpenContext(ctx, ops.Config{HomeDir: a.HomeDir, ReadOnly: true, Role: "trial"})
	if err != nil {
		return err
	}
	if err := eng.Close(context.Background()); err != nil {
		return err
	}
	return a.writeJSON(version.Current())
}

// finishUnattended does what follows an update and may fail without harm. It
// starts no program of an AI app: on macOS such a program could ask for a
// permission in the name of GRAI, with nobody at the computer. The plugins of
// the apps start the installed GRAI by its path and need no refresh for that.
func (a *App) finishUnattended(ctx context.Context, exe string, unlock func()) {
	run := func(limit time.Duration, args ...string) {
		ctx, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		cmd := exec.CommandContext(ctx, exe, args...)
		cmd.Env = append(os.Environ(), "GRAI_HOME="+a.HomeDir)
		cmd.WaitDelay = 5 * time.Second
		cmd.Stdout, cmd.Stderr = a.Stdout, a.Stderr
		platform.ConfigureDetached(cmd)
		if err := cmd.Run(); err != nil {
			fmt.Fprintf(a.Stderr, "grai %s: %v\n", strings.Join(args, " "), err)
		}
	}
	run(2*time.Minute, "clients", "refresh", "--no-cli")
	// The downloads take their time and must not keep a person from updating.
	unlock()
	// A connector that was on this computer should work without the network
	// after the update too. Fetch the new archive of each one now.
	for _, asset := range packages.Release().Assets {
		var manifest struct{ Types []struct{ ID string } }
		if json.Unmarshal(asset.Manifest, &manifest) != nil || len(manifest.Types) == 0 ||
			!packages.Cached(a.HomeDir, asset) && !packages.Active(a.HomeDir, asset) {
			continue
		}
		run(10*time.Minute, "packages", "prefetch", manifest.Types[0].ID)
	}
}

func (a *App) setAutomaticUpdates(ctx context.Context, value string) error {
	value = strings.ToLower(strings.TrimSpace(value))
	if value != "on" && value != "off" {
		return errors.New("usage: grai update --automatic on|off")
	}
	// An AI app can run commands too. This keeps it from changing the setting
	// in passing. Like every program of this user it could still imitate a
	// terminal, so Activity records each change.
	in, ok := a.Stdin.(*os.File)
	if !ok || !term.IsTerminal(int(in.Fd())) {
		return errors.New("only you can change this: run the command in your terminal, or use Settings in grai ui")
	}
	var res ops.AutomaticUpdates
	if err := a.callDaemon(ctx, "update/automatic", map[string]bool{"on": value == "on"}, &res); err != nil {
		return err
	}
	fmt.Fprintln(a.Stdout, automaticLine(res))
	return nil
}

// automaticLine describes automatic updates in grai status.
func automaticLine(u ops.AutomaticUpdates) string {
	line := "Automatic updates are on."
	switch {
	case !u.On:
		line = "Automatic updates are off."
	case u.Off != "":
		line = "GRAI does not update itself. " + u.Off
	}
	if u.Text != "" {
		line += " " + u.Text
	}
	return line
}
