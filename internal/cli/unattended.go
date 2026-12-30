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
	self := updater.CurrentBuild()
	if !updater.ReleaseVersion(v) || updater.CompareSemver(v, self.Version) <= 0 {
		return fmt.Errorf("%q is not a newer release", v)
	}
	lock, err := platform.TryUpdateLock(a.HomeDir)
	if err != nil {
		return fmt.Errorf("another update runs: %w", err)
	}
	defer lock.Close()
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
	result, err := a.replaceUnattended(ctx, *installed.Record, v)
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
	a.finishUnattended(ctx, installed.Record.Path)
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

func (a *App) replaceUnattended(ctx context.Context, installed updater.InstallRecord, v string) (daemon.HandoverResult, error) {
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
	keep := false
	defer func() {
		if !keep {
			staged.Close()
		}
	}()
	if err := tryBinary(ctx, staged.Path, v); err != nil {
		return daemon.NotInstalled, err
	}
	result, err := daemon.Handover{
		Home: a.HomeDir, Target: installed.Path, From: installed.Version, To: v,
		Install: func() error {
			err := staged.Commit(installed.SHA256)
			if err == nil {
				_, err = updater.RecordInstallation(a.HomeDir, updater.RecordRequest{Path: installed.Path, Version: v, Source: updater.SourceUpdate})
			}
			if err != nil && staged.Previous() != "" && staged.Committed() {
				err = errors.Join(err, staged.GoBack())
			}
			return err
		},
		GoBack: func() error {
			if err := staged.GoBack(); err != nil {
				// The copy is the person's way back.
				if keep = staged.Previous() != ""; keep {
					return fmt.Errorf("%w (its copy is %s)", err, staged.Previous())
				}
				return err
			}
			return updater.RestoreInstallation(a.HomeDir, installed)
		},
		Timing: autoupdate.DefaultTiming(),
	}.Run(ctx)
	return result, err
}

// tryBinary runs the new executable once before anything changes. It shows that
// this computer runs it at all: its processor, system version and signature.
func tryBinary(ctx context.Context, path, v string) error {
	ctx, cancel := context.WithTimeout(ctx, trialLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "version", "--json")
	cmd.WaitDelay = 5 * time.Second
	platform.ConfigureDetached(cmd)
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("this computer cannot run GRAI %s: %w", v, err)
	}
	var info version.Info
	if err := json.Unmarshal(out, &info); err != nil || info.Version != v {
		return fmt.Errorf("the executable of the release is not GRAI %s", v)
	}
	return nil
}

// finishUnattended does what follows an update and may fail without harm. It
// starts no program of an AI app: on macOS such a program could ask for a
// permission in the name of GRAI, with nobody at the computer. The plugins of
// the apps start the installed GRAI by its path and need no refresh for that.
func (a *App) finishUnattended(ctx context.Context, exe string) {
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
