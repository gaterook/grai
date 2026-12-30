package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/autoupdate"
	"github.com/gaterook/grai/internal/daemon"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/version"
)

// ── update ──────────────────────────────────────────────────────────────────────────────────────

func (a *App) cmdUpdate(ctx context.Context, args []string) error {
	return a.update(ctx, args, nil)
}

func (a *App) update(ctx context.Context, args []string, extraKeys []updater.ReleaseKey) error {
	if len(args) == 2 && args[0] == "--unattended" {
		return a.unattendedUpdate(ctx, args[1])
	}
	if len(args) == 1 && args[0] == "--trial" {
		return a.trial(ctx)
	}
	fs := a.newFlagSet("update")
	checkOnly := fs.Bool("check", false, "Check for updates without installing")
	apply := fs.Bool("apply", false, "Verify and install the release for this platform")
	targetVer := fs.String("version", "", "Specific release version tag (e.g. v1.0.1)")
	manifestURL := fs.String("url", "", "Override release manifest or GitHub Releases API URL")
	allowDowngrade := fs.Bool("allow-downgrade", false, "Allow installing an older release named by --version")
	force := fs.Bool("force", false, "Bypass cache / force install even if version is equal")
	asJSON := fs.Bool("json", false, "Output JSON")
	automatic := fs.String("automatic", "", "Turn automatic updates on or off")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *automatic != "" {
		if fs.NFlag() != 1 || fs.NArg() != 0 {
			return errors.New("usage: grai update --automatic on|off")
		}
		return a.setAutomaticUpdates(ctx, *automatic)
	}

	if *allowDowngrade && (!*apply || *checkOnly || strings.TrimSpace(*targetVer) == "") {
		return errors.New("--allow-downgrade requires --apply and an explicit --version")
	}
	feedURL := strings.TrimSpace(*manifestURL)
	if feedURL == "" && strings.TrimSpace(*targetVer) != "" {
		feedURL = updater.TagFeedURL(*targetVer)
	}
	upd := updater.New(updater.Options{
		ExtraKeys:      extraKeys,
		CurrentVersion: version.Version,
		GraiHome:       a.HomeDir,
		ManifestURL:    feedURL,
		Person:         true,
	})

	if !*apply || *checkOnly {
		var (
			res updater.CheckResult
			err error
		)
		if *force || feedURL != "" {
			res, err = upd.ForceCheck(ctx)
		} else {
			res, err = upd.Check(ctx)
		}
		if err != nil {
			return err
		}
		if *asJSON {
			return a.writeJSON(res)
		}
		if res.UpdateAvailable {
			fmt.Fprintf(a.Stdout, "Update available: v%s -> v%s\nRun `grai update --apply` to install.\n", res.CurrentVersion, res.LatestVersion)
		} else {
			fmt.Fprintf(a.Stdout, "GRAI is up to date (v%s).\n", res.CurrentVersion)
		}
		return nil
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go a.endWithUninstall(ctx, cancel)
	lock, err := platform.TryUpdateLock(a.HomeDir)
	if errors.Is(err, platform.ErrLockBusy) {
		fmt.Fprintln(a.Stderr, "Waiting for an automatic update to finish.")
		lock, err = platform.AcquireUpdateLock(ctx, a.HomeDir)
	}
	if err != nil {
		return err
	}
	defer lock.Close()
	res, err := upd.ApplyRelease(ctx, updater.ReleaseRequest{
		Target: a.ExePath, Version: *targetVer, Reinstall: *force, AllowDowngrade: *allowDowngrade,
	})
	if errors.Is(err, updater.ErrNoUpdateAvailable) {
		if *asJSON {
			return a.writeJSON(updater.CheckResult{CurrentVersion: version.Version})
		}
		fmt.Fprintln(a.Stdout, err)
		return nil
	}
	if err != nil {
		return err
	}

	// The person chose this release. An earlier automatic update does not lead
	// back from it.
	autoupdate.ForgetUndo(a.HomeDir)

	// The replacement is already committed. Post-install failures must not
	// look like an install failure or cause a second installation attempt.
	record := updater.RecordRequest{Path: res.TargetPath, Version: res.NewVersion, Source: updater.SourceUpdate}
	if res.Downgrade {
		record.Source, record.Lower = updater.SourceDowngrade, true
	}
	if _, err := updater.RecordInstallation(a.HomeDir, record); err != nil {
		res.Notices = append(res.Notices, fmt.Sprintf("Installed v%s but could not record it: %v. Run grai clients refresh.", res.NewVersion, err))
		var lower *updater.LowerFloorError
		if errors.As(err, &lower) {
			return a.reportUpdate(res, *asJSON)
		}
	}
	// Only the new executable embeds the new version and client templates.
	refresh, stopRefresh := context.WithTimeout(ctx, 2*time.Minute)
	cmd := exec.CommandContext(refresh, res.TargetPath, "clients", "refresh")
	cmd.Env = append(os.Environ(), "GRAI_HOME="+a.HomeDir)
	cmd.WaitDelay = 5 * time.Second
	var output refreshOutput
	cmd.Stdout, cmd.Stderr = &output, &output
	err = cmd.Run()
	stopRefresh()
	if text := strings.TrimSpace(output.String()); text != "" {
		res.Notices = append(res.Notices, text)
	}
	if err != nil {
		res.Notices = append(res.Notices, fmt.Sprintf("Could not refresh clients (%v). Run grai clients refresh.", err))
	}
	// The restart waits for the start lock, whose holder can wait for this one.
	_ = lock.Close()
	if err := daemon.RestartAfterUpdate(ctx, a.HomeDir, res); err != nil {
		res.Notices = append(res.Notices, fmt.Sprintf("Installed v%s but could not restart GRAI: %v. Check grai status.", res.NewVersion, err))
	} else {
		res.RestartRequired = false
	}
	return a.reportUpdate(res, *asJSON)
}

func (a *App) reportUpdate(res updater.ApplyResult, asJSON bool) error {
	if asJSON {
		return a.writeJSON(res)
	}
	fmt.Fprintf(a.Stdout, "Updated GRAI v%s -> v%s (%s, sha256=%s).\n", res.PreviousVersion, res.NewVersion, res.TargetPath, res.SHA256[:12])
	for _, note := range res.Notices {
		fmt.Fprintln(a.Stdout, note)
	}
	return nil
}

// Drain both streams even if a client produces excessive diagnostics.
type refreshOutput struct{ strings.Builder }

func (o *refreshOutput) Write(p []byte) (int, error) {
	if left := 64<<10 - o.Len(); left > 0 {
		o.Builder.Write(p[:min(len(p), left)])
	}
	return len(p), nil
}
