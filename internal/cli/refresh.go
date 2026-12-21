package cli

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/gaterook/grai/internal/clients"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/version"
)

func recordClientCLI(home, exe string, installer bool) error {
	if !updater.ReleaseBuild(version.Version, version.Commit) {
		return nil
	}
	// An update records its source and time before running the new CLI.
	// A refresh of that same installation should preserve both.
	if !installer {
		if st := updater.InspectInstallation(home); st.InPlace && st.Record.Version == version.Version && st.Record.Path == exe {
			return nil
		}
	}
	_, err := updater.RecordInstallation(home, updater.RecordRequest{
		Path: exe, Version: version.Version, Source: updater.SourceInstall, Lower: installer,
	})
	return err
}

func (a *App) refreshClients(ctx context.Context, args []string) error {
	fs := a.newFlagSet("clients refresh")
	installer := fs.Bool("from-installer", false, "Record the release just installed, even when older")
	noCLI := fs.Bool("no-cli", false, "Print client commands instead of running them")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 || a.ExePath == "" {
		return errors.New("usage: grai clients refresh [--from-installer] [--no-cli] [--json]")
	}
	exe, err := filepath.Abs(a.ExePath)
	if err != nil {
		return err
	}
	if err := recordClientCLI(a.HomeDir, exe, *installer); err != nil {
		return err
	}
	result, err := clients.Refresh(ctx, clients.Options{HomeDir: a.HomeDir, BinaryPath: exe, NoCLI: *noCLI})
	if err != nil {
		return err
	}
	if *asJSON {
		return a.writeJSON(result)
	}
	for _, line := range result.Updated {
		fmt.Fprintln(a.Stdout, line)
	}
	for _, cmd := range result.Commands {
		fmt.Fprintf(a.Stdout, "  $ %s\n", cmd)
	}
	for _, note := range result.Notes {
		fmt.Fprintln(a.Stdout, note)
	}
	return nil
}
