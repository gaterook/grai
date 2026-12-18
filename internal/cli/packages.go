package cli

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/gaterook/grai/internal/catalog"
	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/platform"
)

func (a *App) cmdPackages(ctx context.Context, args []string) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		fmt.Fprintln(a.Stdout, "Usage: grai packages status | prefetch [type] [--background] [--base-url URL] | prepare <type> | configure --base-url URL")
		return nil
	}
	idx := packages.Release()
	if len(idx.Assets) == 0 {
		return errors.New("no package index in this build, use a packaged release or scripts/build.sh")
	}
	if args[0] == "supported" {
		fmt.Fprintln(a.Stdout, "packages-v1")
		return nil
	}
	fs := a.newFlagSet("packages " + args[0])
	bg := fs.Bool("background", false, "detach a finite background download")
	base := fs.String("base-url", "", "release package mirror")
	if err := parseFlags(fs, args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return errors.New("expected at most one connector type")
	}
	kind := ""
	if fs.NArg() == 1 {
		card, ok := catalog.FindCard(strings.TrimSpace(fs.Arg(0)))
		if !ok {
			return fmt.Errorf("unknown connector type %q", fs.Arg(0))
		}
		kind = card.Type
	}
	switch args[0] {
	case "status":
		for _, asset := range idx.Assets {
			state := "missing"
			if packages.Active(a.HomeDir, asset) {
				state = "active"
			} else if packages.Cached(a.HomeDir, asset) {
				state = "cached"
			}
			fmt.Fprintf(a.Stdout, "%-20s %-10s %10d bytes\n", asset.ID, state, asset.Size)
		}
		return nil
	case "prepare":
		if kind == "" {
			return errors.New("prepare requires a connector type")
		}
	case "prefetch", "configure":
	default:
		return fmt.Errorf("unknown packages command %q", args[0])
	}
	job := os.Getenv("GRAI_PREFETCH_JOB")
	if job == "" {
		if err := platform.EnsureOwnerDir(a.HomeDir); err != nil {
			return err
		}
	} else if args[0] != "prefetch" || *bg || *base != "" || packages.PrefetchLogPath(a.HomeDir, job) == "" {
		return errors.New("invalid background prefetch job")
	}
	ctx, end, err := packages.BeginJob(ctx, a.HomeDir, job != "")
	if err != nil {
		return err
	}
	defer end()
	if job != "" {
		// Keep log handles inside the job lifetime, including on Windows.
		log, err := os.OpenFile(packages.PrefetchLogPath(a.HomeDir, job), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		defer log.Close()
		return idx.Prime(ctx, a.HomeDir, kind, log)
	}
	if args[0] == "prepare" {
		return idx.Prepare(ctx, a.HomeDir, kind)
	}
	if *base != "" || args[0] == "configure" {
		s := packages.LoadSources(a.HomeDir, idx.Version)
		if *base != "" {
			s.BaseURL = *base
		}
		if err := s.Save(a.HomeDir, idx.Version); err != nil {
			return err
		}
	}
	if args[0] == "configure" {
		return nil
	}
	if !*bg {
		return idx.Prime(ctx, a.HomeDir, kind, a.Stdout)
	}
	if kind != "" && kind != "mcp-server" {
		if _, ok := idx.Driver(kind); !ok {
			return fmt.Errorf("unknown packaged connector %q", kind)
		}
	}
	return a.startPrefetch(kind)
}

func (a *App) startPrefetch(kind string) error {
	job := rand.Text()
	argv := []string{"packages", "prefetch"}
	if kind != "" {
		argv = append(argv, kind)
	}
	cmd := exec.Command(a.ExePath, argv...)
	cmd.Env = append(os.Environ(), "GRAI_HOME="+a.HomeDir, "GRAI_PREFETCH_JOB="+job)
	platform.ConfigureDetached(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	if err := cmd.Process.Release(); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Downloading connector archives in the background. Log: %s\n", packages.PrefetchLogPath(a.HomeDir, job))
	return nil
}
