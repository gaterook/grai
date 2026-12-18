package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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
	if err := platform.EnsureOwnerDir(a.HomeDir); err != nil {
		return err
	}
	dir := filepath.Join(a.HomeDir, "packages")
	if err := platform.EnsureOwnerDir(dir); err != nil {
		return err
	}
	switch args[0] {
	case "configure", "prefetch":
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
		log, err := os.CreateTemp(dir, "prefetch-*.log")
		if err != nil {
			return err
		}
		defer log.Close()
		argv := []string{"packages", "prefetch"}
		if kind != "" {
			argv = append(argv, kind)
		}
		cmd := exec.Command(a.ExePath, argv...)
		cmd.Env = append(os.Environ(), "GRAI_HOME="+a.HomeDir)
		cmd.Stdout, cmd.Stderr = log, log
		platform.ConfigureDetached(cmd)
		if err = cmd.Start(); err != nil {
			return err
		}
		if err = cmd.Process.Release(); err != nil {
			return err
		}
		fmt.Fprintf(a.Stdout, "Downloading connector archives in the background. Log: %s\n", log.Name())
		return nil
	case "prepare":
		if kind == "" {
			return errors.New("prepare requires a connector type")
		}
		return idx.Prepare(ctx, a.HomeDir, kind)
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
	default:
		return fmt.Errorf("unknown packages command %q", args[0])
	}
}
