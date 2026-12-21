package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/platform"
)

// Claude Desktop passes the user's checkbox value to the bundled MCP server.
// Missing or unsubstituted settings must leave the terminal installation alone.
func (a *App) setupBundleCLI(ctx context.Context, client, option string) error {
	if client != "claude-desktop" || (option != "true" && option != "false") {
		return nil
	}
	name := "grai"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if !filepath.IsAbs(a.ExePath) || filepath.Base(a.ExePath) != name || filepath.Base(filepath.Dir(a.ExePath)) != "server" {
		return nil
	}

	// A completed choice survives an ordinary CLI uninstall. Unchecking and
	// re-enabling the option allows the user to request another installation.
	const receipt = "run/mcpb-cli-installed"
	if option == "false" {
		root, err := os.OpenRoot(a.HomeDir)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		defer root.Close()
		if err := root.Remove(receipt); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := platform.EnsureOwnerDir(a.HomeDir); err != nil {
		return err
	}
	lock, err := platform.AcquireStartLock(a.HomeDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	for _, path := range []string{platform.UninstallMarker(a.HomeDir), filepath.Join(a.HomeDir, receipt)} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dir, err := mcpbBinDir(home)
	if err != nil {
		return err
	}
	dst := filepath.Join(dir, name)
	// Never replace a separately maintained command or change PATH priority.
	if path, err := exec.LookPath(name); err == nil && !strings.EqualFold(filepath.Clean(path), a.ExePath) {
		fmt.Fprintln(a.Stderr, "grai: keeping the existing CLI on PATH")
		return nil
	}
	if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			fmt.Fprintf(a.Stderr, "grai: keeping existing %s\n", dst)
		}
		return err
	}
	if err := copyBundleCLI(a.ExePath, dst); err != nil {
		return err
	}
	if err := recordClientCLI(a.HomeDir, dst, false); err != nil {
		fmt.Fprintln(a.Stderr, "grai:", err)
	}
	if err := addMCPBPath(home, dir); err != nil {
		return fmt.Errorf("installed %s, add %s to PATH manually: %w", dst, dir, err)
	}
	f, err := os.OpenFile(filepath.Join(a.HomeDir, receipt), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(a.Stderr, "grai: installed %s for new terminals\n", dst)
	if len(packages.Release().Assets) > 0 && os.Getenv("GRAI_SKIP_RUNTIME") != "1" {
		// The MCP stream is reserved for protocol messages.
		installed := *a
		installed.ExePath, installed.Stdout = dst, a.Stderr
		return installed.cmdPackages(ctx, []string{"prefetch", "--background"})
	}
	return nil
}

// Link the completed copy into place without replacing any file that appeared
// during the copy. The installed binary is independent of extension updates.
func copyBundleCLI(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return errors.New("invalid bundled executable")
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if current, err := in.Stat(); err != nil || !os.SameFile(info, current) {
		return errors.New("bundled executable changed")
	}
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".grai-cli-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	n, err := io.Copy(tmp, in)
	if err == nil && n != info.Size() {
		err = io.ErrUnexpectedEOF
	}
	if err == nil {
		err = tmp.Chmod(0755)
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Link(tmp.Name(), dst)
}
