//go:build unix

package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func mcpbBinDir(home string) (string, error) {
	if !filepath.IsAbs(home) || filepath.Clean(home) != home || home == "/" || strings.ContainsAny(home, ":\r\n") {
		return "", errors.New("invalid home directory for CLI installation")
	}
	dir := filepath.Join(home, ".local", "bin")
	for _, path := range []string{home, filepath.Dir(dir), dir} {
		info, err := os.Lstat(path)
		if path != home && os.IsNotExist(err) {
			break // The installer will create missing directories.
		}
		if err != nil {
			return "", err
		}
		if !info.IsDir() {
			return "", errors.New("expected a directory without symlinks for CLI installation")
		}
	}
	return dir, nil
}

// Keep this literal. No paths or shell commands from the extension or
// environment are interpolated into a startup file. Preserve command priority.
const mcpbPathBlock = `
# GRAI CLI
case ":${PATH-}:" in
    *":$HOME/.local/bin:"*) ;;
    *) export PATH="${PATH:+$PATH:}$HOME/.local/bin" ;;
esac
`

func addMCPBPath(home, dir string) error {
	expected, err := mcpbBinDir(home)
	if err != nil {
		return err
	}
	if dir != expected {
		return errors.New("unexpected CLI directory for PATH setup")
	}
	for _, entry := range filepath.SplitList(os.Getenv("PATH")) {
		if filepath.Clean(entry) == dir {
			return nil
		}
	}

	root, err := unix.Open(home, unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(root)
	shell := filepath.Base(os.Getenv("SHELL"))
	if shell == "." {
		shell = "bash"
		if runtime.GOOS == "darwin" {
			shell = "zsh"
		}
	}
	switch shell {
	case "zsh":
		if zd := os.Getenv("ZDOTDIR"); zd != "" && filepath.Clean(zd) != home {
			return errors.New("cannot configure PATH outside the default zsh home")
		}
		return appendMCPBPath(root, ".zshrc")
	case "bash":
		// Interactive non-login shells use .bashrc. Login shells use
		// the first existing profile. Never shadow it with a new one.
		if err := appendMCPBPath(root, ".bashrc"); err != nil {
			return err
		}
		for _, name := range []string{".bash_profile", ".bash_login"} {
			var st unix.Stat_t
			if !errors.Is(unix.Fstatat(root, name, &st, unix.AT_SYMLINK_NOFOLLOW), unix.ENOENT) {
				return appendMCPBPath(root, name)
			}
		}
	case "sh", "dash", "ksh":
	default:
		return errors.New("unsupported shell for automatic PATH setup")
	}
	return appendMCPBPath(root, ".profile")
}

func appendMCPBPath(root int, name string) error {
	fd, err := unix.Openat(root, name, unix.O_RDWR|unix.O_CREAT|unix.O_APPEND|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		return &os.PathError{Op: "open", Path: name, Err: err}
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	st := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || st.Nlink != 1 || int(st.Uid) != os.Geteuid() {
		return errors.New("unsafe shell profile for PATH setup")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	const maxProfile = 1 << 20
	data, err := io.ReadAll(io.LimitReader(f, maxProfile+1))
	if err != nil {
		return err
	}
	if len(data) > maxProfile {
		return errors.New("shell profile too large for automatic PATH setup")
	}
	if bytes.Contains(data, []byte(mcpbPathBlock)) {
		return nil
	}
	_, err = f.WriteString(mcpbPathBlock)
	return err
}
