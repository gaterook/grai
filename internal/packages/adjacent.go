package packages

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// Resolve the real CLI location, never argv[0] or the current directory.
func executableDir() string {
	path, err := os.Executable()
	if err != nil || !filepath.IsAbs(path) {
		return ""
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return ""
	}
	return filepath.Dir(path)
}

func (s Sources) fetch(ctx context.Context, a Asset, path string) error {
	// Only release-pinned, single-file worker archives are eligible.
	// JRE archives and explicit mirrors always follow the download path.
	if s.executableDir == "" || !strings.HasPrefix(a.File, "grai-runtime-") ||
		!strings.HasSuffix(a.File, ".gz") || strings.HasSuffix(a.File, ".tar.gz") {
		return download(ctx, s.BaseURL, a, path)
	}
	if !validDigest(a.RawSHA256) || !safeBasename(a.Name) || a.RawSize <= 0 || a.RawSize > maxPayloadBytes {
		return errIntegrity
	}
	f, err := openAdjacent(s.executableDir, a)
	if errors.Is(err, os.ErrNotExist) {
		return download(ctx, s.BaseURL, a, path)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	// Copy into the owner-only cache. Never execute from, extract in
	// or change the permissions of the adjacent distribution.
	return publish(ctx, path, f, a.SHA256, a.Size, 0o600)
}

// Pin both directory handles. Reject links (even links within the same
// distribution), non-regular files and replacements between lstat and open.
func openAdjacent(dir string, a Asset) (*os.File, error) {
	if !safeBasename(a.File) {
		return nil, errIntegrity
	}
	dist, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer dist.Close()
	before, err := dist.Lstat("packages")
	if err != nil {
		return nil, err
	}
	if !before.IsDir() {
		return nil, errIntegrity
	}
	archives, err := dist.OpenRoot("packages")
	if err != nil {
		return nil, err
	}
	defer archives.Close()
	opened, err := archives.Stat(".")
	if err != nil || !os.SameFile(before, opened) {
		return nil, errIntegrity
	}
	info, err := archives.Lstat(a.File)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() != a.Size {
		return nil, errIntegrity
	}
	f, err := archives.OpenFile(a.File, os.O_RDONLY|adjacentOpenFlags, 0)
	if err != nil {
		return nil, err
	}
	actual, err := f.Stat()
	if err != nil || !actual.Mode().IsRegular() || actual.Size() != a.Size || !os.SameFile(info, actual) {
		f.Close()
		return nil, errIntegrity
	}
	return f, nil
}
