package packages

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/platform"
)

const (
	maxArchiveBytes = 256 << 20
	maxPayloadBytes = 512 << 20
)

func validDigest(s string) bool {
	if len(s) != 2*sha256.Size {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func safeBasename(s string) bool {
	return s != "" && !strings.HasPrefix(s, ".") && !strings.HasSuffix(s, ".") &&
		filepath.IsLocal(s) && !strings.ContainsAny(s, "/\\:%?#\x00\r\n\t ")
}

func currentPlatform(a Asset) bool {
	return a.Platform == "" || a.Platform == runtime.GOOS+"-"+runtime.GOARCH
}

// ArchivePath is content-addressed so releases sharing a compressed artifact
// need only one copy. A JRE is cached here too, but has its own unpacker.
func ArchivePath(home string, a Asset) string {
	if home == "" || !currentPlatform(a) || !validDigest(a.SHA256) || !safeBasename(a.File) {
		return ""
	}
	for _, ext := range []string{".tar.gz", ".zip", ".gz"} {
		if strings.HasSuffix(a.File, ext) {
			return filepath.Join(home, "packages", "archives", strings.ToLower(a.SHA256)+ext)
		}
	}
	return ""
}

// ActivePath returns the per-version target, without downloading anything.
func ActivePath(home string, a Asset) string {
	if home == "" || !currentPlatform(a) || !validDigest(a.SHA256) || !safeBasename(a.Name) || !validDigest(a.RawSHA256) {
		return ""
	}
	return filepath.Join(home, "packages", "active", strings.ToLower(a.SHA256), a.Name)
}

// Cached and Active are inexpensive status hints only. Never rely on these
// to authenticate code: Prefetch and Activate verify the entire file.
func Cached(home string, a Asset) bool {
	return present(ArchivePath(home, a), a.Size)
}

func Active(home string, a Asset) bool {
	return present(ActivePath(home, a), a.RawSize)
}

// Progress returns a snapshot of compressed bytes on disk. A zero total
// means that only a digest was pinned, as with private Java runtimes.
func Progress(home string, a Asset) (received, total int64) {
	path := ArchivePath(home, a)
	if path == "" {
		return 0, 0
	}
	if st, err := os.Lstat(path); err == nil && st.Mode().IsRegular() && (a.Size == 0 || st.Size() == a.Size) {
		return st.Size(), st.Size()
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), partPrefix(path)) {
			if st, err := e.Info(); err == nil && st.Mode().IsRegular() {
				return st.Size(), a.Size
			}
		}
	}
	return 0, a.Size
}

func partPrefix(path string) string { return "." + filepath.Base(path) + ".part-" }

func present(path string, size int64) bool {
	if path == "" {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Size() > 0 && (size == 0 || info.Size() == size)
}

// WithAssetLock serializes writers across the daemon, installer and CLI. The
// kernel releases the lock on exit, including crashes. Never unlink lock files
// while there may be waiters: they must all contend for the same file.
func WithAssetLock(ctx context.Context, home string, a Asset, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if home == "" || !validDigest(a.SHA256) {
		return errors.New("packages: invalid home or package digest")
	}
	session, err := openJob(home, false)
	if err != nil {
		return err
	}
	defer session.Close()
	dir := filepath.Join(home, "packages", "locks")
	if err := platform.EnsureOwnerDir(dir); err != nil {
		return err
	}
	path := filepath.Join(dir, strings.ToLower(a.SHA256)+".lock")
	if err := platform.CheckOwnerOnly(path, false); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := lockExclusive(ctx, f); err != nil {
		return err
	}
	return fn()
}

func lockExclusive(ctx context.Context, f *os.File) error {
	for {
		acquired, err := tryLock(f, false)
		if err != nil {
			return err
		}
		if acquired {
			return ctx.Err()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// Prefetch stores verified compressed bytes without activating a worker.
func Prefetch(ctx context.Context, home, baseURL string, a Asset) error {
	return (Sources{BaseURL: baseURL}).prefetch(ctx, home, a)
}

func (s Sources) prefetch(ctx context.Context, home string, a Asset) error {
	return WithAssetLock(ctx, home, a, func() error {
		return s.prefetchLocked(ctx, home, a)
	})
}

func (s Sources) prefetchLocked(ctx context.Context, home string, a Asset) error {
	path := ArchivePath(home, a)
	if path == "" || a.Size < 0 || a.Size > maxArchiveBytes || (a.Size == 0 && a.RawSHA256 != "") {
		return fmt.Errorf("packages: invalid archive metadata for %q", a.ID)
	}
	if err := platform.EnsureOwnerDir(filepath.Dir(path)); err != nil {
		return err
	}
	if ok, err := verified(ctx, path, a.SHA256, a.Size); ok || err != nil {
		return err
	}
	if err := s.fetch(ctx, a, path); err != nil {
		return fmt.Errorf("packages: fetch %s: %w", a.ID, err)
	}
	return nil
}

// Activate reuses a validated local executable or JAR, or publishes it from
// its verified archive. Neither step needs the mirror on a warm cache hit.
func Activate(ctx context.Context, home, baseURL string, a Asset) (string, error) {
	return (Sources{BaseURL: baseURL}).activate(ctx, home, a)
}

func (s Sources) activate(ctx context.Context, home string, a Asset) (string, error) {
	target := ActivePath(home, a)
	if target == "" || a.RawSize <= 0 || a.RawSize > maxPayloadBytes ||
		a.Size <= 0 || a.Size > maxArchiveBytes || ArchivePath(home, a) == "" ||
		!strings.HasSuffix(a.File, ".gz") || strings.HasSuffix(a.File, ".tar.gz") {
		return "", fmt.Errorf("packages: invalid payload metadata for %q", a.ID)
	}
	err := WithAssetLock(ctx, home, a, func() error {
		dir := filepath.Dir(target)
		for _, p := range []string{filepath.Dir(dir), dir} {
			if err := platform.EnsureOwnerDir(p); err != nil {
				return err
			}
		}
		if ok, err := verified(ctx, target, a.RawSHA256, a.RawSize); ok || err != nil {
			return err
		}
		if err := s.prefetchLocked(ctx, home, a); err != nil {
			return err
		}
		f, err := os.Open(ArchivePath(home, a))
		if err != nil {
			return err
		}
		defer f.Close()
		r, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer r.Close()
		mode := os.FileMode(0o700)
		if strings.HasSuffix(a.Name, ".jar") {
			mode = 0o600
		}
		return publish(ctx, target, r, a.RawSHA256, a.RawSize, mode)
	})
	if err != nil {
		return "", fmt.Errorf("packages: activate %s: %w", a.ID, err)
	}
	return target, nil
}

// Only call while holding the digest lock. Remove corrupt regular files so
// a failed replacement is never advertised as available.
func verified(ctx context.Context, path, digest string, size int64) (bool, error) {
	if err := platform.CheckOwnerOnly(path, false); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	err = copyVerified(ctx, io.Discard, f, digest, size)
	f.Close()
	if errors.Is(err, errIntegrity) {
		return false, os.Remove(path)
	}
	return err == nil, err
}

var errIntegrity = errors.New("package size or SHA-256 mismatch")

type cancellableReader struct {
	ctx context.Context
	r   io.Reader
}

func (r cancellableReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func copyVerified(ctx context.Context, dst io.Writer, src io.Reader, digest string, size int64) error {
	limit := size
	if size == 0 {
		// The pinned JRE checksum comes from the installer, which omits its size.
		limit = maxArchiveBytes
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(cancellableReader{ctx, src}, limit+1))
	if err != nil {
		return err
	}
	if n > limit || (size > 0 && n != size) || !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), digest) {
		return errIntegrity
	}
	return nil
}

func publish(ctx context.Context, path string, src io.Reader, digest string, size int64, mode os.FileMode) error {
	dir := filepath.Dir(path)
	prefix := partPrefix(path)
	// A previously killed process can leave a partial file. The digest
	// lock ensures no active transfer uses this prefix.
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), prefix) && e.Type().IsRegular() {
				_ = os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
	f, err := os.CreateTemp(dir, prefix)
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = copyVerified(ctx, f, src, digest, size); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
