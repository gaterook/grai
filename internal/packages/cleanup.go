package packages

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/platform"
)

const (
	cacheMarker = "packages/.grai-packages-v1.lock"
	jreMarker   = ".grai-managed-jre"
)

func uninstalling(home string) bool {
	_, err := os.Lstat(platform.UninstallMarker(home))
	return !errors.Is(err, os.ErrNotExist)
}

// Writers share the installation lock across processes. Individual digest
// locks still permit unrelated packages to download concurrently. A detached
// child may open an existing installation but must never recreate one.
func openJob(home string, detached bool) (*os.File, error) {
	if home == "" || uninstalling(home) {
		return nil, errors.New("packages: installation unavailable")
	}
	dir := filepath.Join(home, "packages")
	path := filepath.Join(home, cacheMarker)
	flags := os.O_RDWR
	if !detached {
		if err := platform.EnsureOwnerDir(dir); err != nil {
			return nil, err
		}
		flags |= os.O_CREATE
	} else if err := platform.CheckOwnerOnly(dir, true); err != nil {
		return nil, err
	}
	if err := platform.CheckOwnerOnly(path, false); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, flags, 0600)
	if err != nil {
		return nil, err
	}
	ok, err := tryLock(f, true)
	if err != nil || !ok {
		f.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("packages: uninstall in progress")
	}
	// A process can be descheduled between opening the file and locking it.
	held, err := f.Stat()
	current, statErr := os.Lstat(path)
	if err != nil || statErr != nil || held.Size() != 0 || !os.SameFile(held, current) || uninstalling(home) {
		f.Close()
		return nil, errors.New("packages: installation changed")
	}
	return f, nil
}

// BeginJob covers the whole CLI queue, including gaps between downloads.
// An uninstall cancels blocked network reads before waiting for the lock.
func BeginJob(parent context.Context, home string, detached bool) (context.Context, func(), error) {
	f, err := openJob(home, detached)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	go func() {
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if uninstalling(home) {
					cancel()
					return
				}
			}
		}
	}()
	return ctx, func() { cancel(); f.Close() }, nil
}

func marked(root *os.Root, path string) bool {
	info, err := root.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Size() == 0
}

// managedJava reports whether runtime/jre is GRAI's: it carries the marker,
// or it is the pinned Azul build that earlier installers left unmarked.
func managedJava(root *os.Root) bool {
	return graiJava(root, "runtime/jre")
}

// Installed recognizes a prefetch-only installation even before first use.
func Installed(root *os.Root) bool {
	return marked(root, cacheMarker) || managedJava(root) || marked(root, "runtime/jre-x64/"+jreMarker)
}

// Cleanup runs with daemon startup excluded and the uninstall marker set.
// Only remove generated files, including leftovers from older releases.
// A custom home may also contain unrelated packages and Java installations.
func Cleanup(ctx context.Context, root *os.Root) error {
	if marked(root, cacheMarker) {
		f, err := root.OpenFile(cacheMarker, os.O_RDWR, 0)
		if err != nil {
			return err
		}
		wait, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		if err := lockExclusive(wait, f); err != nil {
			f.Close()
			return fmt.Errorf("stop package downloads: %w", err)
		}
		err = removeCache(wait, root)
		f.Close() // Windows requires closing the lock before removing it.
		if err != nil {
			return err
		}
		if err := root.Remove(cacheMarker); err != nil {
			return err
		}
		if err := root.Remove("packages"); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	// Stages and GRAI's own backups go regardless of age: nothing installs
	// while the uninstall marker is set.
	leftovers := cleanupJavaLeftovers(root, 0)
	if marked(root, "runtime/jre-x64/"+jreMarker) {
		leftovers = errors.Join(leftovers, root.RemoveAll("runtime/jre-x64"))
	}
	if managedJava(root) {
		return errors.Join(leftovers, root.RemoveAll("runtime/jre"))
	}
	return leftovers
}

var (
	prefetchLog = regexp.MustCompile("^prefetch-[A-Z2-7]{26,}\\.log$")
	sourceTemp  = regexp.MustCompile("^\\.sources-[0-9]+$")
	archiveFile = regexp.MustCompile("^[a-f0-9]{64}\\.(tar\\.gz|gz|zip)$")
	partFile    = regexp.MustCompile("^\\.(.+)\\.part-[0-9]+$")
)

func PrefetchLogPath(home, id string) string {
	name := "prefetch-" + id + ".log"
	if !prefetchLog.MatchString(name) {
		return ""
	}
	return filepath.Join(home, "packages", name)
}

func generatedSource(root *os.Root, path string) bool {
	if !strings.HasPrefix(path, "packages/source-") || !strings.HasSuffix(path, ".json") {
		return false
	}
	info, err := root.Lstat(path)
	if err != nil || info.Size() > 64<<10 {
		return false
	}
	data, err := root.ReadFile(path)
	var s Sources
	if err != nil || json.Unmarshal(data, &s) != nil {
		return false
	}
	encoded, err := json.Marshal(s)
	return err == nil && bytes.Equal(bytes.TrimSpace(data), encoded)
}

func removeCache(ctx context.Context, root *os.Root) error {
	var dirs []string
	err := fs.WalkDir(root.FS(), "packages", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		dir, name := filepath.ToSlash(filepath.Dir(path)), d.Name()
		if d.IsDir() {
			switch {
			case path == "packages":
			case path == "packages/active", path == "packages/archives", path == "packages/locks",
				dir == "packages/active" && validDigest(name):
				dirs = append(dirs, path)
			default:
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // Never follow symlinks or open special files.
		}
		if part := partFile.FindStringSubmatch(name); part != nil && dir != "packages" {
			name = part[1]
		}
		var generated bool
		switch dir {
		case "packages":
			generated = prefetchLog.MatchString(name) || sourceTemp.MatchString(name) || generatedSource(root, path)
		case "packages/archives":
			generated = archiveFile.MatchString(name)
		case "packages/locks":
			generated = strings.HasSuffix(name, ".lock") && validDigest(strings.TrimSuffix(name, ".lock"))
		default:
			generated = strings.HasPrefix(dir, "packages/active/") &&
				(strings.HasSuffix(name, ".jar") || name == "grai-sql" || name == "grai-sql.exe" || name == "grai-worker" || name == "grai-worker.exe")
		}
		if generated {
			if d.Name() == "grai-worker.exe" || d.Name() == "grai-sql.exe" {
				return removeWorker(ctx, root, path)
			}
			return root.Remove(path)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := root.Remove(dirs[i]); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	return nil
}
