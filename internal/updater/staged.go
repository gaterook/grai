package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// StagedBinary is a checked executable next to the one it replaces. The manual
// update installs at once and leaves a failed start to the person. An automatic
// update has nobody to help it, so it keeps the previous executable until the
// new one has proved itself (see autoupdate.Undo).
type StagedBinary struct {
	// Path is the new executable. It can run from there before Commit.
	Path string
	// Sum is its SHA-256.
	Sum    string
	target string
}

// Stage writes the checked executable next to its target, which stays as it is.
func (p *Prepared) Stage() (*StagedBinary, error) {
	target := p.Result.TargetPath
	if !filepath.IsAbs(target) {
		return nil, fmt.Errorf("updater: %q is not an absolute path", target)
	}
	path, err := writeBeside(target, stagedPrefix, p.bin)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(p.bin)
	return &StagedBinary{Path: path, Sum: hex.EncodeToString(sum[:]), target: target}, nil
}

// KeepPrevious writes a copy of the target, which must have the SHA-256 oldSum,
// next to it and returns its path. Going back then needs no room on the disk.
func (s *StagedBinary) KeepPrevious(oldSum string) (string, error) {
	old, err := readBinary(s.target, oldSum)
	if err != nil {
		return "", err
	}
	return writeBeside(s.target, previousPrefix, old)
}

// Commit puts the new executable in place of the one with the SHA-256 oldSum.
// On an error the target is unchanged.
func (s *StagedBinary) Commit(oldSum string) error { return PutBinary(s.Path, s.Sum, s.target, oldSum) }

// Close removes the new executable if it was not put in place.
func (s *StagedBinary) Close() { _ = os.Remove(s.Path) }

// PutBinary moves the executable from, which must have the SHA-256 sum, to
// target, which must still have the SHA-256 oldSum. Another one there was put
// there by somebody else and stays.
func PutBinary(from, sum, target, oldSum string) error {
	for _, f := range []struct{ path, sum string }{{target, oldSum}, {from, sum}} {
		if _, err := readBinary(f.path, f.sum); err != nil {
			return err
		}
	}
	return swap(from, target)
}

// HasSum reports whether path is an executable with this SHA-256.
func HasSum(path, sum string) bool {
	got, err := fileSHA256(path)
	return err == nil && got == sum
}

// IsPrevious reports whether path has the form of a copy that KeepPrevious made
// for target. Whoever can write there can replace target itself.
func IsPrevious(path, target string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && filepath.Dir(path) == filepath.Dir(target) &&
		strings.HasPrefix(filepath.Base(path), previousPrefix)
}

// readBinary reads path and refuses other contents than those with the
// SHA-256 sum: another program changed the file.
func readBinary(path, sum string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > MaxBinaryBytes {
		return nil, fmt.Errorf("updater: %s is not a GRAI executable", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if got := sha256.Sum256(b); hex.EncodeToString(got[:]) != sum {
		return nil, fmt.Errorf("updater: %s has changed", path)
	}
	return b, nil
}

// swap puts the executable from in place of target. A scanner can hold a new
// file for a moment on Windows, where replaceBinary leaves the target as it was
// after a failure.
func swap(from, target string) error {
	var err error
	for try := range 10 {
		if try > 0 {
			time.Sleep(300 * time.Millisecond)
		}
		if err = replaceBinary(from, target); err == nil || runtime.GOOS != "windows" {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("updater: replace binary %s: %w", target, err)
	}
	return nil
}

// Replaceable reports why this user cannot replace the executable at path, or
// nil. The update itself finds out for certain when it writes the new one.
func Replaceable(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		// A link belongs to a package manager, which would not notice.
		return fmt.Errorf("%s is not a regular file", path)
	}
	if err := ownedByUser(info); err != nil {
		return fmt.Errorf("%s %w", path, err)
	}
	if err := writable(filepath.Dir(path)); err != nil {
		return fmt.Errorf("you cannot write to %s", filepath.Dir(path))
	}
	return nil
}

// CleanupStaged removes what killed updates left next to target. A home of
// GRAI does not know the updates of another one with the same executable, so
// files of the last day stay.
func CleanupStaged(target string) {
	entries, _ := os.ReadDir(filepath.Dir(target))
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), stagedPrefix) && !strings.HasPrefix(e.Name(), previousPrefix) {
			continue
		}
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() && time.Since(info.ModTime()) > 24*time.Hour {
			_ = os.Remove(filepath.Join(filepath.Dir(target), e.Name()))
		}
	}
}
