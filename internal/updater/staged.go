package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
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
// new one runs.
type StagedBinary struct {
	// Path is the new executable. It can run from there before Commit.
	Path     string
	target   string
	sum      string // SHA-256 of the new executable
	previous string // the copy of the previous one, once Commit made it
	oldSum   string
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
	return &StagedBinary{Path: path, target: target, sum: hex.EncodeToString(sum[:])}, nil
}

// Commit puts the new executable in place if the target still is the one with
// the SHA-256 oldSum. It first writes a copy of it, so that going back needs no
// room on the disk later. On an error the target is unchanged.
func (s *StagedBinary) Commit(oldSum string) error {
	old, err := readBinary(s.target, oldSum)
	if err != nil {
		return err
	}
	if _, err := readBinary(s.Path, s.sum); err != nil {
		return err
	}
	if s.previous, err = writeBeside(s.target, previousPrefix, old); err != nil {
		return err
	}
	s.oldSum = oldSum
	return swap(s.Path, s.target)
}

// Committed reports whether the target may be the new executable.
func (s *StagedBinary) Committed() bool {
	sum, err := fileSHA256(s.target)
	return err != nil || sum != s.oldSum
}

// GoBack puts the previous executable back.
func (s *StagedBinary) GoBack() error {
	if s.previous == "" {
		return errors.New("updater: there is no previous executable")
	}
	if _, err := readBinary(s.previous, s.oldSum); err != nil {
		return err
	}
	if err := swap(s.previous, s.target); err != nil {
		return err
	}
	s.previous = ""
	return nil
}

// Previous is the copy of the previous executable, or "".
func (s *StagedBinary) Previous() string { return s.previous }

// Close removes the files that Stage and Commit left next to the target.
func (s *StagedBinary) Close() {
	for _, path := range []string{s.Path, s.previous} {
		if path != "" {
			_ = os.Remove(path)
		}
	}
	s.previous = ""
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

// CleanupStaged removes the files of an automatic update that was killed. The
// caller holds the update lock, so none is in use.
func CleanupStaged(target string) {
	entries, _ := os.ReadDir(filepath.Dir(target))
	for _, e := range entries {
		if e.Type().IsRegular() && (strings.HasPrefix(e.Name(), stagedPrefix) || strings.HasPrefix(e.Name(), previousPrefix)) {
			_ = os.Remove(filepath.Join(filepath.Dir(target), e.Name()))
		}
	}
}
