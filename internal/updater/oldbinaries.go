package updater

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
)

// oldSuffixAlphabet is the lowercase base32 alphabet. Twelve characters
// carry 60 random bits, so two updates never pick the same name.
const oldSuffixAlphabet = "abcdefghijklmnopqrstuvwxyz234567"

// newOldName returns <target>.old-<12 base32 characters>. Windows cannot
// delete a running executable, but it can rename it, so an update moves the
// running binary to this name and a later start removes it.
func newOldName(target string) (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = oldSuffixAlphabet[int(b[i])%len(oldSuffixAlphabet)]
	}
	return target + ".old-" + string(b[:]), nil
}

// oldBinaryPattern matches exactly the names that GRAI gives replaced
// binaries: <base>.old (older releases) and <base>.old-<12 base32>.
func oldBinaryPattern(base string, foldCase bool) *regexp.Regexp {
	flags := ""
	if foldCase {
		flags = "(?i)"
	}
	return regexp.MustCompile(flags + `^` + regexp.QuoteMeta(base) + `\.old(-[a-z2-7]{12})?$`)
}

// CleanupOldBinaries removes the binaries that earlier updates moved aside
// next to exe: files named exactly <base>.old or <base>.old-<12 base32>.
// Nothing else in the directory is touched, links and directories with those
// names included. A file that is still in use (a running older bridge or
// daemon on Windows) stays until a later call; the first such error is
// returned after every other file was tried.
func CleanupOldBinaries(exe string) error {
	if exe == "" {
		return nil
	}
	dir, base := filepath.Split(exe)
	if dir == "" {
		dir = "."
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	match := oldBinaryPattern(base, runtime.GOOS == "windows")
	var first error
	for _, e := range entries {
		if !match.MatchString(e.Name()) || !e.Type().IsRegular() {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil && !errors.Is(err, os.ErrNotExist) && first == nil {
			first = err
		}
	}
	return first
}

// CleanupOldBinary is the earlier name of CleanupOldBinaries.
//
// Deprecated: use CleanupOldBinaries.
func CleanupOldBinary(exe string) error {
	return CleanupOldBinaries(exe)
}
