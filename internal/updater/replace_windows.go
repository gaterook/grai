//go:build windows

package updater

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// moveNoReplace renames from to to and fails when to exists. os.Rename
// replaces an existing file on Windows, which must never happen here.
func moveNoReplace(from, to string) error {
	src, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	dst, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(src, dst, 0); err != nil {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
	}
	return nil
}

// replaceBinary swaps a possibly running Windows executable. Windows lets a
// running image be renamed but not deleted, so the target moves to a unique
// <target>.old-<random> name first and the staged binary takes its place.
// A failure moves the old binary back. Earlier .old files that are still in
// use (an older bridge or daemon) no longer block an update.
func replaceBinary(stagedPath, targetPath string) error {
	_ = CleanupOldBinaries(targetPath) // best effort; files in use stay for later

	oldPath, err := newOldName(targetPath)
	if err != nil {
		return err
	}
	hadExisting := true
	if err := moveNoReplace(targetPath, oldPath); err != nil {
		if _, statErr := os.Lstat(targetPath); !errors.Is(statErr, os.ErrNotExist) {
			return err
		}
		hadExisting = false
	}
	if err := moveNoReplace(stagedPath, targetPath); err != nil {
		if hadExisting {
			if rbErr := moveNoReplace(oldPath, targetPath); rbErr != nil {
				return errors.Join(err, rbErr)
			}
		}
		return err
	}
	// The old binary is usually still running; a later start removes it.
	_ = os.Remove(oldPath)
	return nil
}
