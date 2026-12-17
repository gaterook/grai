//go:build windows

package updater

import (
	"errors"
	"os"
)

// replaceBinary swaps a running Windows executable by renaming the existing
// target to <target>.old and moving the newly staged binary into its place,
// rolling back on failure.
func replaceBinary(stagedPath, targetPath string) error {
	oldPath := targetPath + ".old"
	_ = os.Remove(oldPath)

	hadExisting := false
	if _, err := os.Stat(targetPath); err == nil {
		if err := os.Rename(targetPath, oldPath); err != nil {
			return err
		}
		hadExisting = true
	}

	if err := os.Rename(stagedPath, targetPath); err != nil {
		if hadExisting {
			_ = os.Rename(oldPath, targetPath)
		}
		return err
	}
	return nil
}

// CleanupOldBinary removes the previous <execPath>.old binary left behind after a Windows self-update.
func CleanupOldBinary(execPath string) error {
	if execPath == "" {
		return nil
	}
	err := os.Remove(execPath + ".old")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
