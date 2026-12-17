//go:build unix

package updater

import (
	"errors"
	"os"
)

func replaceBinary(stagedPath, targetPath string) error {
	return os.Rename(stagedPath, targetPath)
}

// CleanupOldBinary removes any leftover <execPath>.old backup file.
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
