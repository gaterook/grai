//go:build unix

package updater

import "os"

// replaceBinary renames the staged binary over the target. On Unix a running
// executable keeps its inode, so no copy has to be moved aside.
func replaceBinary(stagedPath, targetPath string) error {
	return os.Rename(stagedPath, targetPath)
}
