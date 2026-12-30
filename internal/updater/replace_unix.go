//go:build unix

package updater

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// replaceBinary renames the staged binary over the target. On Unix a running
// executable keeps its inode, so no copy has to be moved aside.
func replaceBinary(stagedPath, targetPath string) error {
	return os.Rename(stagedPath, targetPath)
}

// ownedByUser refuses an executable of another user, such as root's in
// /usr/local/bin.
func ownedByUser(info os.FileInfo) error {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return errors.New("belongs to another user")
	}
	return nil
}

func writable(dir string) error { return unix.Access(dir, unix.W_OK|unix.X_OK) }
