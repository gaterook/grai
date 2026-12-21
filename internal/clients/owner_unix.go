//go:build unix

package clients

import (
	"os"
	"syscall"
)

// ownedByCurrentUser reports whether the effective user owns the file.
func ownedByCurrentUser(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}
