//go:build unix

package localpath

import (
	"errors"
	"io/fs"
	"syscall"
)

func systemOwner(info fs.FileInfo) (uint32, bool) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Uid, true
	}
	return 0, false
}

func systemDirectoryAttribute(fs.FileInfo) bool { return false }

func linkCount(_ string, info fs.FileInfo) (uint64, error) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink), nil
	}
	return 0, errors.New("localpath: the link count is unknown")
}

func longPathName(name string) (string, error) { return name, nil }
