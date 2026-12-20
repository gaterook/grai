//go:build !unix && !windows

package localpath

import (
	"errors"
	"io/fs"
)

func systemOwner(fs.FileInfo) (uint32, bool) { return 0, false }

func systemDirectoryAttribute(fs.FileInfo) bool { return false }

func linkCount(string, fs.FileInfo) (uint64, error) {
	return 0, errors.New("localpath: the link count is unknown")
}

func longPathName(name string) (string, error) { return name, nil }
