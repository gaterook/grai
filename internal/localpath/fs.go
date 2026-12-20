package localpath

import (
	"io/fs"
	"os"
)

// fileSystem is every file-system call this package makes, so that tests can
// substitute a recording fake.
type fileSystem interface {
	Lstat(name string) (fs.FileInfo, error)
	Stat(name string) (fs.FileInfo, error)
	Readlink(name string) (string, error)
	SameFile(a, b fs.FileInfo) bool
	LinkCount(name string, info fs.FileInfo) (uint64, error)
	// LongName returns the long form of a Windows short (8.3) path.
	LongName(name string) (string, error)
}

type osFS struct{}

func (osFS) Lstat(name string) (fs.FileInfo, error) { return os.Lstat(name) }
func (osFS) Stat(name string) (fs.FileInfo, error)  { return os.Stat(name) }
func (osFS) Readlink(name string) (string, error)   { return os.Readlink(name) }
func (osFS) SameFile(a, b fs.FileInfo) bool         { return os.SameFile(a, b) }
func (osFS) LinkCount(name string, info fs.FileInfo) (uint64, error) {
	if n, ok := info.Sys().(interface{ LinkCount() uint64 }); ok {
		return n.LinkCount(), nil
	}
	return linkCount(name, info)
}

func (osFS) LongName(name string) (string, error) { return longPathName(name) }

var fsys fileSystem = osFS{}

// ownerOf returns the owner of a file, when the system reports one.
func ownerOf(info fs.FileInfo) (uint32, bool) {
	if o, ok := info.Sys().(interface{ OwnerUID() uint32 }); ok {
		return o.OwnerUID(), true
	}
	return systemOwner(info)
}

// directoryAttribute reports FILE_ATTRIBUTE_DIRECTORY on Windows. Go clears
// ModeDir for name-surrogate reparse points, so this is how a junction whose
// target cannot be read is told apart from other irregular entries.
func directoryAttribute(info fs.FileInfo) bool {
	if d, ok := info.Sys().(interface{ DirectoryAttribute() bool }); ok {
		return d.DirectoryAttribute()
	}
	return systemDirectoryAttribute(info)
}
