package localpath

import (
	"errors"
	"io/fs"
	"strings"
	"time"
)

// fakeEntry is one entry of a fake file system.
type fakeEntry struct {
	mode     fs.FileMode
	target   string // link or junction target
	noTarget bool   // Readlink fails
	uid      uint32
	nlink    uint64
	dirAttr  bool // FILE_ATTRIBUTE_DIRECTORY on Windows
}

// fakeFS records every call, so tests can prove which paths were touched.
type fakeFS struct {
	entries map[string]*fakeEntry
	calls   []string
}

func newFakeFS() *fakeFS { return &fakeFS{entries: map[string]*fakeEntry{}} }

func (f *fakeFS) dir(paths ...string) *fakeFS {
	for _, p := range paths {
		f.entries[p] = &fakeEntry{mode: fs.ModeDir | 0o755, uid: 501, nlink: 2}
	}
	return f
}

func (f *fakeFS) file(paths ...string) *fakeFS {
	for _, p := range paths {
		f.entries[p] = &fakeEntry{mode: 0o644, uid: 501, nlink: 1}
	}
	return f
}

func (f *fakeFS) link(p, target string) *fakeEntry {
	e := &fakeEntry{mode: fs.ModeSymlink | 0o777, target: target, uid: 501, nlink: 1}
	f.entries[p] = e
	return e
}

type fakeInfo struct {
	name string
	e    *fakeEntry
}

func (i fakeInfo) Name() string       { return i.name }
func (i fakeInfo) Size() int64        { return 0 }
func (i fakeInfo) Mode() fs.FileMode  { return i.e.mode }
func (i fakeInfo) ModTime() time.Time { return time.Time{} }
func (i fakeInfo) IsDir() bool        { return i.e.mode.IsDir() }
func (i fakeInfo) Sys() any           { return fakeSys{i.e} }

type fakeSys struct{ e *fakeEntry }

func (s fakeSys) OwnerUID() uint32         { return s.e.uid }
func (s fakeSys) LinkCount() uint64        { return s.e.nlink }
func (s fakeSys) DirectoryAttribute() bool { return s.e.dirAttr }

func (f *fakeFS) Lstat(name string) (fs.FileInfo, error) {
	f.calls = append(f.calls, name)
	e, ok := f.entries[name]
	if !ok {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrNotExist}
	}
	return fakeInfo{name, e}, nil
}

func (f *fakeFS) Stat(name string) (fs.FileInfo, error) { return f.Lstat(name) }

func (f *fakeFS) Readlink(name string) (string, error) {
	f.calls = append(f.calls, name)
	e, ok := f.entries[name]
	if !ok {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrNotExist}
	}
	if e.noTarget || e.target == "" && e.mode&fs.ModeSymlink == 0 {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: errors.New("not a link")}
	}
	return e.target, nil
}

func (f *fakeFS) SameFile(a, b fs.FileInfo) bool {
	ai, ok1 := a.(fakeInfo)
	bi, ok2 := b.(fakeInfo)
	return ok1 && ok2 && ai.e == bi.e
}

func (f *fakeFS) LinkCount(_ string, info fs.FileInfo) (uint64, error) {
	return info.(fakeInfo).e.nlink, nil
}

func (f *fakeFS) LongName(name string) (string, error) { return name, nil }

// touched reports the recorded calls on paths under prefix (case folded).
func (f *fakeFS) touched(prefix string) []string {
	var out []string
	for _, c := range f.calls {
		if hasPrefixFold(c, prefix) {
			out = append(out, c)
		}
	}
	return out
}

// fakeResolver resolves paths of goos on f. Drive letters in remoteDrives
// map to network locations; volume roots in localVolumes are local.
func fakeResolver(goos string, f *fakeFS, remoteDrives string, localVolumes ...string) *resolver {
	return &resolver{
		goos: goos,
		sep:  separatorFor(goos),
		fs:   f,
		checkLocal: func(p string) error {
			if err := CheckSyntax(goos, p); err != nil {
				return err
			}
			if goos == "windows" && strings.ContainsRune(strings.ToUpper(remoteDrives), rune(strings.ToUpper(p[:1])[0])) {
				return ErrNetworkPath
			}
			return nil
		},
		volumeLocal: func(root string) bool {
			for _, v := range localVolumes {
				if strings.EqualFold(v, root) {
					return true
				}
			}
			return false
		},
		euid: 501,
	}
}
