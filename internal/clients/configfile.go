package clients

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// LinkedConfigError reports a client configuration file that is a symbolic
// link GRAI does not write through, with the entry to add by hand.
type LinkedConfigError struct {
	Path   string
	Target string
	Entry  string
}

func (e *LinkedConfigError) Error() string {
	return fmt.Sprintf("%s links to %s, which GRAI cannot write (it may be managed by another tool). Add this entry there yourself:\n%s", e.Path, e.Target, e.Entry)
}

// ownedByMe reports whether the current user owns a file; tests replace it.
var ownedByMe = ownedByCurrentUser

// configTarget follows path through symbolic links to the file a write must
// replace. info is nil when that file does not exist yet (a new file, or a
// link whose target is missing).
func configTarget(path string) (target string, info os.FileInfo, err error) {
	cur := path
	for range 40 {
		fi, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			return cur, nil, nil
		}
		if err != nil {
			return "", nil, err
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			return cur, fi, nil
		}
		link, err := os.Readlink(cur)
		if err != nil {
			return "", nil, err
		}
		if !filepath.IsAbs(link) {
			link = filepath.Join(filepath.Dir(cur), link)
		}
		cur = link
	}
	return "", nil, fmt.Errorf("clients: %s: too many symbolic links", path)
}

// readConfigFile reads a client configuration through symbolic links. A
// missing file, or a link to a missing file, reads as os.ErrNotExist. A link
// to something other than a regular file is a LinkedConfigError carrying
// entry.
func readConfigFile(path, entry string) ([]byte, error) {
	target, info, err := configTarget(path)
	if err != nil {
		return nil, err
	}
	if info == nil {
		return nil, os.ErrNotExist
	}
	if !info.Mode().IsRegular() {
		if target != path {
			return nil, &LinkedConfigError{Path: path, Target: target, Entry: entry}
		}
		return nil, fmt.Errorf("clients: %s is not a regular file; GRAI left it unchanged", path)
	}
	return os.ReadFile(target)
}

// writeConfigFile replaces a client configuration atomically. A symbolic
// link at path stays a link (dotfile managers keep these files elsewhere):
// the new file is written next to the link's final target and renamed over
// it. When that target is not a regular file, belongs to another user, or
// sits in a directory GRAI cannot write, nothing changes and the error
// carries entry for the person to add. The target keeps its permission
// bits; a new file gets 0600.
func writeConfigFile(path string, data []byte, entry string) error {
	target, info, err := configTarget(path)
	if err != nil {
		return err
	}
	linked := target != path
	refuse := func(err error) error {
		if linked {
			return &LinkedConfigError{Path: path, Target: target, Entry: entry}
		}
		return err
	}
	perm := os.FileMode(0o600)
	if info != nil {
		if !info.Mode().IsRegular() {
			return refuse(fmt.Errorf("clients: %s is not a regular file; GRAI left it unchanged", path))
		}
		if linked && !ownedByMe(info) {
			return refuse(nil)
		}
		perm = info.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(target), ".grai-cfg-*")
	if err != nil {
		return refuse(err)
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(perm); err != nil {
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return refuse(err)
	}
	ok = true
	return nil
}
