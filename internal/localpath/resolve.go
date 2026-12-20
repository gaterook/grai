package localpath

import (
	"errors"
	"io/fs"
	"os"
	"runtime"
	"strings"
)

// LinkRule says what Resolve does with links.
type LinkRule int

const (
	// FollowLocalLinks follows every link whose target passes CheckLocal.
	FollowLocalLinks LinkRule = iota
	// RefuseLinks refuses links (ErrLink) except those this user cannot have
	// made: on Unix-like systems, links owned by root in a root-owned folder
	// that others cannot write to (or that has the sticky bit), unless GRAI
	// itself runs as root; and Windows junctions, which Git and archive tools
	// never create. Their targets are checked like any other.
	RefuseLinks
)

// maxLinks bounds the links followed while resolving one path.
const maxLinks = 40

// Resolve checks p with CheckLocal and returns its real path, walking from the
// volume root one component at a time. Every link target is checked before it
// is followed, so a link to a network location is refused without contacting
// it. More than 40 links return a LinkError. A missing component returns its
// fs.ErrNotExist error; callers decide whether a missing path is acceptable.
func Resolve(p string, rule LinkRule) (string, error) {
	real, _, err := newResolver(fsys).resolve(p, rule, false)
	return real, err
}

type resolver struct {
	goos        string
	sep         string
	fs          fileSystem
	checkLocal  func(string) error
	volumeLocal func(root string) bool
	euid        int
}

func newResolver(f fileSystem) *resolver {
	return &resolver{
		goos:        runtime.GOOS,
		sep:         separatorFor(runtime.GOOS),
		fs:          f,
		checkLocal:  CheckLocal,
		volumeLocal: volumeIsLocal,
		euid:        os.Geteuid(),
	}
}

func separatorFor(goos string) string {
	if goos == "windows" {
		return `\`
	}
	return "/"
}

type linkKind int

const (
	notLink linkKind = iota
	symlinkKind
	junctionKind
)

// resolve returns the real path of p. With allowMissing, a missing component
// ends the walk: the rest of p is joined to the real path of the part that
// exists, and missing is true.
func (r *resolver) resolve(p string, rule LinkRule, allowMissing bool) (real string, missing bool, err error) {
	if err := r.checkLocal(p); err != nil {
		return "", false, err
	}
	vol, parts := r.split(p)
	cur := vol
	links := 0
	for len(parts) > 0 {
		c := parts[0]
		parts = parts[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			cur = r.parent(cur, vol)
			continue
		}
		next := r.join(cur, c)
		info, err := r.fs.Lstat(next)
		if err != nil {
			if allowMissing && errors.Is(err, fs.ErrNotExist) {
				return r.appendParts(next, vol, parts), true, nil
			}
			return "", false, err
		}
		kind, target, err := r.linkOf(next, info)
		if err != nil {
			return "", false, err
		}
		if kind == notLink {
			cur = next
			continue
		}
		links++
		if links > maxLinks {
			return "", false, &LinkError{Link: next}
		}
		if rule == RefuseLinks && !r.mayFollow(kind, info, cur) {
			return "", false, r.refuseLink(p, next)
		}
		tvol, tparts, err := r.target(cur, vol, target)
		if err != nil {
			return "", false, err
		}
		if tvol != "" {
			cur, vol = tvol, tvol
		}
		parts = append(tparts, parts...)
	}
	return cur, false, nil
}

// linkOf reports whether path is a link and reads its target. On Windows a
// junction shows as ModeIrregular without ModeDir; when its target cannot be
// read but the entry has the directory attribute, it is a name-surrogate
// reparse point that cannot be checked, and it is refused. Other reparse
// points (cloud placeholders, compressed files) are ordinary components.
func (r *resolver) linkOf(path string, info fs.FileInfo) (linkKind, string, error) {
	m := info.Mode()
	if m&fs.ModeSymlink != 0 {
		t, err := r.fs.Readlink(path)
		if err != nil {
			return notLink, "", err
		}
		return symlinkKind, t, nil
	}
	if r.goos == "windows" && m&fs.ModeIrregular != 0 && !m.IsDir() {
		if t, err := r.fs.Readlink(path); err == nil {
			return junctionKind, t, nil
		}
		if directoryAttribute(info) {
			return notLink, "", &LinkError{Link: path}
		}
	}
	return notLink, "", nil
}

// mayFollow applies the RefuseLinks exceptions to a link inside dir.
func (r *resolver) mayFollow(kind linkKind, info fs.FileInfo, dir string) bool {
	if kind == junctionKind {
		return true
	}
	if r.goos == "windows" || r.euid == 0 {
		return false
	}
	if uid, ok := ownerOf(info); !ok || uid != 0 {
		return false
	}
	d, err := r.fs.Lstat(dir)
	if err != nil {
		return false
	}
	if uid, ok := ownerOf(d); !ok || uid != 0 {
		return false
	}
	return d.Mode().Perm()&0o022 == 0 || d.Mode()&fs.ModeSticky != 0
}

// refuseLink builds the E5 refusal, naming where the whole path leads when
// that can be found with the links followed.
func (r *resolver) refuseLink(p, link string) error {
	e := &LinkError{Link: link}
	if real, _, err := r.resolve(p, FollowLocalLinks, true); err == nil {
		e.Real = real
	}
	return e
}

// target checks a link target before it is followed and returns where the
// walk continues: the new volume root for an absolute target ("" for one
// relative to the link's folder) and the components to walk.
func (r *resolver) target(cur, vol, t string) (string, []string, error) {
	if t == "" {
		return "", nil, ErrPathForm
	}
	if r.goos == "windows" {
		t = strings.ReplaceAll(t, "/", `\`)
		if root, rest, ok := volumeGUIDRoot(t); ok {
			if !r.volumeLocal(root) {
				return "", nil, ErrNetworkPath
			}
			if err := checkWindowsComponents(rest); err != nil {
				return "", nil, err
			}
			return root, splitParts(rest, `\`), nil
		}
		switch {
		case strings.HasPrefix(t, `\\`), hasPrefixFold(t, `\??\`), hasDrivePrefix(t):
			if err := r.checkLocal(t); err != nil {
				return "", nil, err
			}
			v, parts := r.split(t)
			return v, parts, nil
		case strings.HasPrefix(t, `\`):
			// Rooted on the volume of the link.
			parts := splitParts(t[1:], `\`)
			if err := r.checkPath(r.appendParts(vol, vol, parts)); err != nil {
				return "", nil, err
			}
			return vol, parts, nil
		}
	} else if strings.HasPrefix(t, "/") {
		if err := r.checkLocal(t); err != nil {
			return "", nil, err
		}
		v, parts := r.split(t)
		return v, parts, nil
	}
	parts := splitParts(t, r.sep)
	if err := r.checkPath(r.appendParts(cur, vol, parts)); err != nil {
		return "", nil, err
	}
	return "", parts, nil
}

// checkPath checks a path the walk reached, including paths on volumes that
// have no drive letter.
func (r *resolver) checkPath(p string) error {
	if r.goos == "windows" {
		if root, rest, ok := volumeGUIDRoot(p); ok {
			if !r.volumeLocal(root) {
				return ErrNetworkPath
			}
			return checkWindowsComponents(rest)
		}
	}
	return r.checkLocal(p)
}

// split returns the volume root of a checked absolute path and its components.
func (r *resolver) split(p string) (string, []string) {
	if r.goos == "windows" {
		p = strings.ReplaceAll(p, "/", `\`)
		if root, rest, ok := volumeGUIDRoot(p); ok {
			return root, splitParts(rest, `\`)
		}
		return p[:3], splitParts(p[3:], `\`)
	}
	return "/", splitParts(p[1:], "/")
}

func splitParts(s, sep string) []string {
	if sep == `\` {
		s = strings.ReplaceAll(s, "/", `\`)
	}
	if s == "" {
		return nil
	}
	return strings.Split(s, sep)
}

func (r *resolver) join(dir, name string) string {
	if strings.HasSuffix(dir, r.sep) {
		return dir + name
	}
	return dir + r.sep + name
}

// parent returns the folder that holds cur, never going above vol.
func (r *resolver) parent(cur, vol string) string {
	if len(cur) <= len(vol) {
		return vol
	}
	i := strings.LastIndex(cur, r.sep)
	if i < len(vol) {
		return vol
	}
	return cur[:i]
}

// appendParts joins parts to base lexically, without file-system calls.
func (r *resolver) appendParts(base, vol string, parts []string) string {
	cur := base
	for _, c := range parts {
		switch c {
		case "", ".":
		case "..":
			cur = r.parent(cur, vol)
		default:
			cur = r.join(cur, c)
		}
	}
	return cur
}

// cleanFor cleans a path of goos lexically. Paths without a volume root are
// returned unchanged.
func cleanFor(goos, p string) string {
	r := &resolver{goos: goos, sep: separatorFor(goos)}
	if goos == "windows" {
		p = strings.ReplaceAll(p, "/", `\`)
		if _, _, ok := volumeGUIDRoot(p); !ok && !hasDrivePrefix(p) {
			return p
		}
	} else if !strings.HasPrefix(p, "/") {
		return p
	}
	vol, parts := r.split(p)
	return r.appendParts(vol, vol, parts)
}

// within reports whether path is dir or lies inside it, comparing whole
// components of the cleaned paths. Case is folded on darwin and windows,
// whose file systems ignore it by default.
func within(goos, path, dir string) bool {
	if path == "" || dir == "" {
		return false
	}
	path, dir = cleanFor(goos, path), cleanFor(goos, dir)
	if goos == "darwin" || goos == "windows" {
		path, dir = strings.ToLower(path), strings.ToLower(dir)
	}
	if path == dir {
		return true
	}
	sep := separatorFor(goos)
	if !strings.HasSuffix(dir, sep) {
		dir += sep
	}
	return strings.HasPrefix(path, dir)
}
