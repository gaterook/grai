// Package localpath decides whether a path that came from a configuration, a
// draft, a tool call, the command line or GRAI's page may be opened. Such a
// path must name a file on this computer's own drives, in a plain form, and
// must not lead into a folder that holds credentials.
//
// Callers check in this order, before any other file-system call on the path:
// ExpandHome, CheckLocal, filepath.Clean, then Resolve. Resolve checks every
// link target with the same rules before it follows the link.
package localpath

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
)

// ErrRefused is matched by every refusal of this package.
var ErrRefused = errors.New("path refused")

type refusal struct{ text string }

func (e *refusal) Error() string { return e.text }
func (e *refusal) Unwrap() error { return ErrRefused }

var (
	// ErrNetworkPath refuses network shares, device paths and mapped network
	// drives (E1).
	ErrNetworkPath error = &refusal{"GRAI opens only files on this computer's own drives, not network shares, device paths or mapped network drives. Copy the file to a folder on this computer and choose it there."}
	// ErrPathForm refuses relative and malformed paths, device names, streams
	// and wildcards (E2).
	ErrPathForm error = &refusal{`Use a full path to a file on this computer, such as /Users/me/data/app.db, ~/data/app.db or C:\data\app.db, without device names, streams or wildcards.`}
	// ErrLink is matched by every LinkError (E5).
	ErrLink error = &refusal{"GRAI does not follow this link. Choose the file itself."}
	// ErrHardLink refuses a file that has more than one name: another name
	// may lie in a folder that holds credentials.
	ErrHardLink error = &refusal{"GRAI does not open a file that has more than one name (a hard link), because another name may be in a folder that holds credentials. Copy the file and choose the copy."}
)

// LinkError refuses a link (E5). Real names the file that the whole path
// leads to, when it could be found, so that choosing it is one paste.
type LinkError struct {
	Link string
	Real string
}

func (e *LinkError) Error() string {
	what := e.Link
	if e.Real != "" && e.Real != e.Link {
		what = e.Link + ", which leads to " + e.Real
	}
	return fmt.Sprintf("GRAI does not follow this link (%s). Choose the file itself.", what)
}

// Is makes errors.Is match ErrLink and ErrRefused.
func (e *LinkError) Is(target error) bool { return target == ErrLink || target == ErrRefused }

// maxPathBytes is the longest path accepted.
const maxPathBytes = 4096

// ExpandHome expands "~" and "~/..." (also "~\..." on Windows) with home.
// "~user" forms are refused. Other paths are returned unchanged.
func ExpandHome(p, home string) (string, error) { return expandHome(runtime.GOOS, p, home) }

func expandHome(goos, p, home string) (string, error) {
	if !strings.HasPrefix(p, "~") {
		return p, nil
	}
	rest := p[1:]
	if rest != "" && rest[0] != '/' && (goos != "windows" || rest[0] != '\\') {
		return "", ErrPathForm
	}
	if CheckSyntax(goos, home) != nil {
		return "", ErrPathForm
	}
	if rest == "" {
		return home, nil
	}
	sep, cut := "/", "/"
	if goos == "windows" {
		sep, cut = `\`, `/\`
	}
	return strings.TrimRight(home, cut) + sep + rest[1:], nil
}

// CheckSyntax applies the path rules of goos to p without any file-system or
// operating-system call. It refuses empty, overlong and control-character
// paths everywhere. On Windows it refuses UNC, device and NT object paths
// (ErrNetworkPath), and anything but a full drive path without streams,
// wildcards, trailing dots or spaces, or device names (ErrPathForm). On other
// systems the path must start with exactly one "/".
func CheckSyntax(goos, p string) error {
	if p == "" || len(p) > maxPathBytes {
		return ErrPathForm
	}
	for i := 0; i < len(p); i++ {
		if c := p[i]; c < 0x20 || c == 0x7f {
			return ErrPathForm
		}
	}
	if goos == "windows" {
		return checkWindowsSyntax(p)
	}
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return ErrPathForm
	}
	return nil
}

// CheckLocal applies CheckSyntax for this system and, on Windows, refuses
// drive letters that map to network locations.
func CheckLocal(p string) error {
	if err := CheckSyntax(runtime.GOOS, p); err != nil {
		return err
	}
	return checkDrive(p)
}

func checkWindowsSyntax(p string) error {
	p = strings.ReplaceAll(p, "/", `\`)
	if strings.HasPrefix(p, `\\`) {
		return ErrNetworkPath
	}
	if len(p) >= 4 && strings.EqualFold(p[:4], `\??\`) {
		return ErrNetworkPath
	}
	if !hasDrivePrefix(p) {
		return ErrPathForm
	}
	if strings.Contains(p[2:], ":") {
		return ErrPathForm
	}
	return checkWindowsComponents(p[3:])
}

// checkWindowsComponents checks the components of a path after its volume.
func checkWindowsComponents(rest string) error {
	if strings.Contains(rest, ":") {
		return ErrPathForm
	}
	for _, c := range strings.Split(strings.ReplaceAll(rest, "/", `\`), `\`) {
		if err := checkWindowsComponent(c); err != nil {
			return err
		}
	}
	return nil
}

func checkWindowsComponent(c string) error {
	if c == "" || c == "." || c == ".." {
		return nil
	}
	if strings.ContainsAny(c, `<>"|?*`) {
		return ErrPathForm
	}
	if last := c[len(c)-1]; last == '.' || last == ' ' {
		return ErrPathForm
	}
	stem := c
	if i := strings.IndexByte(stem, '.'); i >= 0 {
		stem = stem[:i]
	}
	if isReservedDeviceName(strings.TrimRight(stem, " ")) {
		return ErrPathForm
	}
	return nil
}

func isReservedDeviceName(s string) bool {
	u := strings.ToUpper(s)
	switch u {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	if strings.HasPrefix(u, "COM") || strings.HasPrefix(u, "LPT") {
		switch rest := u[3:]; rest {
		case "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³":
			return true
		}
	}
	return false
}

func hasDrivePrefix(p string) bool {
	return len(p) >= 3 && isASCIILetter(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

func isASCIILetter(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
