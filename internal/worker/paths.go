package worker

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/localpath"
)

// UserHome returns the user's home folder that the core passed in
// gpp.EnvWorkerUserHome, or "" when it is missing or not a full path.
// Drivers that have no Session, such as a classification, use it for "~".
func UserHome() string {
	if home := os.Getenv(gpp.EnvWorkerUserHome); filepath.IsAbs(home) {
		return home
	}
	return ""
}

// PathError is a local path that package localpath refused. Its text is the
// refusal's own, which is public and stable and tells the person what to do
// instead, so errors.As also finds it as a PublicError. errors.Is matches the
// refusal, and so localpath.ErrRefused.
type PathError struct{ Err error }

func (e *PathError) Error() string { return e.Err.Error() }

func (e *PathError) Unwrap() []error { return []error{PublicError(e.Err.Error()), e.Err} }

// PathRefusal returns err as a *PathError when it is a refusal of package
// localpath. Other errors, nil included, are returned unchanged.
func PathRefusal(err error) error {
	var done *PathError
	if err == nil || !errors.Is(err, localpath.ErrRefused) || errors.As(err, &done) {
		return err
	}
	return &PathError{Err: err}
}

// CheckPath checks a local path from a connection's settings without any
// file-system call: "~" is expanded with userHome, and the path must be a
// full path on this computer's own drives (localpath.CheckLocal). It returns
// the cleaned path, or a PathError.
func CheckPath(p, userHome string) (string, error) {
	p, err := localpath.ExpandHome(p, userHome)
	if err != nil {
		return "", PathRefusal(err)
	}
	// Clean only after the check: cleaning would turn "//server/share" into
	// a local path.
	if err := localpath.CheckLocal(p); err != nil {
		return "", PathRefusal(err)
	}
	return filepath.Clean(p), nil
}

// LocalPath is CheckPath followed by localpath.Resolve: every link is
// followed only after its target passed the same check. It returns the real
// path, which no link leads away from, so callers may use it in any other
// file-system call. A missing file returns its fs.ErrNotExist error.
func LocalPath(p, userHome string) (string, error) {
	p, err := CheckPath(p, userHome)
	if err != nil {
		return "", err
	}
	real, err := localpath.Resolve(p, localpath.FollowLocalLinks)
	if err != nil {
		return "", PathRefusal(err)
	}
	return real, nil
}
