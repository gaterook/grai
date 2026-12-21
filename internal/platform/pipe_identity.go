package platform

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"syscall"
)

var (
	// ErrForeignDaemon is matched by ForeignDaemonError: the daemon endpoint is
	// served by another account's process.
	ErrForeignDaemon = errors.New("platform: the daemon endpoint is served by another account")
	// ErrUnverifiedDaemon is matched by UnverifiedDaemonError: GRAI could not
	// confirm that its own account serves the daemon endpoint.
	ErrUnverifiedDaemon = errors.New("platform: the daemon endpoint could not be verified")
	// ErrPipeNameHeld is matched by PipeNameHeldError.
	ErrPipeNameHeld = errors.New("platform: the daemon pipe name is held by another process")
	// ErrPipeBusy is wrapped by a Windows DialDaemon error when every instance
	// of the pipe stayed busy for the whole timeout. While the engine lock is
	// free that means another process holds the name (PipeNameHeldError).
	ErrPipeBusy = errors.New("platform: every instance of the daemon pipe is busy")
)

// administratorsSID is BUILTIN\Administrators, the default owner of objects
// that an elevated member of Administrators creates.
const administratorsSID = "S-1-5-32-544"

// ForeignDaemonError reports that the daemon endpoint is served by another
// account's process. GRAI sent nothing to it. It never matches os.ErrNotExist,
// so no caller mistakes it for a daemon that is not running.
type ForeignDaemonError struct {
	Endpoint string
	PID      int
	Owner    string // the endpoint's owner, as an account name or SID
	User     string // the serving process's account, when it differs from Owner
}

func (e *ForeignDaemonError) Error() string {
	var who []string
	if e.PID > 0 {
		who = append(who, "PID "+strconv.Itoa(e.PID))
	}
	if e.Owner != "" {
		who = append(who, "owner "+e.Owner)
	}
	if e.User != "" && e.User != e.Owner {
		who = append(who, "user "+e.User)
	}
	detail := ""
	if len(who) > 0 {
		detail = " (" + strings.Join(who, ", ") + ")"
	}
	return fmt.Sprintf("GRAI refused to connect: %s is served by another account's process%s. GRAI sent nothing to it. "+
		"Ask an administrator to end that process or sign that account out, then run the command again.", e.Endpoint, detail)
}

// Is makes errors.Is(err, ErrForeignDaemon) true.
func (e *ForeignDaemonError) Is(target error) bool { return target == ErrForeignDaemon }

// UnverifiedDaemonError reports that GRAI could not confirm that its own
// account serves the daemon endpoint. GRAI sent nothing to it.
type UnverifiedDaemonError struct {
	Endpoint string
	PID      int
	Reason   string
}

func (e *UnverifiedDaemonError) Error() string {
	if e.PID > 0 {
		return fmt.Sprintf("GRAI refused to connect: it could not confirm that %s is served by your own GRAI (PID %d: %s). "+
			"GRAI sent nothing to it. If you run GRAI as administrator, run every GRAI client the same way; otherwise end PID %d and try again.",
			e.Endpoint, e.PID, e.Reason, e.PID)
	}
	return fmt.Sprintf("GRAI refused to connect: it could not confirm that %s is served by your own GRAI (%s). "+
		"GRAI sent nothing to it. If you run GRAI as administrator, run every GRAI client the same way; otherwise end the process that holds that name and try again.",
		e.Endpoint, e.Reason)
}

// Is makes errors.Is(err, ErrUnverifiedDaemon) true.
func (e *UnverifiedDaemonError) Is(target error) bool { return target == ErrUnverifiedDaemon }

// PipeNameHeldError reports that another process holds the daemon's pipe name,
// so GRAI cannot listen on it or reach its own daemon through it.
type PipeNameHeldError struct {
	Name string
}

func (e *PipeNameHeldError) Error() string {
	return fmt.Sprintf("GRAI cannot use its connection point %s: the pipe name is held by another process. "+
		"GRAI sent nothing to it. End that process or sign out the account that runs it, then run the command again.", e.Name)
}

// Is makes errors.Is(err, ErrPipeNameHeld) true.
func (e *PipeNameHeldError) Is(target error) bool { return target == ErrPipeNameHeld }

// pipeFacts is what Windows reports about the server of a connected pipe.
// SIDs are in string form.
type pipeFacts struct {
	PID      uint32
	PIDErr   error
	Owner    string
	OwnerErr error
	User     string
	UserErr  error
}

// judgePipeServer decides whether a connected pipe is served by this account.
// The owner check is decisive about who created the pipe and survives PID
// reuse; the token check also refuses a pipe that Administrators own but
// another account serves. self is this process's user SID. nameOf turns a SID
// into an account name for a refusal's message ("" falls back to the SID). It
// runs only to refuse: on a domain computer a lookup can wait for a domain
// controller, and an accepted dial must not pay for that.
func judgePipeServer(endpoint, self string, f pipeFacts, nameOf func(sid string) string) error {
	name := func(sid string) string {
		if nameOf == nil {
			return sid
		}
		return nameOrSID(nameOf(sid), sid)
	}
	if f.PIDErr != nil || f.PID == 0 {
		return &UnverifiedDaemonError{Endpoint: endpoint, Reason: "server process unknown"}
	}
	pid := int(f.PID)
	if self == "" {
		return &UnverifiedDaemonError{Endpoint: endpoint, PID: pid, Reason: "cannot read this account"}
	}
	if f.OwnerErr != nil || f.Owner == "" {
		return &UnverifiedDaemonError{Endpoint: endpoint, PID: pid, Reason: "pipe owner unreadable"}
	}
	if !sameSID(f.Owner, self) && !sameSID(f.Owner, administratorsSID) {
		return &ForeignDaemonError{Endpoint: endpoint, PID: pid, Owner: name(f.Owner)}
	}
	if f.UserErr != nil || f.User == "" {
		return &UnverifiedDaemonError{Endpoint: endpoint, PID: pid, Reason: "cannot inspect the server process"}
	}
	if !sameSID(f.User, self) {
		return &ForeignDaemonError{Endpoint: endpoint, PID: pid, Owner: name(f.Owner), User: name(f.User)}
	}
	return nil
}

// sameSID compares SID strings; Windows writes them as S-1-..., in upper case,
// but the comparison does not depend on that.
func sameSID(a, b string) bool { return a != "" && strings.EqualFold(a, b) }

func nameOrSID(name, sid string) string {
	if name != "" {
		return name
	}
	return sid
}

// isPipeNameCollision reports whether a listen error means the pipe name
// already exists: ERROR_ACCESS_DENIED (another owner's pipe),
// ERROR_FILE_EXISTS, ERROR_ALREADY_EXISTS or ERROR_PIPE_BUSY. The numbers are
// Windows error codes; the function is portable so that it is tested on every
// system.
func isPipeNameCollision(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	switch errno {
	case 5, 80, 183, 231:
		return true
	}
	return false
}
