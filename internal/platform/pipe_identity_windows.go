//go:build windows

package platform

import (
	"errors"
	"net"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// Seams for tests. Production code never changes them.
var (
	dialPipe         = winio.DialPipe
	listenPipe       = winio.ListenPipe
	gatherPipeFacts  = pipeServerFacts
	testHookPipeFact func(pipeFacts)
	// accountNameOf names a SID for a refusal's message.
	accountNameOf = sidAccountName
	// listenRetryFor bounds how long ListenDaemon waits for a pipe name that
	// another process holds, such as a daemon that is still stopping.
	listenRetryFor = 5 * time.Second
)

// selfSID is this process's user SID in string form ("" when unreadable).
var selfSID = sync.OnceValue(func() string {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return ""
	}
	return user.User.Sid.String()
})

// pipeServerFacts reads who serves the pipe that conn is connected to: the
// server's PID, the pipe's owner and the server process's user.
func pipeServerFacts(conn net.Conn) pipeFacts {
	var f pipeFacts
	fd, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		f.PIDErr = errors.New("not a named pipe connection")
		return f
	}
	h := windows.Handle(fd.Fd())
	if err := windows.GetNamedPipeServerProcessId(h, &f.PID); err != nil {
		f.PIDErr = err
		f.PID = 0
	}
	if owner, err := pipeOwner(h); err != nil {
		f.OwnerErr = err
	} else {
		f.Owner = owner.String()
	}
	if f.PID != 0 {
		if user, err := processUser(f.PID); err != nil {
			f.UserErr = err
		} else {
			f.User = user.String()
		}
	}
	return f
}

// pipeOwner reads the owner of the pipe behind h. A connected client handle
// has GENERIC_READ, which includes READ_CONTROL.
func pipeOwner(h windows.Handle) (*windows.SID, error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		sd, err = windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	}
	if err != nil {
		return nil, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return nil, err
	}
	if owner == nil {
		return nil, errors.New("the pipe has no owner")
	}
	return owner, nil
}

// processUser returns the user SID of process pid's token.
func processUser(pid uint32) (*windows.SID, error) {
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(p)
	var token windows.Token
	if err := windows.OpenProcessToken(p, windows.TOKEN_QUERY, &token); err != nil {
		return nil, err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, err
	}
	return user.User.Sid, nil
}

// sidAccountName returns DOMAIN\account for a SID in string form, or "" when
// it cannot be looked up.
func sidAccountName(sid string) string {
	s, err := windows.StringToSid(sid)
	if err != nil {
		return ""
	}
	return accountName(s)
}

// accountName returns DOMAIN\account for sid, or "" when it cannot be looked up.
func accountName(sid *windows.SID) string {
	account, domain, _, err := sid.LookupAccount("")
	if err != nil || account == "" {
		return ""
	}
	if domain == "" {
		return account
	}
	return domain + `\` + account
}
