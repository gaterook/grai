package platform

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"testing"
)

const (
	testEndpoint = `\\.\pipe\grai-1a2b3c4d5e6f7a8b`
	testSelf     = "S-1-5-21-1111-2222-3333-1001"
	testOther    = "S-1-5-21-1111-2222-3333-1002"
)

// Each row exists to catch one mutation of the judge.
func TestJudgePipeServer(t *testing.T) {
	broken := errors.New("broken")
	for _, tc := range []struct {
		name    string
		self    string
		facts   pipeFacts
		foreign bool
		reason  string // UnverifiedDaemonError reason; "" with foreign false means accept
	}{
		{"PID error", testSelf, pipeFacts{PIDErr: broken, PID: 7, Owner: testSelf, User: testSelf}, false, "server process unknown"},
		{"PID 0", testSelf, pipeFacts{Owner: testSelf, User: testSelf}, false, "server process unknown"},
		{"own SID unreadable", "", pipeFacts{PID: 7, Owner: testSelf, User: testSelf}, false, "cannot read this account"},
		{"owner error", testSelf, pipeFacts{PID: 7, OwnerErr: broken, User: testSelf}, false, "pipe owner unreadable"},
		{"owner other", testSelf, pipeFacts{PID: 7, Owner: testOther, User: testSelf}, true, ""},
		{"owner self, token other", testSelf, pipeFacts{PID: 7, Owner: testSelf, User: testOther}, true, ""},
		{"owner self, token error", testSelf, pipeFacts{PID: 7, Owner: testSelf, UserErr: broken}, false, "cannot inspect the server process"},
		{"owner self, token self", testSelf, pipeFacts{PID: 7, Owner: testSelf, User: testSelf}, false, ""},
		{"owner self in lower case", testSelf, pipeFacts{PID: 7, Owner: strings.ToLower(testSelf), User: testSelf}, false, ""},
		{"owner Administrators, token self", testSelf, pipeFacts{PID: 7, Owner: administratorsSID, User: testSelf}, false, ""},
		{"owner Administrators, token other", testSelf, pipeFacts{PID: 7, Owner: administratorsSID, User: testOther}, true, ""},
		{"owner Administrators, token error", testSelf, pipeFacts{PID: 7, Owner: administratorsSID, UserErr: broken}, false, "cannot inspect the server process"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookups := 0
			err := judgePipeServer(testEndpoint, tc.self, tc.facts, func(string) string { lookups++; return "" })
			var unverified *UnverifiedDaemonError
			switch {
			case tc.foreign:
				if !errors.Is(err, ErrForeignDaemon) {
					t.Fatalf("err = %v, want ErrForeignDaemon", err)
				}
			case tc.reason != "":
				if !errors.As(err, &unverified) || unverified.Reason != tc.reason {
					t.Fatalf("err = %v, want unverified: %s", err, tc.reason)
				}
			default:
				if err != nil {
					t.Fatalf("refused its own pipe: %v", err)
				}
				if lookups != 0 {
					t.Fatalf("an accepted pipe looked up %d account names; only a refusal may", lookups)
				}
			}
		})
	}
}

// Account names appear only in refusals, and a SID stands in for a name that
// cannot be looked up.
func TestJudgePipeServerNamesOnlyRefusals(t *testing.T) {
	names := map[string]string{testOther: `CONTOSO\eve`, administratorsSID: `BUILTIN\Administrators`}
	nameOf := func(sid string) string { return names[sid] }
	for _, tc := range []struct {
		name   string
		facts  pipeFacts
		nameOf func(string) string
		want   string
	}{
		{"foreign owner", pipeFacts{PID: 7, Owner: testOther, User: testSelf}, nameOf, `owner CONTOSO\eve)`},
		{"foreign user", pipeFacts{PID: 7, Owner: administratorsSID, User: testOther}, nameOf, `owner BUILTIN\Administrators, user CONTOSO\eve)`},
		{"name unknown", pipeFacts{PID: 7, Owner: testOther, User: testSelf}, func(string) string { return "" }, "owner " + testOther + ")"},
		{"no lookup", pipeFacts{PID: 7, Owner: administratorsSID, User: testOther}, nil, "owner " + administratorsSID + ", user " + testOther + ")"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := judgePipeServer(testEndpoint, testSelf, tc.facts, tc.nameOf)
			if !errors.Is(err, ErrForeignDaemon) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want a ForeignDaemonError with %q", err, tc.want)
			}
		})
	}
}

func TestDaemonErrorMessages(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{&ForeignDaemonError{Endpoint: testEndpoint, PID: 4242, Owner: `CONTOSO\eve`},
			`GRAI refused to connect: \\.\pipe\grai-1a2b3c4d5e6f7a8b is served by another account's process (PID 4242, owner CONTOSO\eve). GRAI sent nothing to it. Ask an administrator to end that process or sign that account out, then run the command again.`},
		{&ForeignDaemonError{Endpoint: testEndpoint, PID: 4242, Owner: `BUILTIN\Administrators`, User: `CONTOSO\eve`},
			`GRAI refused to connect: \\.\pipe\grai-1a2b3c4d5e6f7a8b is served by another account's process (PID 4242, owner BUILTIN\Administrators, user CONTOSO\eve). GRAI sent nothing to it. Ask an administrator to end that process or sign that account out, then run the command again.`},
		{&UnverifiedDaemonError{Endpoint: testEndpoint, PID: 4242, Reason: "cannot inspect the server process"},
			`GRAI refused to connect: it could not confirm that \\.\pipe\grai-1a2b3c4d5e6f7a8b is served by your own GRAI (PID 4242: cannot inspect the server process). GRAI sent nothing to it. If you run GRAI as administrator, run every GRAI client the same way; otherwise end PID 4242 and try again.`},
		{&UnverifiedDaemonError{Endpoint: testEndpoint, Reason: "this account cannot open the pipe"},
			`GRAI refused to connect: it could not confirm that \\.\pipe\grai-1a2b3c4d5e6f7a8b is served by your own GRAI (this account cannot open the pipe). GRAI sent nothing to it. If you run GRAI as administrator, run every GRAI client the same way; otherwise end the process that holds that name and try again.`},
		{&PipeNameHeldError{Name: testEndpoint},
			`GRAI cannot use its connection point \\.\pipe\grai-1a2b3c4d5e6f7a8b: the pipe name is held by another process. GRAI sent nothing to it. End that process or sign out the account that runs it, then run the command again.`},
	} {
		if got := tc.err.Error(); got != tc.want {
			t.Errorf("message:\n got %s\nwant %s", got, tc.want)
		}
	}
}

// Callers treat os.ErrNotExist as "no daemon is running" and start one; the
// refusals must never look like that, also when wrapped.
func TestDaemonErrorsAreNotNotExist(t *testing.T) {
	for _, tc := range []struct {
		err      error
		sentinel error
	}{
		{&ForeignDaemonError{Endpoint: testEndpoint, PID: 1}, ErrForeignDaemon},
		{&UnverifiedDaemonError{Endpoint: testEndpoint}, ErrUnverifiedDaemon},
		{&PipeNameHeldError{Name: testEndpoint}, ErrPipeNameHeld},
	} {
		wrapped := fmt.Errorf("daemon: %w", tc.err)
		if errors.Is(wrapped, os.ErrNotExist) || errors.Is(wrapped, fs.ErrNotExist) {
			t.Errorf("%T matches os.ErrNotExist", tc.err)
		}
		if !errors.Is(wrapped, tc.sentinel) {
			t.Errorf("%T does not match its sentinel", tc.err)
		}
		for _, other := range []error{ErrForeignDaemon, ErrUnverifiedDaemon, ErrPipeNameHeld, ErrDaemonAlreadyRunning} {
			if other != tc.sentinel && errors.Is(wrapped, other) {
				t.Errorf("%T also matches %v", tc.err, other)
			}
		}
	}
}

func TestIsPipeNameCollision(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{syscall.Errno(5), true},
		{syscall.Errno(80), true},
		{syscall.Errno(183), true},
		{syscall.Errno(231), true},
		{&os.PathError{Op: "open", Path: testEndpoint, Err: syscall.Errno(183)}, true},
		{fmt.Errorf("listen: %w", &os.PathError{Op: "open", Path: testEndpoint, Err: syscall.Errno(5)}), true},
		{syscall.Errno(2), false},
		{syscall.Errno(3), false},
		{&os.PathError{Op: "open", Path: testEndpoint, Err: syscall.Errno(2)}, false},
		{errors.New("access denied"), false},
		{nil, false},
	} {
		if got := isPipeNameCollision(tc.err); got != tc.want {
			t.Errorf("isPipeNameCollision(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}
