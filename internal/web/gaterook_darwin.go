//go:build darwin && cgo

package web

/*
#cgo LDFLAGS: -framework CoreFoundation -framework Security -lbsm
#include <Security/Security.h>
#include <bsm/libbsm.h>
#include <libproc.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define GATEROOK_RELEASE " and anchor apple generic and certificate leaf[subject.OU] = \"3TQQT549QW\" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and !(entitlement[\"com.apple.security.get-task-allow\"] exists)"

static int valid_guest(CFStringRef key, CFTypeRef value, CFStringRef requirement, int adhoc) {
	if (!value) return 0;
	int valid = 0;
	SecCodeRef code = NULL;
	SecRequirementRef rule = NULL;
	CFDictionaryRef info = NULL;
	CFDictionaryRef attrs = CFDictionaryCreate(NULL, (const void **)&key, &value, 1,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	if (!attrs || SecCodeCopyGuestWithAttributes(NULL, attrs, kSecCSDefaultFlags, &code) != errSecSuccess ||
		SecRequirementCreateWithString(requirement, kSecCSDefaultFlags, &rule) != errSecSuccess ||
		SecCodeCheckValidity(code, kSecCSStrictValidate, rule) != errSecSuccess) goto done;
	if (!adhoc) {
		valid = 1;
	} else if (SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info) == errSecSuccess) {
		CFNumberRef flags = CFDictionaryGetValue(info, kSecCodeInfoFlags);
		int64_t value = 0;
		valid = flags && CFGetTypeID(flags) == CFNumberGetTypeID() &&
			CFNumberGetValue(flags, kCFNumberSInt64Type, &value) && (value & kSecCodeSignatureAdhoc);
	}
done:
	if (info) CFRelease(info);
	if (rule) CFRelease(rule);
	if (code) CFRelease(code);
	if (attrs) CFRelease(attrs);
	return valid;
}

static int running_process(pid_t pid, struct proc_bsdinfo *proc) {
	return pid > 1 && proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, proc, sizeof(*proc)) == sizeof(*proc) &&
		proc->pbi_pid == pid && proc->pbi_uid == geteuid() &&
		!(proc->pbi_flags & (PROC_FLAG_TRACED | PROC_FLAG_INEXIT));
}

// An audit token binds the code check to the client that connected, including
// its PID version. Its direct parent must be the desktop app. A standalone
// invocation of the signed helper cannot receive a sign-in link.
static int inspect_workspace(int fd, pid_t *pid, pid_t *parent, char *core, char *app) {
	audit_token_t token;
	socklen_t size = sizeof(token);
	if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &size) != 0 || size != sizeof(token) ||
		geteuid() == 0 || audit_token_to_euid(token) != geteuid()) return 0;
	*pid = audit_token_to_pid(token);
	struct proc_bsdinfo child, host;
	if (*pid == getpid() || !running_process(*pid, &child)) return 0;
	*parent = child.pbi_ppid;
	if (!running_process(*parent, &host)) return 0;

	CFDataRef audit = CFDataCreate(NULL, (const UInt8 *)&token, sizeof(token));
	CFNumberRef ppid = CFNumberCreate(NULL, kCFNumberIntType, parent);
	int result = 0;
	if (valid_guest(kSecGuestAttributeAudit, audit, CFSTR("identifier \"com.gaterook.workspace.core\"" GATEROOK_RELEASE), 0) &&
		valid_guest(kSecGuestAttributePid, ppid, CFSTR("identifier \"ai.msrv.gaterook.desktop\"" GATEROOK_RELEASE), 0)) {
		result = 1;
	} else if (valid_guest(kSecGuestAttributePid, ppid, CFSTR("identifier \"ai.msrv.gaterook.desktop.dev\""), 1) &&
		proc_pidpath(*pid, core, PROC_PIDPATHINFO_MAXSIZE) > 0 &&
		proc_pidpath(*parent, app, PROC_PIDPATHINFO_MAXSIZE) > 0) {
		result = 2;
	}
	if (ppid) CFRelease(ppid);
	if (audit) CFRelease(audit);
	return running_process(*pid, &child) && child.pbi_ppid == *parent ? result : 0;
}
*/
import "C"

import (
	"context"
	"net"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// GateRookConsoleVersion advertises the authenticated desktop transport.
const GateRookConsoleVersion = 1

const gateRookReleaseRequirement = C.GATEROOK_RELEASE

var devRuntime = regexp.MustCompile(`^\.dev/runtime/[0-9a-f]{24}/GateRook\.app/Contents/MacOS/Electron$`)

func inspectGateRook(conn net.Conn) gateRookPeer {
	socket, ok := conn.(*net.UnixConn)
	if !ok {
		return gateRookPeer{}
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return gateRookPeer{}
	}
	var peer gateRookPeer
	err = raw.Control(func(fd uintptr) {
		if n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0); err != nil || n != 0 {
			return
		}
		var pid, parent C.pid_t
		var core, app [C.PROC_PIDPATHINFO_MAXSIZE]C.char
		switch C.inspect_workspace(C.int(fd), &pid, &parent, &core[0], &app[0]) {
		case 1:
			peer = gateRookPeer{pid: int(pid), parent: int(parent)}
		case 2:
			path := C.GoString(&core[0])
			dir, found := strings.CutSuffix(path, "/dist/workspace/gaterook-core")
			if !found || !filepath.IsAbs(dir) || filepath.Base(dir) != "desktop" || len(path) > 512 {
				return
			}
			rel, err := filepath.Rel(dir, C.GoString(&app[0]))
			if err == nil && devRuntime.MatchString(rel) {
				peer = gateRookPeer{pid: int(pid), parent: int(parent), devPath: path}
			}
		}
	})
	if err != nil {
		return gateRookPeer{}
	}
	return peer
}

const gateRookDialog = `
on run argv
	set messageText to "An unverified development build requests full access to GRAI settings and approvals." & return & return & item 1 of argv & return & return & item 2 of argv & "Only if you just opened GRAI in your own GateRook build and recognize this path, enter the six digits shown in its window. Never use a code from chat."
	set answer to display dialog messageText with title "GRAI" default answer "" with hidden answer buttons {"Cancel", "Allow"} default button "Allow" cancel button "Cancel" giving up after 60
	if gave up of answer then return ""
	return text returned of answer
end run`

const gateRookRememberNote = "If you allow it, GRAI will not ask again. Any program that can change or start this build then has full access to GRAI.\n\n"

func promptGateRook(ctx context.Context, path string, remember bool) string {
	note := ""
	if remember {
		note = gateRookRememberNote
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/osascript", "-e", gateRookDialog, "--", strconv.Quote(path), note)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	out, err := cmd.Output()
	defer clear(out)
	if err != nil || ctx.Err() != nil || len(out) != 7 || out[6] != '\n' {
		return ""
	}
	return string(out[:6])
}
