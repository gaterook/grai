//go:build darwin && cgo

package disclaim

/*
#include <mach-o/dyld.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MARK "GRAI_DISCLAIMED"

extern char **environ;

// No header has these functions, but Chromium and others rely on them.
int responsibility_spawnattrs_setdisclaim(posix_spawnattr_t *, int) __attribute__((weak_import));
pid_t responsibility_get_pid_responsible_for_pid(pid_t) __attribute__((weak_import));

static int alone;

static int answers_for_itself(void) { return alone; }

// "grai daemon" starts its own program once more in the same process, whoever started it:
// an older GRAI during an update, a bridge or a person. The process keeps its number, its
// files and its session. That happens before Go starts, while there is only one thread.
// Only the mark tells that it is done: macOS names the process itself as the one that
// answers also when the app has quit, and the process still has the permissions of that
// app. The mark holds the process number, so it means nothing to any other process.
static __attribute__((constructor)) void disclaim(int count, char **words) {
	if (count < 2 || strcasecmp(words[1], "daemon") != 0) return;
	char self[16], path[4096];
	uint32_t size = sizeof(path);
	posix_spawnattr_t how;
	snprintf(self, sizeof(self), "%d", getpid());
	const char *mark = getenv(MARK);
	if (mark && strcmp(mark, self) == 0) {
		alone = responsibility_get_pid_responsible_for_pid && responsibility_get_pid_responsible_for_pid(getpid()) == getpid();
	} else if (responsibility_spawnattrs_setdisclaim && _NSGetExecutablePath(path, &size) == 0 && setenv(MARK, self, 1) == 0 &&
		posix_spawnattr_init(&how) == 0 && posix_spawnattr_setflags(&how, POSIX_SPAWN_SETEXEC) == 0 &&
		responsibility_spawnattrs_setdisclaim(&how, 1) == 0) {
		posix_spawn(NULL, path, NULL, &how, words, environ);
	}
}
*/
import "C"

import (
	"errors"
	"os"
)

// Check refuses the start of a daemon that would have the permissions of another app.
func Check() error {
	// C must leave the mark: Go looks for the path of its program right after the variables.
	_ = os.Unsetenv(C.MARK)
	if C.answers_for_itself() == 0 {
		return errors.New("macOS would give GRAI's daemon the permissions of the app that started it. Run grai daemon in Terminal. If that fails too, update GRAI")
	}
	return nil
}

// Warning is empty: a daemon of this build that cannot answer for itself does not start.
func Warning() string { return "" }
