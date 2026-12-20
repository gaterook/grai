//go:build !sqlserver && !oracle

package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestMySQLLogEntriesAreBoundedLines(t *testing.T) {
	// Spaces between operands follow log.Print.
	operands := []any{1, 2, "x", 3, errors.New("e"), 4, []byte("b")}
	if got, want := logLine(operands...), fmt.Sprint(operands...); got != want {
		t.Errorf("logLine wrote %q, log.Print writes %q", got, want)
	}
	// What a server sent cannot start a line of its own or reach a terminal.
	if got, want := logLine("a\nb\r", "\x1b[31m", "\xff", `c\d`, "\u2028é"), `a\nb\r\x1b[31m\xffc\\d\u2028é`; got != want {
		t.Errorf("logLine wrote %q, want %q", got, want)
	}
	long := strings.Repeat("p", 4<<20)
	var line string
	grown := allocated(func() { line = logLine("plugin '", long, "'") })
	if want := "plugin '" + long[:maxLogEntry-len("plugin '")] + logCutMark; line != want {
		t.Errorf("the line of a long operand has %d bytes and ends %q", len(line), line[max(0, len(line)-20):])
	}
	if grown > 1<<20 {
		t.Errorf("logging a 4 MiB operand allocated %d KiB", grown>>10)
	}
	// An escape is kept whole or not at all.
	if got, want := logLine("a"+strings.Repeat("\n", maxLogEntry)), "a"+strings.Repeat(`\n`, (maxLogEntry-1)/2)+logCutMark; got != want {
		t.Errorf("logLine cut an escape: %d bytes ending %q", len(got), got[max(0, len(got)-20):])
	}
	if got := logLine(strings.Repeat("p", maxLogEntry)); got != strings.Repeat("p", maxLogEntry) {
		t.Errorf("logLine cut a line of %d bytes to %d", maxLogEntry, len(got))
	}
}

func TestMySQLDriverLogsThroughTheBoundedLogger(t *testing.T) {
	// The driver logs the plugin name a server's greeting asks for when it
	// cannot use it: 1 MiB here, which reached standard error whole.
	logs := captureLog(t)
	core := inProcess(t)
	hostile(core, "mysql", loopback(t, mysqlPluginServer(longPlugin, nil)), "disable").answers(t)
	var entries []string
	for _, line := range strings.Split(logs.String(), "\n") {
		// Each line starts with the log's date and time.
		if _, entry, ok := strings.Cut(line, " [mysql] "); ok {
			entries = append(entries, entry)
		}
	}
	prefix := "could not use requested auth plugin '"
	want := prefix + longPlugin[:maxLogEntry-len(prefix)] + logCutMark
	if len(entries) != 1 || entries[0] != want {
		t.Fatalf("the driver logged %d entries: %.200q", len(entries), entries)
	}
}
