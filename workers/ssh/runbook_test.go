package ssh

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	crypto "golang.org/x/crypto/ssh"
)

// shellWords splits a command line into words the way a login shell of this
// dialect reads it: "sh"; "fish", where a backslash inside single quotes
// escapes a quote or a backslash; or "pwsh", where two quotes inside single
// quotes stand for one and a backslash is an ordinary character. Separators
// (; & |) outside quotes become words of their own. ok is false when a quote
// is left open.
func shellWords(s, dialect string) (words []string, ok bool) {
	var word strings.Builder
	in, started := false, false
	end := func() {
		if started {
			words = append(words, word.String())
			word.Reset()
			started = false
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case in && dialect == "fish" && c == '\\' && i+1 < len(s) && (s[i+1] == '\'' || s[i+1] == '\\'):
			i++
			word.WriteByte(s[i])
		case in && dialect == "pwsh" && c == '\'' && i+1 < len(s) && s[i+1] == '\'':
			i++
			word.WriteByte(c)
		case in && c == '\'':
			in = false
		case in:
			word.WriteByte(c)
		case c == '\'':
			in, started = true, true
		case c == '\\' && dialect != "pwsh" && i+1 < len(s):
			i++
			word.WriteByte(s[i])
			started = true
		case c == ' ' || c == '\t':
			end()
		case c == ';' || c == '&' || c == '|':
			end()
			words = append(words, string(c))
		default:
			word.WriteByte(c)
			started = true
		}
	}
	if in {
		return nil, false
	}
	end()
	return words, true
}

// probed reports whether command is the login shell check, and gives the
// value it asks the shell to print.
func probed(command string) (string, bool) {
	words, ok := shellWords(command, "sh")
	if !ok || len(words) != 3 || words[0] != "printf" || words[1] != `%s\n` {
		return "", false
	}
	return words[2], true
}

// loginShell answers a command line the way a login shell of this kind reads
// it: printf '%s\n' prints its argument, anything else prints its words.
// injected is set when a separator splits the line into commands.
func loginShell(kind string, injected *atomic.Bool) func(string, crypto.Channel) uint32 {
	dialect := "sh"
	if kind == "fish" || kind == "pwsh" {
		dialect = kind
	}
	return func(command string, ch crypto.Channel) uint32 {
		switch {
		case kind == "cmd":
			fmt.Fprintf(ch.Stderr(), "'%s' is not recognized as an internal or external command,\r\n", strings.Fields(command)[0])
			return 1
		case kind == "csh" && strings.Contains(command, "!"):
			// csh expands history marks even inside single quotes.
			fmt.Fprintln(ch.Stderr(), "Event not found.")
			return 1
		}
		words, ok := shellWords(command, dialect)
		if !ok {
			fmt.Fprintln(ch.Stderr(), kind+": unbalanced quotes")
			return 127
		}
		if slices.ContainsFunc(words, func(w string) bool { return w == ";" || w == "&" || w == "|" }) {
			injected.Store(true)
		}
		answer := string(raw(words))
		if len(words) == 3 && words[0] == "printf" && words[1] == `%s\n` {
			answer = words[2] + "\n"
			if kind == "posix with CRLF" {
				answer = words[2] + "\r\n"
			}
		}
		switch kind {
		case "posix with a banner":
			answer = "Welcome to the host\n" + answer
		case "posix with a footer":
			answer += "\nSession recorded\n"
		}
		io.WriteString(ch, answer)
		return 0
	}
}

// commands records the command lines a test server is given.
type commands struct {
	mu   sync.Mutex
	seen []string
}

func (c *commands) add(command string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen = append(c.seen, command)
}
func (c *commands) since(n int) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.seen[n:])
}
func (c *commands) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seen)
}

// runbooks returns an ssh driver with two read-only runbooks on the fixture's
// connection: grep-log passes two strings, tail-log an int, an enum and an
// optional string that the tests leave out.
func runbooks(t *testing.T, f *fixture) worker.Driver {
	t.Helper()
	f.conn.Type = "ssh"
	f.conn.Name = "test"
	text := []obj{{"name": "pattern", "type": "string", "required": true, "maxLength": 100, "pattern": ".+"}, {"name": "file", "type": "string", "required": true, "maxLength": 100, "pattern": ".+"}}
	typed := []obj{{"name": "lines", "type": "int", "required": true, "min": 1, "max": 500}, {"name": "file", "type": "enum", "required": true, "values": []string{"/var/log/syslog"}}, {"name": "more", "type": "string", "maxLength": 100, "pattern": "[a-z/.]+"}}
	books := []gpp.EndpointContribution{
		{ConnectionID: f.conn.ID, TemplateID: "grep", Version: 1, Value: raw(obj{"name": "grep-log", "command": "grep -e {pattern} -- {file}", "readOnly": true, "params": text})},
		{ConnectionID: f.conn.ID, TemplateID: "tail", Version: 1, Value: raw(obj{"name": "tail-log", "command": "tail -n {lines} -- {file} {more}", "readOnly": true, "params": typed})},
	}
	defs := []gpp.ToolDefinition{{Name: runTool, InputSchema: raw(obj{"properties": obj{"runbook": obj{}}})}}
	d := Drivers()["ssh"]
	if _, e := d.EndpointTools(gpp.ToolsParams{Endpoint: gpp.EndpointView{Connections: []gpp.ConnectionConfig{f.conn}, Contributions: books}}, defs); e != nil {
		t.Fatal(e)
	}
	return d
}

var grepCall = obj{"runbook": "grep-log", "params": obj{"pattern": "x", "file": "/var/log/syslog"}}

func TestAnswered(t *testing.T) {
	for out, want := range map[string]bool{
		probeValue + "\n":                       true,
		probeValue:                              true,
		probeValue + "\r\n":                     true,
		"Welcome to the host\n" + probeValue:    true,
		probeValue + "\nSession recorded\n":     true,
		"":                                      false,
		"x" + probeValue + "\n":                 false,
		probeValue + "x\n":                      false,
		probeValue + " \n":                      false,
		"\r" + probeValue + "\n":                false,
		`a\b'c^d!e` + "\n":                      false, // fish
		strings.ReplaceAll(probeValue, "!", ""): false,
	} {
		if answered(out) != want {
			t.Errorf("answered(%q) = %v", out, !want)
		}
	}
}

// The check must come back unchanged from every POSIX shell on this machine
// and never from a shell that reads single quotes another way.
func TestPOSIXProbeMatchesRealShells(t *testing.T) {
	found := 0
	for _, name := range []string{"sh", "bash", "dash", "zsh", "ksh", "mksh", "yash", "busybox"} {
		path, e := exec.LookPath(name)
		if e != nil {
			continue
		}
		args := []string{"-c", posixProbe}
		if name == "busybox" {
			args = append([]string{"sh"}, args...)
		}
		out, e := exec.Command(path, args...).Output()
		if e != nil || string(out) != probeValue+"\n" || !answered(string(out)) {
			t.Errorf("%s printed %q: %v", name, out, e)
		}
		found++
	}
	for _, name := range []string{"fish", "csh", "tcsh", "rc", "pwsh"} {
		path, e := exec.LookPath(name)
		if e != nil {
			continue
		}
		if out, _ := exec.Command(path, "-c", posixProbe).Output(); answered(string(out)) {
			t.Errorf("%s passed the POSIX check with %q", name, out)
		}
		found++
	}
	if found == 0 {
		t.Skip("no shell on this machine")
	}
}

func TestRunbookTextNeedsAPOSIXLoginShell(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	for _, kind := range []string{"posix", "posix with a banner", "posix with a footer", "posix with CRLF", "fish", "pwsh", "csh", "cmd"} {
		for _, deadline := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, remote deadline %v", kind, deadline), func(t *testing.T) {
				var seen commands
				var injected atomic.Bool
				answer := loginShell(kind, &injected)
				f := server(t, func(command string, ch crypto.Channel) uint32 {
					seen.add(command)
					return answer(command, ch)
				})
				if deadline {
					f.cfg["advanced"] = obj{"remoteDeadline": true}
					f.conn.Config = raw(f.cfg)
				}
				d := runbooks(t, f)
				// The line as it goes out: with a remote deadline, the
				// whole line becomes one word of sh -c. The check never is.
				wire := func(line string) string {
					if deadline {
						return "timeout -k 5 300 sh -c " + quote(line)
					}
					return line
				}
				execute := func(tool string, args obj) (obj, []string, error) {
					t.Helper()
					before := seen.count()
					p := gpp.ExecuteParams{Connection: f.conn, Tool: tool, Arguments: raw(args)}
					call := gpp.ToolCall{Tool: tool, Arguments: p.Arguments}
					if d.Classify(gpp.ClassifyParams{Connection: f.conn, Call: call}).Kind == gpp.ClassificationMutation {
						prep, e := d.Prepare(ctx, f.session, gpp.PrepareParams{Connection: f.conn, Call: call})
						if e != nil || prep.Outcome != gpp.PreparedApproval {
							t.Fatal("prepare", e)
						}
						p.Approved, p.ApprovalID, p.ApprovedPayload = true, "approved", prep.Preview.Payload
					}
					v, e := d.Execute(ctx, f.session, p)
					var out obj
					if e == nil {
						decode(v.StructuredContent, &out)
					}
					return out, seen.since(before), e
				}
				// Values that stay one word each for sh but carry commands for
				// fish (a trailing backslash) and for PowerShell (a quote).
				for _, c := range []struct{ pattern, file, line string }{
					{`x\`, `; id; echo \`, `grep -e 'x\' -- '; id; echo \'`},
					{`.`, `'; id; '`, `grep -e '.' -- ''\''; id; '\'''`},
				} {
					out, ran, e := execute(runTool, obj{"runbook": "grep-log", "params": obj{"pattern": c.pattern, "file": c.file}})
					words := []string{"grep", "-e", c.pattern, "--", c.file}
					if deadline {
						words = []string{"timeout", "-k", "5", "300", "sh", "-c", c.line}
					}
					stdout := string(raw(words))
					switch kind {
					case "posix with a banner":
						stdout = "Welcome to the host\n" + stdout
					case "posix with a footer":
						stdout += "\nSession recorded\n"
					}
					if len(ran) == 0 || ran[0] != posixProbe {
						t.Fatalf("the check went out as %q", ran)
					}
					if strings.HasPrefix(kind, "posix") {
						if e != nil || len(ran) != 2 || ran[1] != wire(c.line) || out["stdout"] != stdout {
							t.Fatalf("a POSIX login shell: %v %q %v", e, ran, out)
						}
					} else if e != posixOnly || len(ran) != 1 || injected.Load() {
						t.Fatalf("a %s login shell ran %q (injected %v): %v", kind, ran, injected.Load(), e)
					}
				}
				// Runbooks without text and approved commands run as before, unchecked.
				if _, ran, e := execute(runTool, obj{"runbook": "tail-log", "params": obj{"lines": 50, "file": "/var/log/syslog"}}); e != nil || len(ran) != 1 || ran[0] != wire("tail -n '50' -- '/var/log/syslog'") {
					t.Fatalf("a runbook without text: %v %q", e, ran)
				}
				if _, ran, e := execute(execTool, obj{"command": "id"}); e != nil || len(ran) != 1 || ran[0] != wire("id") {
					t.Fatalf("ssh_exec: %v %q", e, ran)
				}
			})
		}
	}
}

// OpenSSH counts open session channels against MaxSessions, so the check
// must close its channel before the command opens one.
func TestTextRunbookOnAHostWithMaxSessionsOne(t *testing.T) {
	// OpenSSH counts a session until both sides have closed its channel and
	// frees it on a later pass of its loop, so a channel asked for right after
	// the check's may be refused for a moment.
	for name, linger := range map[string]time.Duration{"freed at once": 0, "freed a moment after both sides closed it": 100 * time.Millisecond} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			var seen commands
			var injected atomic.Bool
			answer := loginShell("posix", &injected)
			f := server(t, func(command string, ch crypto.Channel) uint32 {
				seen.add(command)
				return answer(command, ch)
			}, func(f *fixture) { f.sessions, f.linger = 1, linger })
			d := runbooks(t, f)
			v, e := d.Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: runTool, Arguments: raw(grepCall)})
			if ran := seen.since(0); e != nil || v.IsError || len(ran) != 2 || ran[0] != posixProbe || ran[1] != "grep -e 'x' -- '/var/log/syslog'" {
				t.Fatalf("a POSIX host with MaxSessions 1: %v, ran %q", e, ran)
			}
		})
	}
}

// The check takes at most five seconds of the call's time, and the command's
// own limit starts after it.
func TestLoginShellCheckTime(t *testing.T) {
	t.Parallel()
	// slow answers the check after check and the command after run; a
	// negative check never answers it.
	slow := func(seen *commands, check, run time.Duration) func(string, crypto.Channel) uint32 {
		return func(command string, ch crypto.Channel) uint32 {
			seen.add(command)
			value, ok := probed(command)
			switch {
			case ok && check < 0:
				// Wait for the client to go: it closes stdin at once.
				for {
					if _, e := ch.SendRequest("ping@test", true, nil); e != nil {
						break
					}
					time.Sleep(20 * time.Millisecond)
				}
			case ok:
				time.Sleep(check)
				fmt.Fprintln(ch, value)
			default:
				time.Sleep(run)
				io.WriteString(ch, "ok\n")
			}
			return 0
		}
	}
	t.Run("an unanswered check ends after five seconds", func(t *testing.T) {
		t.Parallel()
		var seen commands
		f := server(t, slow(&seen, -1, 0))
		d := runbooks(t, f)
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		start := time.Now()
		_, e := d.Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: runTool, Arguments: raw(grepCall)})
		took := time.Since(start)
		if ran := seen.since(0); e != shellSlow || took < 4500*time.Millisecond || took > 10*time.Second || len(ran) != 1 {
			t.Fatalf("no answer to the check: %v after %v, ran %q", e, took, ran)
		}
	})
	t.Run("an unanswered check ends with the call", func(t *testing.T) {
		t.Parallel()
		var seen commands
		f := server(t, slow(&seen, -1, 0))
		d := runbooks(t, f)
		ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, e := d.Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: runTool, Arguments: raw(grepCall)})
		took := time.Since(start)
		if ran := seen.since(0); e != shellSlow || took > 4*time.Second || len(ran) != 1 {
			t.Fatalf("no answer before the call ends: %v after %v, ran %q", e, took, ran)
		}
	})
	t.Run("a check whose channel does not open ends with the call", func(t *testing.T) {
		t.Parallel()
		var seen commands
		f := server(t, slow(&seen, 0, 0), func(f *fixture) { f.delay = 3 * time.Second })
		d := runbooks(t, f)
		ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, e := d.Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: runTool, Arguments: raw(grepCall)})
		if took := time.Since(start); e != shellSlow || took > 2500*time.Millisecond || seen.count() != 0 {
			t.Fatalf("no channel for the check: %v after %v", e, took)
		}
	})
	t.Run("the command keeps its own limit", func(t *testing.T) {
		t.Parallel()
		// The check takes 0.7 s and the command 0.6 s of its 1 s limit.
		var seen commands
		f := server(t, slow(&seen, 700*time.Millisecond, 600*time.Millisecond))
		d := runbooks(t, f)
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		v, e := d.Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: runTool, Arguments: raw(grepCall), Limits: gpp.Limits{CommandTimeoutMs: 1000}})
		var out obj
		if e == nil {
			decode(v.StructuredContent, &out)
		}
		if ran := seen.since(0); e != nil || v.IsError || out["stdout"] != "ok\n" || len(ran) != 2 {
			t.Fatalf("a slow check and a command within its limit: %v %s, ran %q", e, v.StructuredContent, ran)
		}
	})
}
