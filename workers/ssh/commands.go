package ssh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	crypto "golang.org/x/crypto/ssh"
)

const (
	execTool    = "ssh_exec"
	runTool     = "ssh_run"
	hostTool    = "ssh_host_status"
	unitTool    = "ssh_systemd_status"
	journalTool = "ssh_systemd_journal"
	restartTool = "ssh_systemd_restart"
	readTool    = "ssh_read_file"
	writeTool   = "ssh_write_file"
	listTool    = "ssh_list_dir"
	actionTool  = "ssh_docker_action"
	psTool      = "ssh_docker_ps"
	inspectTool = "ssh_docker_inspect"
	logsTool    = "ssh_docker_logs"
)

var unitName = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,244}[.]service$")
var containerName = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$")

const hostEnv = "PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH; LC_ALL=C; export LC_ALL; "
const snapshot = "printf 'Uptime and load\\n'\nuptime\nprintf '\\nMemory (MiB)\\n'\nfree -m\nprintf '\\nLocal filesystems\\n'\ndf -P -l -h | head -n 21\nprintf '\\nTop processes (CPU)\\n'\nps -eo pid,pcpu,pmem,comm --sort=-pcpu | head -n 11\nprintf '\\nListening ports (transport, local port)\\n'\nss -H -lntu | awk '{port=$5; sub(/^.*:/,\"\",port); print $1,port}' | sort -u | head -n 30"

func newShell() worker.Driver {
	d := &shell{books: map[string]map[string]book{}}
	return worker.Driver{Tools: []string{execTool, runTool, hostTool, unitTool, journalTool, restartTool, readTool, writeTool, listTool, actionTool, psTool, inspectTool, logsTool}, Masked: true, EndpointTools: d.endpoint, Classify: d.classify, Preview: d.preview, Prepare: d.prepare, Execute: d.execute, Test: shellTest, Health: shellHealth, Suggest: localSuggest, Describe: d.describe, Resources: resources, ReadResource: d.resource}
}

type arguments struct {
	Command, Runbook, Unit, Path, Content, Mode, Pattern, Container, Name, Label, Since, Action string
	Lines, MaxBytes, Depth, Tail                                                                int
	Offset                                                                                      int64
	All, Timestamps                                                                             bool
	Params                                                                                      obj
}
type request struct {
	config
	arguments
	conn       gpp.ConnectionConfig
	tool, wire string
	mutate     bool
	text       bool // wire holds a runbook's text value, quoted by quote()
	payload    obj
	limits     gpp.Limits
	timeout    int
}

func (d *shell) build(c gpp.ConnectionConfig, call gpp.ToolCall, lim gpp.Limits) (request, error) {
	v, e := settings(c)
	r := request{config: v, conn: c, tool: call.Tool, limits: lim, timeout: 300, payload: obj{"tool": call.Tool}}
	if e != nil {
		return r, e
	}
	a := arguments{Lines: 50, Depth: 1, MaxBytes: 65536, Tail: 200}
	if decode(call.Arguments, &a) != nil {
		return r, invalid
	}
	if call.Tool == listTool || call.Tool == readTool || call.Tool == writeTool {
		a.Path = resolved(a.Path)
	}
	r.arguments = a
	switch call.Tool {
	case runTool:
		d.mu.RLock()
		b, ok := d.books[c.ID][a.Runbook]
		d.mu.RUnlock()
		if !ok || b.ambiguous {
			return r, denied
		}
		var values obj
		r.wire, values, e = b.render(a.Params)
		if e != nil {
			return r, e
		}
		if b.TimeoutSeconds > 0 {
			r.timeout = b.TimeoutSeconds
		}
		r.payload = obj{"tool": runTool, "runbook": b.Name, "templateId": b.id, "version": b.version, "params": values}
		r.mutate = !b.ReadOnly
		r.text = slices.ContainsFunc(b.Params, func(p param) bool { return p.Type == "string" && values[p.Name] != nil })
	case execTool:
		if strings.TrimSpace(a.Command) == "" || len(a.Command) > 8000 || strings.IndexFunc(a.Command, func(v rune) bool { return control(v) && v != '\n' && v != '\t' }) >= 0 {
			return r, invalid
		}
		r.wire = a.Command
		r.mutate = true
	case hostTool:
		r.wire = hostEnv + snapshot
	case unitTool, journalTool, restartTool:
		if !unitName.MatchString(a.Unit) || strings.Contains(a.Unit, "..") {
			return r, invalid
		}
		unit := quote(a.Unit)
		switch call.Tool {
		case unitTool:
			r.wire = hostEnv + "systemctl --no-pager --no-ask-password show --property=Id,LoadState,ActiveState,SubState,MainPID,Result,ActiveEnterTimestamp -- " + unit
		case journalTool:
			if a.Lines < 1 || a.Lines > 500 || lim.MaxLines > 0 && a.Lines > lim.MaxLines {
				return r, invalid
			}
			r.wire = fmt.Sprintf("%sjournalctl --quiet --no-pager --output=short-iso --lines=%d --unit=%s", hostEnv, a.Lines, unit)
		case restartTool:
			if !slices.Contains(v.RestartableUnits, a.Unit) {
				return r, denied
			}
			r.wire = hostEnv + "systemctl --no-ask-password restart -- " + unit
			r.mutate = true
		}
	case listTool, readTool, writeTool:
		if !absolute(a.Path) || a.Depth < 1 || a.Depth > 2 || a.MaxBytes < 1 || a.MaxBytes > 256<<10 || a.Offset < 0 || a.Offset > 1<<53-1 {
			return r, invalid
		}
		if call.Tool != listTool {
			if e := named(a.Path, call.Tool); e != nil {
				return r, e
			}
		}
		if a.Pattern != "" {
			if len(a.Pattern) > 200 || !printable(a.Pattern) || strings.Contains(a.Pattern, "/") {
				return r, invalid
			}
			if _, e := path.Match(a.Pattern, ""); e != nil {
				return r, invalid
			}
		}
		if call.Tool == writeTool {
			var content struct{ Content *string }
			if json.Unmarshal(call.Arguments, &content) != nil || content.Content == nil || a.Path == "/" || a.Mode != "create" && a.Mode != "replace" || len(a.Content) > 1<<20 || lim.MaxRequestBytes > 0 && int64(len(a.Content)) > lim.MaxRequestBytes || !reviewable(a.Content) {
				return r, invalid
			}
			r.payload = obj{"tool": writeTool, "mode": a.Mode, "path": a.Path, "sha256": digest([]byte(a.Content)), "bytes": len(a.Content)}
			r.mutate = true
		} else {
			r.payload["arguments"] = call.Arguments
		}
	case psTool, logsTool, inspectTool, actionTool:
		if call.Tool != psTool && !containerName.MatchString(a.Container) {
			return r, invalid
		}
		if a.Tail < 1 || a.Tail > 10000 || len(a.Label) > 256 || len(a.Name) > 256 {
			return r, invalid
		}
		if a.Since != "" {
			if _, e := logTime(a.Since, time.Now()); e != nil {
				return r, invalid
			}
		}
		if !slices.Contains([]string{"cli", "sudo", "api"}, v.Docker.Access) {
			return r, configError
		}
		if call.Tool == actionTool {
			if !slices.Contains([]string{"start", "stop", "restart"}, a.Action) {
				return r, invalid
			}
			r.mutate = true
			r.payload["container"] = a.Container
			r.payload["action"] = a.Action
		} else {
			r.payload["arguments"] = call.Arguments
		}
	default:
		return r, invalid
	}
	if r.mutate && call.Tool != runTool && v.RunbooksOnly {
		return r, denied
	}
	if r.wire != "" {
		if v.Advanced.RemoteDeadline {
			r.wire = fmt.Sprintf("timeout -k 5 %d sh -c %s", r.timeout, quote(r.wire))
		}
		r.payload["wire"] = r.wire
		if call.Tool != execTool && call.Tool != runTool {
			r.payload["connectionId"] = c.ID
			r.payload["connectionVersion"] = strconv.FormatInt(c.Version, 10)
		}
	}
	return r, nil
}
func (d *shell) classify(p gpp.ClassifyParams) gpp.Classification {
	var lim gpp.Limits
	if p.Policy.Limits != nil {
		lim = *p.Policy.Limits
	}
	r, e := d.build(p.Connection, p.Call, lim)
	if e == nil {
		var v policy
		v, e = d.check(p, r.config)
		if v.AllowExec != nil && !*v.AllowExec && r.mutate && r.tool != runTool {
			e = denied
		}
	}
	if e != nil {
		return gpp.Classification{Kind: gpp.ClassificationDeny, RuleID: p.Policy.Rule("ssh-operation"), Reason: e.Error()}
	}
	kind := gpp.ClassificationRead
	if r.mutate {
		kind = gpp.ClassificationMutation
	}
	facts := obj{}
	if r.tool == execTool || r.tool == writeTool {
		facts["freeText"] = true
	}
	if r.tool == runTool {
		facts = obj{"runbook": r.Runbook, "templateId": r.payload["templateId"], "templateVersion": r.payload["version"], "readOnly": !r.mutate}
	}
	return gpp.Classification{Kind: kind, Facts: raw(facts)}
}
func (r request) action() gpp.ActionPreview {
	v := gpp.ActionPreview{Kind: "COMMAND", Language: "sh", Text: r.wire, Summary: r.tool + " on " + r.conn.Name, Target: r.conn.Name + " · " + r.Connection.Username + "@" + r.Connection.Address(), Payload: raw(r.payload)}
	if r.wire == "" {
		v.Kind = "JSON"
		v.Language = "json"
		v.Text = string(v.Payload)
	}
	return v
}
func (d *shell) preview(p gpp.DescribeActionParams) gpp.ActionPreview {
	r, e := d.build(p.Connection, p.Call, gpp.Limits{})
	if e != nil {
		return gpp.ActionPreview{Kind: "JSON", Text: string(p.Call.Arguments)}
	}
	return r.action()
}
func (d *shell) prepare(ctx context.Context, s worker.Session, p gpp.PrepareParams) (gpp.PreparedAction, error) {
	r, e := d.build(p.Connection, p.Call, p.Limits)
	if e != nil {
		return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: e.Error()}, nil
	}
	if r.tool == writeTool || r.tool == actionTool {
		x, e := r.open(ctx, s, nil)
		if e != nil {
			return gpp.PreparedAction{}, e
		}
		defer x.close()
		if r.tool == writeTool {
			return r.prepareWrite(ctx, s, x)
		}
		return r.prepareDocker(ctx, s, x)
	}
	view := r.action()
	return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &view}, nil
}
func (d *shell) execute(ctx context.Context, s worker.Session, p gpp.ExecuteParams) (gpp.ToolResult, error) {
	var zero gpp.ToolResult
	r, e := d.build(p.Connection, gpp.ToolCall{Tool: p.Tool, Arguments: p.Arguments}, p.Limits)
	if e != nil {
		return zero, e
	}
	if r.mutate && !p.Approved {
		return zero, denied
	}
	var approved obj
	if p.Approved {
		if decode(p.ApprovedPayload, &approved) != nil {
			return zero, denied
		}
		for k, v := range r.payload {
			if !bytes.Equal(raw(approved[k]), raw(v)) {
				return zero, denied
			}
		}
	}
	done, e := d.enter(p.Connection.ID)
	if e != nil {
		return zero, e
	}
	defer done()
	x, e := r.open(ctx, s, nil)
	if e != nil {
		return zero, e
	}
	defer x.close()
	switch r.tool {
	case writeTool, readTool, listTool:
		return r.files(ctx, s, x, approved)
	case psTool, logsTool, inspectTool, actionTool:
		return r.docker(ctx, s, x, approved)
	default:
		return r.run(ctx, s, x)
	}
}

// Keep Buffer unexported and unembedded so io.Copy cannot bypass Write via ReadFrom.
type capture struct {
	buf          bytes.Buffer
	limit, total int64
}

func (c *capture) String() string { return c.buf.String() }
func (c *capture) Write(b []byte) (int, error) {
	n := len(b)
	c.total += int64(n)
	c.buf.Write(b[:min(int64(n), c.limit-int64(c.buf.Len()))])
	return n, nil
}
func (r request) run(ctx context.Context, s worker.Session, x *session) (gpp.ToolResult, error) {
	var zero gpp.ToolResult
	start := time.Now()
	// The check uses a session channel of its own and closes it before the
	// command's opens: a host may allow one at a time (MaxSessions 1).
	if r.text {
		if e := posix(ctx, x); e != nil {
			return zero, e
		}
	}
	out, errlog := capture{limit: 256 << 10}, capture{limit: 64 << 10}
	if n := r.limits.MaxOutputBytes; n > 0 {
		out.limit = min(2<<20, n)
	}
	if n := r.limits.MaxStderrBytes; n > 0 {
		errlog.limit = min(1<<20, n)
	}
	duration := time.Duration(r.timeout) * time.Second
	if r.limits.CommandTimeoutMs > 0 {
		duration = min(duration, r.limits.CommandTimeout())
	}
	call, cancel := context.WithTimeout(ctx, duration)
	defer cancel()
	stop := context.AfterFunc(call, func() { x.Client.Close() })
	defer stop()
	// A channel that cannot open because the time ran out is reported as a
	// timeout, like a command that runs out of it.
	var ch *crypto.Session
	var e error
	if r.text {
		ch, e = reopen(call, x)
	} else {
		ch, e = x.NewSession()
	}
	if e == nil {
		defer ch.Close()
		ch.Stdout = &out
		ch.Stderr = &errlog
		e = ch.Run(r.wire)
	} else if call.Err() == nil {
		return zero, refused
	}
	var status *crypto.ExitError
	code := 0
	var signal any
	reason := ""
	if errors.As(e, &status) {
		code = status.ExitStatus()
		if status.Signal() != "" {
			signal = status.Signal()
		}
	} else if e != nil && call.Err() == nil {
		return zero, refused
	}
	if call.Err() != nil {
		reason = "timeout"
	} else if out.total > out.limit || errlog.total > errlog.limit {
		reason = "output_limit"
	}
	left := r.limits.MaxLines
	limit := func(v string) string {
		if r.limits.MaxLines <= 0 {
			return v
		}
		if left == 0 && v != "" {
			reason = "row_limit"
			return ""
		}
		parts := strings.SplitAfter(v, "\n")
		if len(parts) > 0 && parts[len(parts)-1] == "" {
			parts = parts[:len(parts)-1]
		}
		if len(parts) > left {
			parts = parts[:left]
			reason = "row_limit"
		}
		left -= len(parts)
		return strings.Join(parts, "")
	}
	stdout, e := maskText(ctx, s, limit(out.String()))
	if e != nil {
		return zero, e
	}
	stderr, e := maskText(ctx, s, limit(errlog.String()))
	if e != nil {
		return zero, e
	}
	m := obj{"connection": r.conn.Name, "command": r.wire, "exitCode": code, "exitSignal": signal, "stdout": stdout, "stderr": stderr, "stdoutBytes": out.total, "stderrBytes": errlog.total, "truncated": reason != "", "truncatedReason": nil, "timedOut": call.Err() != nil, "durationMs": time.Since(start).Milliseconds()}
	if r.tool == runTool {
		m["runbook"] = r.Runbook
	}
	if reason != "" {
		m["truncatedReason"] = reason
	}
	v := result(m)
	v.Truncated = reason != ""
	v.TruncatedReason = reason
	v.IsError = code != 0 || call.Err() != nil
	return v, nil
}
