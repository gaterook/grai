package ssh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	crypto "golang.org/x/crypto/ssh"
)

type shell struct {
	limits
	mu    sync.RWMutex
	books map[string]map[string]book
}
type param struct {
	Name, Type, WhenTrue, WhenFalse, Pattern string
	Values                                   []string
	Min, Max, MaxLength                      int
	Required, AllowLeadingDash               bool
	Default                                  any
}
type book struct {
	Name, Description, Command, Workdir string
	TimeoutSeconds                      int
	Params                              []param
	ReadOnly                            bool
	id                                  string
	version                             int
	ambiguous                           bool
}

var placeholder = regexp.MustCompile("[{]([a-z][a-z0-9_]{0,47})[}]")
var bookName = regexp.MustCompile("^[a-z][a-z0-9-]{1,47}$")
var boolOption = regexp.MustCompile("^[-a-zA-Z0-9_./=:]*$")

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }

// sshd hands every command line to the account's login shell, and quote()
// makes one word only for a shell that reads single quotes as POSIX sh does.
// probeValue holds what other shells read differently there: a backslash
// before a quote or another backslash (fish), a quote, which quote() closes,
// escapes and reopens (rc and PowerShell double it instead), a caret (cmd.exe)
// and a history mark (csh). A shell that prints it back unchanged reads a
// quoted runbook value as that value.
const probeValue = `a\\b\'c^d!e`

var posixProbe = "printf '%s\\n' " + quote(probeValue)

// shellCheck is the longest the login shell check may take, within the call's
// time. The command's own limit starts after it.
const shellCheck = 5 * time.Second

const (
	posixOnly = worker.PublicError("This runbook passes text to the host, and the login shell of the SSH account does not read quoted text as POSIX sh does (sh, bash, dash, ksh or zsh). Not run.")
	shellSlow = worker.PublicError("The host did not answer the login shell check in time.")
)

// answered reports whether out holds probeValue as a line of its own, so that
// a banner or a footer around the answer does not matter, nor a CR before the
// line end.
func answered(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSuffix(line, "\r") == probeValue {
			return true
		}
	}
	return false
}

// posix asks the login shell to print probeValue before a runbook passes it
// text. It opens a session channel of its own and closes it before the
// command's opens, for hosts that allow one at a time (MaxSessions 1).
func posix(ctx context.Context, x *session) error {
	check, cancel := context.WithTimeout(ctx, shellCheck)
	defer cancel()
	stop := context.AfterFunc(check, func() { x.Client.Close() })
	defer stop()
	ch, e := x.NewSession()
	if e != nil {
		if check.Err() != nil {
			return shellSlow
		}
		return refused
	}
	defer ch.Close()
	out := capture{limit: 64 << 10}
	ch.Stdout = &out
	_ = ch.Run(posixProbe)
	stop()
	switch {
	case check.Err() != nil:
		// The time ran out, and the connection may be closing.
		return shellSlow
	case answered(out.String()):
		return nil
	}
	return posixOnly
}

// reopen opens the command's session channel after the check. A host that
// allows one session at a time may still count the check's channel just after
// both sides closed it: OpenSSH frees it on a later pass of its loop. So a
// refused channel is asked for again for about a second.
func reopen(ctx context.Context, x *session) (*crypto.Session, error) {
	for wait := 5 * time.Millisecond; ; wait *= 2 {
		ch, e := x.NewSession()
		var refusal *crypto.OpenChannelError
		if !errors.As(e, &refusal) || wait > time.Second {
			return ch, e
		}
		select {
		case <-ctx.Done():
			return nil, e
		case <-time.After(wait):
		}
	}
}

func (b book) render(values obj) (string, obj, error) {
	args := obj{}
	words := map[string]string{}
	for _, p := range b.Params {
		v, ok := values[p.Name]
		if !ok {
			v = p.Default
		}
		if v == nil {
			if p.Required {
				return "", nil, invalid
			}
			if p.Type != "bool" {
				words[p.Name] = ""
				continue
			}
			v = false
		}
		args[p.Name] = v
		switch p.Type {
		case "enum":
			if !slices.Contains(p.Values, text(v)) || !printable(text(v)) {
				return "", nil, invalid
			}
			words[p.Name] = quote(text(v))
		case "int":
			n, ok := v.(json.Number)
			i, e := strconv.Atoi(n.String())
			if !ok || e != nil || i < p.Min || i > p.Max {
				return "", nil, invalid
			}
			words[p.Name] = quote(n.String())
		case "bool":
			enabled, ok := v.(bool)
			if !ok {
				return "", nil, invalid
			}
			word := p.WhenFalse
			if enabled {
				word = p.WhenTrue
			}
			if !boolOption.MatchString(word) {
				return "", nil, invalid
			}
			words[p.Name] = word
		case "string":
			value, ok := v.(string)
			size := p.MaxLength
			if size == 0 {
				size = 256
			}
			if !ok || len(value) > min(256, size) || !printable(value) || !p.AllowLeadingDash && strings.HasPrefix(value, "-") {
				return "", nil, invalid
			}
			match, e := regexp.MatchString("^(?:"+p.Pattern+")$", value)
			if e != nil || !match {
				return "", nil, invalid
			}
			words[p.Name] = quote(value)
		default:
			return "", nil, invalid
		}
	}
	for k := range values {
		if _, ok := args[k]; !ok {
			return "", nil, invalid
		}
	}
	// Compiled runbooks come from the endpoint, never from a tool argument.
	// Only replace complete, unquoted words with reviewed, typed values.
	command := b.Command
	if !printable(command) || len(command) > 2000 || strings.ContainsAny(command, "$\x60\\") && len(words) > 0 {
		return "", nil, invalid
	}
	var out strings.Builder
	at := 0
	var in byte
	used := map[string]bool{}
	for _, loc := range placeholder.FindAllStringSubmatchIndex(command, -1) {
		literal := command[at:loc[0]]
		for i := 0; i < len(literal); i++ {
			c := literal[i]
			if c == '\'' || c == '"' {
				if in == c {
					in = 0
				} else if in == 0 {
					in = c
				}
			}
		}
		if in != 0 || loc[0] == 0 || command[loc[0]-1] != ' ' || loc[1] < len(command) && command[loc[1]] != ' ' {
			return "", nil, invalid
		}
		name := command[loc[2]:loc[3]]
		word, ok := words[name]
		if !ok {
			return "", nil, invalid
		}
		used[name] = true
		if word == "" {
			literal = strings.TrimSuffix(literal, " ")
		}
		out.WriteString(literal)
		out.WriteString(word)
		at = loc[1]
	}
	if len(used) != len(words) {
		return "", nil, invalid
	}
	out.WriteString(command[at:])
	command = out.String()
	if b.Workdir != "" {
		if !absolute(b.Workdir) {
			return "", nil, invalid
		}
		command = "cd " + quote(b.Workdir) + " && " + command
	}
	return command, args, nil
}
func (b book) describe() (string, obj) {
	props := obj{}
	parts := []string{}
	required := []string{}
	for _, p := range b.Params {
		v := obj{}
		title := p.Name
		if !p.Required {
			title += "?"
		} else if p.Default == nil {
			required = append(required, p.Name)
		}
		switch p.Type {
		case "enum":
			v["enum"] = p.Values
			title += ": " + strings.Join(p.Values, "|")
		case "int":
			v = obj{"type": "integer", "minimum": p.Min, "maximum": p.Max}
			title += fmt.Sprintf(": %d–%d", p.Min, p.Max)
		case "bool":
			v["type"] = "boolean"
			title += ": true|false"
		case "string":
			v = obj{"type": "string", "pattern": p.Pattern, "maxLength": p.MaxLength}
			title += ": text"
		}
		if p.Default != nil {
			v["default"] = p.Default
		}
		props[p.Name] = v
		parts = append(parts, title)
	}
	schema := obj{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		schema["required"] = required
	}
	return b.Name + "(" + strings.Join(parts, ", ") + ")", schema
}
func (s *shell) endpoint(p gpp.ToolsParams, defs []gpp.ToolDefinition) ([]gpp.ToolDefinition, error) {
	out := slices.Clone(defs)
	i := slices.IndexFunc(out, func(t gpp.ToolDefinition) bool { return t.Name == "ssh_run" })
	if i < 0 {
		return nil, invalid
	}
	run := &out[i]
	var input obj
	if decode(run.InputSchema, &input) != nil {
		return nil, invalid
	}
	var rules []obj
	names := map[string]bool{}
	conns := slices.Clone(p.Endpoint.Connections)
	slices.SortFunc(conns, func(a, b gpp.ConnectionConfig) int { return strings.Compare(a.Name, b.Name) })
	desc := "Run a saved runbook with typed parameters."
	for _, c := range conns {
		books := map[string]book{}
		for _, tpl := range p.Endpoint.Contributions {
			if tpl.ConnectionID != c.ID || tpl.TemplateID == "" || tpl.Version < 1 {
				continue
			}
			var b book
			if decode(tpl.Value, &b) != nil || !bookName.MatchString(b.Name) || !printable(b.Command) || len(b.Params) > 16 {
				continue
			}
			b.id, b.version = tpl.TemplateID, tpl.Version
			_, b.ambiguous = books[b.Name]
			books[b.Name] = b
		}
		s.mu.Lock()
		s.books[c.ID] = books
		s.mu.Unlock()
		local := obj{}
		match := obj{"connection": obj{"const": c.Name}}
		rules = append(rules, obj{"if": obj{"properties": match, "required": []string{"connection"}}, "then": obj{"properties": obj{"runbook": local}}})
		var own, signatures []string
		for _, name := range slices.Sorted(maps.Keys(books)) {
			b := books[name]
			if b.ambiguous {
				continue
			}
			own = append(own, name)
			names[name] = true
			sig, schema := b.describe()
			mode := "needs approval"
			if b.ReadOnly {
				mode = "read only"
			}
			signatures = append(signatures, sig+" — "+mode)
			condition := maps.Clone(match)
			condition["runbook"] = obj{"const": name}
			then := obj{"properties": obj{"params": schema}}
			if schema["required"] != nil {
				then["required"] = []string{"params"}
			}
			rules = append(rules, obj{"if": obj{"properties": condition, "required": []string{"connection", "runbook"}}, "then": then})
		}
		if len(own) == 0 {
			local["not"] = obj{}
			signatures = []string{"no runbooks yet"}
		} else {
			local["enum"] = own
		}
		desc += " " + c.Name + ": " + strings.Join(signatures, "; ") + "."
	}
	if len(names) > 0 {
		props, _ := input["properties"].(obj)
		rb, _ := props["runbook"].(obj)
		if rb == nil {
			return nil, invalid
		}
		rb["enum"] = slices.Sorted(maps.Keys(names))
	}
	if len(rules) > 0 {
		input["allOf"] = rules
		run.InputSchema = raw(input)
	}
	lines := 0
	write := int64(1 << 20)
	seconds := int64(0)
	kb := int64(0)
	for _, l := range p.Endpoint.LimitsByConnection {
		if l.MaxLines > 0 && (lines == 0 || lines > l.MaxLines) {
			lines = l.MaxLines
		}
		if l.MaxRequestBytes > 0 {
			write = min(write, l.MaxRequestBytes)
		}
		limit := l.CommandTimeoutMs
		if limit <= 0 {
			limit = 30000
		}
		if l.ToolTimeoutMs > 0 {
			limit = min(limit, max(1000, l.ToolTimeoutMs-5500))
		}
		if seconds == 0 || seconds > limit/1000 {
			seconds = limit / 1000
		}
		if kb == 0 || kb > l.MaxOutputBytes/1024 {
			kb = l.MaxOutputBytes / 1024
		}
	}
	if seconds > 0 {
		desc += fmt.Sprintf(" A run stops after %d s; output is cut at %d KB.", seconds, kb)
	}
	run.Description = desc
	for i, t := range out {
		if t.Name == "ssh_docker_logs" && lines > 0 {
			out[i].Description += fmt.Sprintf(" Here tail is at most %d lines.", lines)
		}
		if t.Name == "ssh_write_file" && write < 1<<20 {
			out[i].Description += fmt.Sprintf(" Here content may have at most %d bytes.", write)
		}
	}
	return out, nil
}
func base(c gpp.ConnectionConfig) string { return "mcpgw://connections/" + c.Name + "/runbooks" }
func resources(_ context.Context, _ worker.Session, p gpp.TestParams) (json.RawMessage, error) {
	c := p.Connection
	return raw([]obj{{"uri": base(c), "name": c.Name + " runbooks", "mimeType": "application/json", "description": "The runbooks of " + c.Name + " with their parameters."}, {"uri": base(c) + "/{runbook}", "name": c.Name + " runbook", "mimeType": "application/json", "description": "One runbook of " + c.Name + ": its command, parameters and whether it needs approval."}}), nil
}
func (s *shell) resource(_ context.Context, _ worker.Session, p gpp.ReadResourceParams) (json.RawMessage, error) {
	s.mu.RLock()
	books := s.books[p.Connection.ID]
	s.mu.RUnlock()
	uri := base(p.Connection)
	list := []obj{}
	for _, name := range slices.Sorted(maps.Keys(books)) {
		b := books[name]
		sig, schema := b.describe()
		v := obj{"name": name, "signature": sig, "readOnly": b.ReadOnly, "needsApproval": !b.ReadOnly, "command": b.Command, "params": schema}
		if b.Description != "" {
			v["description"] = b.Description
		}
		if b.Workdir != "" {
			v["workdir"] = b.Workdir
		}
		if b.TimeoutSeconds > 0 {
			v["timeoutSeconds"] = b.TimeoutSeconds
		}
		if b.ambiguous {
			v["ambiguous"] = true
		}
		if p.URI == uri+"/"+name {
			return raw(result(v)), nil
		}
		list = append(list, v)
	}
	if p.URI == uri {
		return raw(result(obj{"runbooks": list})), nil
	}
	return nil, invalid
}
