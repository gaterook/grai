// Package ssh implements the SSH and SSH Logs GPP workers.
package ssh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
	"github.com/pkg/sftp"
	crypto "golang.org/x/crypto/ssh"
)

type obj = map[string]any

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
func text(v any) string         { s, _ := v.(string); return s }
func result(x any) gpp.ToolResult {
	b := raw(x)
	return gpp.ToolResult{StructuredContent: b, Content: []gpp.Content{gpp.TextContent(string(b))}}
}
func decode(b []byte, v any) error {
	if !json.Valid(b) {
		return invalid
	}
	// A host chooses the shape of what it answers: price it before decoding.
	if e := jsonbudget.Check(b); e != nil {
		return e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	return d.Decode(v)
}

const (
	invalid     = worker.PublicError("Invalid SSH arguments.")
	configError = worker.PublicError("Check the SSH host, port, username and credential settings.")
	logDenied   = worker.PublicError("Choose a log file selected for this connection.")
	unreadable  = worker.PublicError("The selected remote file is unavailable or is a symbolic link.")
	changed     = worker.PublicError("The selected log has changed or rotated. Start again without a cursor.")
	refused     = worker.PublicError("SSH operation failed. Verify the host key, credentials and access rights.")
	denied      = worker.PublicError("The SSH policy does not permit this operation.")
)

type config struct {
	Connection  worker.SSHHost
	Credentials worker.SSHCredentials
	HostKeys    worker.SSHHostKeys
	Jump        *worker.SSHHost
	Logs        logSettings
	Advanced    struct {
		ConnectTimeoutSeconds                       int
		RemoteDeadline, LegacyAlgorithms, ProbeSudo bool
	}
	RunbooksOnly     bool
	RestartableUnits []string
	Docker           struct{ Access, APIAddress string }
}

// control reports a character a person can't see as itself: controls, format
// characters (zero-width ones, direction overrides) and the Unicode line and
// paragraph separators, as the Java connector's rule has it.
func control(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}
func printable(s string) bool { return strings.TrimSpace(s) != "" && strings.IndexFunc(s, control) < 0 }
func absolute(s string) bool {
	return printable(s) && path.IsAbs(s) && path.Clean(s) == s && len(s) <= 4096 && !strings.Contains(s, "\\")
}
func relative(s string) bool { return printable(s) && !path.IsAbs(s) && absolute("/"+s) }

// resolved returns the path a file tool uses: absolute, with its . and ..
// segments, empty segments and a trailing slash resolved as text, as the
// descriptor says and the Java connector does (".." at the root stays there).
// The host never sees those segments, so a symbolic link can't lead ".."
// elsewhere, and every check judges the path that is used. The path as given
// must be printable, so a segment that ".." removes can't hide a control
// character from the person, and no name in it may be longer than 255 bytes.
// It returns "" for a path it refuses, a relative one included: cleaning keeps
// it relative.
func resolved(s string) string {
	if !printable(s) || len(s) > 4096 || strings.Contains(s, "\\") {
		return ""
	}
	for name := range strings.SplitSeq(s, "/") {
		if len(name) > 255 {
			return ""
		}
	}
	if s = path.Clean(s); !absolute(s) {
		return ""
	}
	return s
}
func validHost(h worker.SSHHost) bool {
	return printable(h.Host) && !strings.ContainsAny(h.Host, " \t/@\\?#") && h.Port > 0 && h.Port <= 65535 && printable(h.Username) && !strings.ContainsAny(h.Username, " \t:") && slices.Contains([]string{"privateKeyFile", "privateKey", "password", "vaultSshCa"}, h.Credentials.Method)
}
func settings(c gpp.ConnectionConfig) (config, error) {
	var v config
	v.Connection.Port = 22
	v.Advanced.ConnectTimeoutSeconds = 10
	v.Docker.Access = "cli"
	if json.Unmarshal(c.Config, &v) != nil {
		return v, configError
	}
	if v.Credentials.Method == "" {
		v.Credentials.Method = "vaultSshCa"
		if c.Type == "ssh-logs" {
			v.Credentials.Method = "password"
		}
	}
	v.Connection.LegacyAlgorithms = v.Advanced.LegacyAlgorithms
	v.Connection.Credentials = v.Credentials
	v.Connection.HostKeys = v.HostKeys
	if !validHost(v.Connection) {
		return v, configError
	}
	if j := v.Jump; j != nil {
		j.LegacyAlgorithms = v.Advanced.LegacyAlgorithms
		if j.Port == 0 {
			j.Port = 22
		}
		if j.Username == "" {
			j.Username = v.Connection.Username
		}
		check := *j
		if check.Credentials.Method == "inherit" || check.Credentials.Method == "" {
			check.Credentials = v.Credentials
		}
		if !validHost(check) {
			return v, configError
		}
	}
	if c.Type == "ssh-logs" {
		if v.Credentials.Method == "vaultSshCa" || v.Jump != nil {
			return v, configError
		}
		if e := v.Logs.init(); e != nil {
			return v, e
		}
	}
	return v, nil
}

type session struct {
	*crypto.Client
	stop   func() bool
	jump   *crypto.Client
	files  *sftp.Client
	answer *meter
}

func (x *session) close() {
	x.stop()
	x.Client.Close()
	if x.jump != nil {
		x.jump.Close()
	}
}

// sftp opens the client as sftp.NewClient does, but reads the server's answers
// through a meter, so that a listing can be held to listBudget.
func (x *session) sftp() (*sftp.Client, error) {
	if x.files == nil {
		ch, e := x.NewSession()
		if e != nil {
			return nil, refused
		}
		in, e := ch.StdinPipe()
		if e != nil {
			ch.Close()
			return nil, refused
		}
		out, e := ch.StdoutPipe()
		if e != nil {
			ch.Close()
			return nil, refused
		}
		errs, e := ch.StderrPipe()
		if e != nil || ch.RequestSubsystem("sftp") != nil {
			ch.Close()
			return nil, refused
		}
		go io.Copy(io.Discard, errs)
		answer := &meter{Reader: out}
		v, e := sftp.NewClientPipe(answer, in)
		if e != nil {
			ch.Close()
			return nil, refused
		}
		x.files, x.answer = v, answer
	}
	return x.files, nil
}

// listBudget is what one folder listing may take from the SFTP server: about
// 140,000 entries with ordinary names and attributes, or about 1.4 million of
// the smallest entries a server can send (about 140 MiB of heap while they are
// read). pkg/sftp keeps every entry of a listing until the server says there
// are no more, and a server need never say so.
const listBudget = 16 << 20

// list reads a folder within listBudget bytes of answers. cut reports that the
// server sent more: files then holds only the entries it sent first.
func (x *session) list(ctx context.Context, dir string) (files []os.FileInfo, cut bool, err error) {
	fs, e := x.sftp()
	if e != nil {
		return nil, false, e
	}
	listing, cancel := context.WithCancel(ctx)
	defer cancel()
	x.answer.arm(listBudget, cancel)
	files, e = fs.ReadDirContext(listing, dir)
	if x.answer.disarm() {
		return files, true, nil
	}
	return files, false, e
}

// meter counts the bytes the SFTP server sends while a listing is armed, and
// cancels the listing once they pass its budget.
type meter struct {
	io.Reader
	mu   sync.Mutex
	left int64
	stop context.CancelFunc
	over bool
}

func (m *meter) Read(p []byte) (int, error) {
	n, e := m.Reader.Read(p)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stop != nil {
		if m.left -= int64(n); m.left < 0 {
			m.stop()
			m.stop, m.over = nil, true
		}
	}
	return n, e
}
func (m *meter) arm(budget int64, stop context.CancelFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.left, m.stop, m.over = budget, stop, false
}

// disarm ends the count and reports whether the listing went past its budget.
func (m *meter) disarm() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stop = nil
	return m.over
}
func (v config) open(ctx context.Context, s worker.Session, confirm *gpp.TestConfirmation) (*session, error) {
	call, cancel := context.WithTimeout(ctx, time.Duration(max(1, min(v.Advanced.ConnectTimeoutSeconds, 120)))*time.Second)
	defer cancel()
	x := &session{}
	var raw net.Conn
	var err error
	target := v.Connection.Address()
	if v.Jump != nil {
		j := *v.Jump
		ptr := "/jump/credentials"
		if j.Credentials.Method == "" || j.Credentials.Method == "inherit" {
			ptr = "/credentials"
			j.Credentials = v.Credentials
		}
		sock, e := s.Dial(call, j.Address())
		if e != nil {
			return nil, refused
		}
		x.jump, e = j.SSHClient(call, s, sock, ptr, true, true, confirm)
		if e != nil {
			return nil, e
		}
		raw, err = x.jump.DialContext(call, "tcp", target)
	} else {
		raw, err = s.Dial(call, target)
	}
	if err == nil {
		x.Client, err = v.Connection.SSHClient(call, s, raw, "/credentials", false, false, confirm)
	}
	if err != nil {
		if x.jump != nil {
			x.jump.Close()
		}
		var public worker.PublicError
		if errors.As(err, &public) {
			return nil, public
		}
		return nil, refused
	}
	x.stop = context.AfterFunc(ctx, func() {
		x.Client.Close()
		if x.jump != nil {
			x.jump.Close()
		}
	})
	return x, nil
}

// checkPath rejects symlinks in every path component, including the selected
// root. file checks the path again after opening and compares it with the handle.
func checkPath(fs *sftp.Client, target string, dir bool) (os.FileInfo, error) {
	if !absolute(target) {
		return nil, unreadable
	}
	var item os.FileInfo
	var err error
	prefix := "/"
	for _, part := range strings.Split(target[1:], "/") {
		prefix = path.Join(prefix, part)
		item, err = fs.Lstat(prefix)
		if err != nil || item.Mode()&os.ModeSymlink != 0 || prefix != target && !item.IsDir() {
			return nil, unreadable
		}
	}
	if item == nil || item.IsDir() != dir || !dir && !item.Mode().IsRegular() {
		return nil, unreadable
	}
	canonical, e := fs.RealPath(target)
	if e != nil || canonical != target {
		return nil, unreadable
	}
	return item, nil
}

// file opens a regular file through a path without symbolic links. SFTP opens
// by name, follows links and reports no inode, so another user who can write
// a folder on the path could swap in a link for the moment of the open. The
// path is therefore walked again after the open, and the handle must agree
// with it: see sameFile. That catches a link left in place or put back before
// the second walk, and a different file at the path. It can't catch a folder
// that is flipped to a link and back between SFTP requests, so that the walks
// see the folder while the open and the second walk's look at the file go
// through the link: SFTP v3 has no openat or O_NOFOLLOW, so no order of
// requests makes the open and its checks one step. A file rotated before the
// open is reported as changed.
func file(fs *sftp.Client, target string) (*sftp.File, os.FileInfo, error) {
	found, e := checkPath(fs, target, false)
	if e != nil {
		return nil, nil, e
	}
	f, e := fs.Open(target)
	if e != nil {
		return nil, nil, unreadable
	}
	first, e := f.Stat()
	if e != nil || !first.Mode().IsRegular() || first.Size() < found.Size() || first.Size() == found.Size() && !first.ModTime().Equal(found.ModTime()) {
		f.Close()
		return nil, nil, changed
	}
	named, e := checkPath(fs, target, false)
	if e != nil {
		f.Close()
		return nil, nil, e
	}
	last, e := f.Stat()
	if e != nil || !sameFile(first, named, last) {
		f.Close()
		return nil, nil, changed
	}
	return f, last, nil
}

// sameFile reports whether a handle read twice (first, last) and its path read
// in between (named) can be one file that only grew: the same type, owner and
// group at the path and in the handle, the same permissions in both reads of
// the handle, and a size and modification time that never go back. A file
// swapped in for the open belongs to another user or differs in size or time;
// a log that is appended to passes. Permissions are compared only between the
// handle's reads, since a server may report a path's in its own way.
func sameFile(first, named, last os.FileInfo) bool {
	a, okA := first.Sys().(*sftp.FileStat)
	b, okB := named.Sys().(*sftp.FileStat)
	c, okC := last.Sys().(*sftp.FileStat)
	return okA && okB && okC &&
		a.Mode&sftp.S_IFMT == b.Mode&sftp.S_IFMT && a.Mode == c.Mode &&
		a.UID == b.UID && b.UID == c.UID &&
		a.GID == b.GID && b.GID == c.GID &&
		a.Size <= b.Size && b.Size <= c.Size &&
		a.Mtime <= b.Mtime && b.Mtime <= c.Mtime
}

type policy struct {
	AllowedCredentialMethods                        []string
	MaxConcurrentCalls                              int
	AllowExec                                       *bool
	RunbookApproval                                 bool
	CommandTimeoutSeconds, MaxOutputKB, MaxStderrKB int
}
type limits struct {
	mu              sync.Mutex
	active, maximum map[string]int
}

func (l *limits) check(p gpp.ClassifyParams, c config) (policy, error) {
	var v policy
	prod := p.Connection.Env == gpp.EnvProd
	v.MaxConcurrentCalls = 4
	if prod {
		v.MaxConcurrentCalls = 2
	}
	if len(p.Policy.Section) > 0 && json.Unmarshal(p.Policy.Section, &v) != nil {
		return v, denied
	}
	allowed := func(method string) bool {
		if method == "privateKeyFile" {
			method = "privateKey"
		}
		if v.AllowedCredentialMethods != nil {
			return slices.Contains(v.AllowedCredentialMethods, method)
		}
		return p.Connection.Type != "ssh-logs" || !prod || method != "password"
	}
	if !allowed(c.Credentials.Method) || c.Jump != nil && c.Jump.Credentials.Method != "" && c.Jump.Credentials.Method != "inherit" && !allowed(c.Jump.Credentials.Method) {
		return v, denied
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.maximum == nil {
		l.maximum = map[string]int{}
	}
	l.maximum[p.Connection.ID] = max(1, min(16, v.MaxConcurrentCalls))
	return v, nil
}
func (l *limits) enter(id string) (func(), error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.active == nil {
		l.active = map[string]int{}
	}
	n := l.maximum[id]
	if n == 0 {
		n = 2
	}
	if l.active[id] >= n {
		return nil, worker.PublicError("The SSH concurrency limit was reached.")
	}
	l.active[id]++
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.active[id]--
		if l.active[id] == 0 {
			delete(l.active, id)
		}
	}, nil
}
func fail(e error, trust gpp.TestConfirmation) gpp.TestResult {
	if trust.Kind != "" {
		return gpp.TestResult{NeedsConfirmation: &trust}
	}
	return gpp.TestResult{Error: &gpp.TestError{Code: "ssh.connection", Message: e.Error()}}
}
func healthOf(t gpp.TestResult) gpp.HealthResult {
	if t.OK {
		return gpp.HealthResult{State: "HEALTHY", LatencyMs: t.LatencyMs}
	}
	msg := "Verify the SSH host fingerprint in Test connection."
	if t.Error != nil {
		msg = t.Error.Message
	}
	return gpp.HealthResult{State: "UNREACHABLE", Message: msg}
}
