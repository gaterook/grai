// Package ssh implements the SSH and SSH Logs GPP workers.
package ssh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

func control(r rune) bool     { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }
func printable(s string) bool { return strings.TrimSpace(s) != "" && strings.IndexFunc(s, control) < 0 }
func absolute(s string) bool {
	return printable(s) && path.IsAbs(s) && path.Clean(s) == s && len(s) <= 4096 && !strings.Contains(s, "\\")
}
func relative(s string) bool { return printable(s) && !path.IsAbs(s) && absolute("/"+s) }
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
	stop  func() bool
	jump  *crypto.Client
	files *sftp.Client
}

func (x *session) close() {
	x.stop()
	x.Client.Close()
	if x.jump != nil {
		x.jump.Close()
	}
}
func (x *session) sftp() (*sftp.Client, error) {
	if x.files == nil {
		v, e := sftp.NewClient(x.Client)
		if e != nil {
			return nil, refused
		}
		x.files = v
	}
	return x.files, nil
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
// root. A second check on the opened file compares its size and modification time.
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
func file(fs *sftp.Client, target string) (*sftp.File, os.FileInfo, error) {
	found, e := checkPath(fs, target, false)
	if e != nil {
		return nil, nil, e
	}
	f, e := fs.Open(target)
	if e != nil {
		return nil, nil, unreadable
	}
	actual, e := f.Stat()
	if e != nil || !actual.Mode().IsRegular() || actual.Size() < found.Size() || actual.Size() == found.Size() && !actual.ModTime().Equal(found.ModTime()) {
		f.Close()
		return nil, nil, changed
	}
	return f, actual, nil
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
