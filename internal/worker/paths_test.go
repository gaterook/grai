package worker

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/localpath"
	"golang.org/x/crypto/ssh"
)

// mkfifo makes a FIFO, on systems that have them (paths_unix_test.go).
var mkfifo func(path string) error

// realPath returns path with its links resolved.
func realPath(t *testing.T, path string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

// symlink makes a link, or skips the test where this user cannot.
func symlink(t *testing.T, target, path string) string {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	return path
}

// isRefusal reports whether err is a refusal of package localpath, wrapped
// so that its own text is public.
func isRefusal(err, want error) bool {
	var refused *PathError
	var public PublicError
	return errors.As(err, &refused) && errors.Is(err, want) && errors.As(err, &public) && string(public) == err.Error()
}

func TestUserHome(t *testing.T) {
	user := t.TempDir()
	for _, c := range []struct{ env, want string }{
		{user, user},
		{"", ""},
		{"home/me", ""},
		{"~", ""},
	} {
		t.Setenv(gpp.EnvWorkerUserHome, c.env)
		if got := UserHome(); got != c.want {
			t.Errorf("%q: got %q, want %q", c.env, got, c.want)
		}
	}
}

// A refusal keeps its own text through the worker's error mapping, and is
// wrapped only once; other errors pass unchanged.
func TestPathRefusal(t *testing.T) {
	if PathRefusal(nil) != nil {
		t.Fatal("nil")
	}
	other := errors.New("other")
	if PathRefusal(other) != other || PathRefusal(fs.ErrNotExist) != fs.ErrNotExist {
		t.Fatal("wrapped an error that is not a refusal")
	}
	for _, refusal := range []error{localpath.ErrPathForm, localpath.ErrNetworkPath, localpath.ErrHardLink, &localpath.LinkError{Link: "/a", Real: "/b"}, &localpath.SensitiveError{Root: "~/.ssh"}} {
		err := PathRefusal(refusal)
		if !isRefusal(err, refusal) || !errors.Is(err, localpath.ErrRefused) || err.Error() != refusal.Error() {
			t.Errorf("%v: %#v", refusal, err)
		}
		if PathRefusal(err) != err {
			t.Errorf("%v: wrapped twice", refusal)
		}
		if _, mapped := safe(nil, err); mapped.(*gpp.RPCError).Message != refusal.Error() {
			t.Errorf("%v: the caller sees %q", refusal, mapped.(*gpp.RPCError).Message)
		}
	}
}

func TestCheckAndResolvePaths(t *testing.T) {
	user, data := realPath(t, t.TempDir()), realPath(t, t.TempDir())
	file := filepath.Join(data, "key")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path, home, want string
		err              error
	}{
		{"~/.ssh/id", user, filepath.Join(user, ".ssh", "id"), nil},
		{"~", user, user, nil},
		{file, user, file, nil},
		{data + "/x/../key", user, file, nil},
		{"~/id", "", "", localpath.ErrPathForm},
		{"~nobody/id", user, "", localpath.ErrPathForm},
		{"id", user, "", localpath.ErrPathForm},
		{"./id", user, "", localpath.ErrPathForm},
		{"", user, "", localpath.ErrPathForm},
		{"//server/share/id", user, "", localpath.ErrRefused},
	} {
		got, err := CheckPath(c.path, c.home)
		if c.err == nil && (err != nil || got != c.want) || c.err != nil && (!isRefusal(err, c.err) || got != "") {
			t.Errorf("CheckPath(%q, %q) = %q, %v; want %q, %v", c.path, c.home, got, err, c.want, c.err)
		}
	}
	if _, err := LocalPath(filepath.Join(data, "missing"), user); !errors.Is(err, fs.ErrNotExist) || errors.Is(err, localpath.ErrRefused) {
		t.Errorf("a missing file: %v", err)
	}
	if got, err := LocalPath("~/../"+filepath.Base(data)+"/key", filepath.Join(filepath.Dir(data), "me")); err != nil || got != file {
		t.Errorf("a path through the home: %q %v", got, err)
	}
	link := symlink(t, file, filepath.Join(data, "link"))
	symlink(t, filepath.Join(data, "loop-b"), filepath.Join(data, "loop-a"))
	symlink(t, filepath.Join(data, "loop-a"), filepath.Join(data, "loop-b"))
	share := symlink(t, "//server/share/id", filepath.Join(data, "share"))
	if got, err := LocalPath(link, user); err != nil || got != file {
		t.Errorf("a link: %q %v", got, err)
	}
	for _, c := range []struct {
		path string
		err  error
	}{
		{share, localpath.ErrRefused},
		{filepath.Join(data, "loop-a"), localpath.ErrLink},
		{"//server/share/id", localpath.ErrRefused},
		{"id", localpath.ErrPathForm},
	} {
		if got, err := LocalPath(c.path, user); !isRefusal(err, c.err) || got != "" {
			t.Errorf("LocalPath(%q) = %q, %v; want %v", c.path, got, err, c.err)
		}
	}
}

// The plugin load gives every session the user's home from the core and the
// sensitive roots: those inside the home, the core's list, and GRAI's home.
func TestSessionsGetTheProtectedPaths(t *testing.T) {
	user, grai, extra, other := realPath(t, t.TempDir()), realPath(t, t.TempDir()), realPath(t, t.TempDir()), realPath(t, t.TempDir())
	var seen []Session
	d := Driver{Tools: []string{"read"}, Classify: func(gpp.ClassifyParams) gpp.Classification { return gpp.Classification{} }, Preview: func(gpp.DescribeActionParams) gpp.ActionPreview { return gpp.ActionPreview{} }, Execute: func(_ context.Context, s Session, _ gpp.ExecuteParams) (gpp.ToolResult, error) {
		seen = append(seen, s)
		return gpp.ToolResult{}, nil
	}, Test: func(_ context.Context, s Session, _ gpp.TestParams) gpp.TestResult {
		seen = append(seen, s)
		return gpp.TestResult{OK: true}
	}}
	load := func(env map[string]string) {
		t.Helper()
		for k, v := range env {
			t.Setenv(k, v)
		}
		h, err := newHost([]byte(`[{"id":"a","tools":[{"name":"read"}]}]`), map[string]Driver{"a": d})
		if err != nil {
			t.Fatal(err)
		}
		call := func(method string, p any) {
			t.Helper()
			raw, _ := json.Marshal(p)
			if _, err := h.HandleRequest(t.Context(), method, raw); err != nil {
				t.Fatalf("%s: %v", method, err)
			}
		}
		hello := gpp.HelloParams{Protocol: gpp.ProtocolVersion}
		hello.Core.ConnectorAPI = gpp.ConnectorAPIVersion
		call(gpp.MethodHostHello, hello)
		call(gpp.MethodPluginLoad, gpp.LoadParams{Generation: "one", DataDir: filepath.Join(grai, "plugins", "a")})
		conn := gpp.ConnectionConfig{Type: "a"}
		call(gpp.MethodConnectorTest, gpp.TestParams{Generation: "one", CallToken: "test", Connection: conn})
		call(gpp.MethodConnectorExecute, gpp.ExecuteParams{Generation: "one", CallToken: "run", Connection: conn, Tool: "read"})
	}
	list, _ := json.Marshal([]string{extra})
	load(map[string]string{gpp.EnvWorkerUserHome: user, localpath.ProtectedPathsEnv: string(list)})
	if len(seen) != 2 {
		t.Fatalf("got %d sessions", len(seen))
	}
	for _, s := range seen {
		if s.UserHome != user || s.Home != grai {
			t.Fatalf("got %q and %q", s.UserHome, s.Home)
		}
		for _, refused := range []string{filepath.Join(user, ".ssh", "app.db"), filepath.Join(extra, "app.db"), filepath.Join(grai, "app.db")} {
			var sensitive *localpath.SensitiveError
			if err := s.Protected.CheckFile(refused); !errors.As(err, &sensitive) {
				t.Errorf("%s: %v", refused, err)
			}
		}
		if err := s.Protected.CheckFile(filepath.Join(other, "app.db")); err != nil {
			t.Errorf("another folder: %v", err)
		}
	}
	// A worker that was not told the user's home knows no roots and refuses
	// every database file.
	seen = nil
	load(map[string]string{gpp.EnvWorkerUserHome: "", localpath.ProtectedPathsEnv: ""})
	for _, s := range seen {
		var sensitive *localpath.SensitiveError
		if err := s.Protected.CheckFile(filepath.Join(other, "app.db")); s.UserHome != "" || !errors.As(err, &sensitive) {
			t.Errorf("without a home: %q %v", s.UserHome, err)
		}
	}
}

// sshKeyFixture holds a host and a client key, and a server that accepts
// only that client key.
type sshKeyFixture struct {
	hostLine string
	host     ssh.Signer
	client   ssh.PublicKey
	pem      []byte
}

func newSSHKeyFixture(t *testing.T) sshKeyFixture {
	t.Helper()
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	_, clientKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(clientKey, "")
	if err != nil {
		t.Fatal(err)
	}
	client, err := ssh.NewSignerFromKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	return sshKeyFixture{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(host.PublicKey()))), host, client.PublicKey(), pem.EncodeToMemory(block)}
}

// login signs in with the key file at path, as user's worker, to a server on
// this computer. It reports the client's error and whether the server
// accepted a key.
func (f sshKeyFixture) login(t *testing.T, user, path string) (error, bool) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan bool, 1)
	go func() {
		c, err := listener.Accept()
		if err != nil {
			accepted <- false
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(20 * time.Second))
		cfg := ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) != string(f.client.Marshal()) {
				return nil, errors.New("unknown key")
			}
			return nil, nil
		}}
		cfg.AddHostKey(f.host)
		conn, _, _, err := ssh.NewServerConn(c, &cfg)
		if err == nil {
			conn.Close()
		}
		accepted <- err == nil
	}()
	h := SSHHost{Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, Username: "test", Credentials: SSHCredentials{Method: "privateKeyFile", PrivateKeyPath: path}, HostKeys: SSHHostKeys{Pinned: []string{f.hostLine}}}
	c, err := net.Dial("tcp", h.Address())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		client, err := h.SSHClient(ctx, Session{UserHome: user}, c, "/credentials", false, false, nil)
		if client != nil {
			client.Close()
		}
		done <- err
	}()
	select {
	case err = <-done:
	case <-time.After(30 * time.Second):
		t.Fatalf("%s: the sign-in blocked", path)
	}
	listener.Close()
	return err, <-accepted
}

// The key file of an SSH connection or tunnel: "~", full paths, links to
// local files and second names are allowed, as are keys in ~/.ssh. Other
// forms are refused with their own message before the host is reached, and
// a file that is not a small regular file fails as a sign-in.
func TestSSHKeyFilePaths(t *testing.T) {
	f := newSSHKeyFixture(t)
	user, data := realPath(t, t.TempDir()), realPath(t, t.TempDir())
	write := func(path string) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, f.pem, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	key := write(filepath.Join(user, ".ssh", "id_ed25519"))
	other := write(filepath.Join(data, "id_other"))
	if err := os.Link(other, filepath.Join(data, "id_alias")); err != nil {
		t.Fatal(err)
	}
	large := filepath.Join(data, "large")
	if err := os.WriteFile(large, append(f.pem, make([]byte, 20000)...), 0o600); err != nil {
		t.Fatal(err)
	}
	type row struct {
		name, path string
		// want is nil for a sign-in, sshLogin for a failed one, or a refusal.
		want error
	}
	rows := []row{
		{"a key in the user's .ssh", "~/.ssh/id_ed25519", nil},
		{"a full path", key, nil},
		{"a second name", filepath.Join(data, "id_alias"), nil},
		{"a relative path", "id_ed25519", localpath.ErrPathForm},
		{"another user's home", "~nobody/.ssh/id_ed25519", localpath.ErrPathForm},
		{"a network path", "//server/share/id_ed25519", localpath.ErrRefused},
		{"a missing file", filepath.Join(data, "missing"), sshLogin},
		{"a folder", data, sshLogin},
		{"a large file", large, sshLogin},
	}
	if mkfifo != nil {
		pipe := filepath.Join(data, "pipe")
		if err := mkfifo(pipe); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row{"a FIFO", pipe, sshLogin})
	}
	check := func(r row) {
		t.Helper()
		err, accepted := f.login(t, user, r.path)
		switch {
		case r.want == nil:
			if err != nil || !accepted {
				t.Errorf("%s: %v %t", r.name, err, accepted)
			}
		case r.want == sshLogin:
			if err != sshLogin || accepted {
				t.Errorf("%s: %v %t", r.name, err, accepted)
			}
		default:
			if !isRefusal(err, r.want) || accepted {
				t.Errorf("%s: %v %t; want %v", r.name, err, accepted, r.want)
			}
		}
	}
	for _, r := range rows {
		check(r)
	}
	symlink(t, filepath.Join(data, "loop-b"), filepath.Join(data, "loop-a"))
	symlink(t, filepath.Join(data, "loop-a"), filepath.Join(data, "loop-b"))
	for _, r := range []row{
		{"a link to a key", symlink(t, key, filepath.Join(data, "id_link")), nil},
		{"a link to a network path", symlink(t, "//server/share/id", filepath.Join(data, "id_share")), localpath.ErrRefused},
		{"a link loop", filepath.Join(data, "loop-a"), localpath.ErrLink},
	} {
		check(r)
	}
}
