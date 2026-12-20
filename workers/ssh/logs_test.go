package ssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
	"github.com/pkg/sftp"
	crypto "golang.org/x/crypto/ssh"
)

type fixture struct {
	conn    gpp.ConnectionConfig
	cfg     obj
	session worker.Session
	root    string
	reads   atomic.Int32
	// Options set these before the server starts. tap wraps each SFTP
	// session's stream; serve, when set, serves it in place of sftp.Server;
	// sessions refuses a session channel while that many are open on the
	// connection, as OpenSSH's MaxSessions does; linger keeps a finished
	// session counted until the client has closed its channel too, and this
	// long after, as OpenSSH frees it on a later pass of its loop; delay holds
	// each session channel this long before accepting it.
	tap      func(io.ReadWriteCloser) io.ReadWriteCloser
	serve    func(io.ReadWriteCloser)
	sessions int32
	linger   time.Duration
	delay    time.Duration
}

func server(t *testing.T, command func(string, crypto.Channel) uint32, options ...func(*fixture)) *fixture {
	t.Helper()
	dir := t.TempDir()
	root, e := filepath.EvalSymlinks(dir)
	if e != nil {
		t.Fatal(e)
	}
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	key, e := crypto.NewSignerFromKey(private)
	if e != nil {
		t.Fatal(e)
	}
	cfg := &crypto.ServerConfig{PasswordCallback: func(m crypto.ConnMetadata, b []byte) (*crypto.Permissions, error) {
		if m.User() != "tester" || string(b) != "test-only" {
			return nil, errors.New("invalid password")
		}
		return nil, nil
	}}
	cfg.AddHostKey(key)
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { listener.Close() })
	f := &fixture{root: root}
	for _, option := range options {
		option(f)
	}
	go func() {
		for {
			conn, e := listener.Accept()
			if e != nil {
				return
			}
			go func() {
				defer conn.Close()
				srv, chans, reqs, e := crypto.NewServerConn(conn, cfg)
				if e != nil {
					return
				}
				defer srv.Close()
				go crypto.DiscardRequests(reqs)
				var open atomic.Int32
				for ch := range chans {
					if ch.ChannelType() != "session" {
						ch.Reject(crypto.UnknownChannelType, "no")
						continue
					}
					if f.sessions > 0 && open.Load() >= f.sessions {
						ch.Reject(crypto.Prohibited, "open failed")
						continue
					}
					time.Sleep(f.delay)
					stream, requests, e := ch.Accept()
					if e != nil {
						return
					}
					open.Add(1)
					go func() {
						defer func() {
							if f.linger == 0 {
								// Free the session before the client sees the channel close.
								open.Add(-1)
								stream.Close()
								return
							}
							stream.Close()
							for range requests {
							}
							time.Sleep(f.linger)
							open.Add(-1)
						}()
						for req := range requests {
							var v struct{ Value string }
							crypto.Unmarshal(req.Payload, &v)
							switch {
							case req.Type == "subsystem" && v.Value == "sftp":
								req.Reply(true, nil)
								var rw io.ReadWriteCloser = stream
								if f.tap != nil {
									rw = f.tap(stream)
								}
								if f.serve != nil {
									f.serve(rw)
									return
								}
								fs, e := sftp.NewServer(rw)
								if e != nil {
									return
								}
								defer fs.Close()
								fs.Serve()
								return
							case req.Type == "exec" && command != nil:
								req.Reply(true, nil)
								code := command(v.Value, stream)
								stream.SendRequest("exit-status", false, crypto.Marshal(&struct{ Code uint32 }{code}))
								return
							default:
								req.Reply(false, nil)
							}
						}
					}()
				}
			}()
		}
	}()
	f.cfg = obj{"connection": obj{"host": "127.0.0.1", "username": "tester", "port": listener.Addr().(*net.TCPAddr).Port}, "credentials": obj{"method": "password"}, "hostKeys": obj{"pinned": []string{strings.TrimSpace(string(crypto.MarshalAuthorizedKey(key.PublicKey())))}}, "logs": obj{"root": root, "allowedFiles": []string{"a.log", "b.log"}}}
	f.conn = gpp.ConnectionConfig{ID: "id", Type: "ssh-logs", Version: 1, Config: raw(f.cfg)}
	handles := map[string]json.RawMessage{}
	f.session = worker.Session{
		Secret: func(_ context.Context, k string) (string, error) {
			f.reads.Add(1)
			if k != "/credentials/password" {
				return "", denied
			}
			return "test-only", nil
		},
		Dial: func(ctx context.Context, a string) (net.Conn, error) {
			if a != listener.Addr().String() {
				return nil, denied
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", a)
		},
		Mask: func(_ context.Context, b json.RawMessage) (json.RawMessage, error) {
			return bytes.ReplaceAll(b, []byte("PRIVATE"), []byte("***")), nil
		},
		Seal: func(_ context.Context, key string, b json.RawMessage, _ int64) (string, error) {
			id := fmt.Sprint(len(handles))
			handles[key+id] = b
			return id, nil
		},
		Open: func(_ context.Context, key, id string) (json.RawMessage, error) { return handles[key+id], nil },
	}
	return f
}
func TestSSHLogs(t *testing.T) {
	f := server(t, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	for k, v := range map[string]string{"a.log": "2026-10-25T12:00:00Z INFO first\n2026-10-25T12:01:00Z WARN second PRIVATE\n2026-10-25T12:02:00Z ERROR third\n", "b.log": "{\"timestamp\":\"2026-10-25T12:03:00Z\",\"level\":\"error\",\"message\":\"PRIVATE failed\"}\n"} {
		if e := os.WriteFile(filepath.Join(f.root, k), []byte(v), 0600); e != nil {
			t.Fatal(e)
		}
	}
	d := workertest.Track(Drivers())["ssh-logs"]
	test := gpp.TestParams{Connection: f.conn}
	delete(f.cfg, "hostKeys")
	test.Connection.Config = raw(f.cfg)
	if v := d.Test(ctx, f.session, test); v.NeedsConfirmation == nil || f.reads.Load() != 0 {
		t.Fatalf("untrusted host %+v", v)
	}
	test.Connection = f.conn
	if v := d.Test(ctx, f.session, test); !v.OK {
		t.Fatalf("trusted %+v", v.Error)
	}
	if h := d.Health(ctx, f.session, test); h.State != "HEALTHY" {
		t.Fatal(h)
	}
	if v := d.BrowseFiles(ctx, f.session, gpp.BrowseFilesParams{Connection: f.conn, Path: f.root}); !v.OK || !strings.Contains(string(v.Details), "a.log") {
		t.Fatal(v)
	}
	call := func(tool string, args obj) (obj, error) {
		p := gpp.ExecuteParams{Connection: f.conn, Tool: tool, Arguments: raw(args)}
		v, e := d.Execute(ctx, f.session, p)
		if e != nil {
			return nil, e
		}
		if bytes.Contains(v.StructuredContent, []byte("PRIVATE")) {
			t.Fatal("secret")
		}
		var result obj
		e = json.Unmarshal(v.StructuredContent, &result)
		return result, e
	}
	run := func(tool string, args obj) obj {
		t.Helper()
		v, e := call(tool, args)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	if v := run(logList, obj{"query": "a[.]log", "matchMode": "regex"}); len(v["files"].([]any)) != 1 {
		t.Fatal(v)
	}
	a := obj{"file": "a.log", "maxLines": 1}
	v := run(logRead, a)
	if !strings.Contains(string(raw(v["lines"])), "first") || v["nextCursor"] == nil {
		t.Fatal(v)
	}
	a["cursor"] = v["nextCursor"]
	next := run(logRead, a)
	if !strings.Contains(string(raw(next["lines"])), "second ***") {
		t.Fatal(next)
	}
	if v := run(logRead, obj{"file": "a.log", "tail": true, "maxLines": 1}); !strings.Contains(string(raw(v["lines"])), "third") {
		t.Fatal(v)
	}
	if v := run(logSearch, obj{"levels": []string{"ERROR"}, "from": "2026-10-25T12:00:00Z", "to": "2026-10-25T12:04:00Z"}); len(v["lines"].([]any)) != 2 {
		t.Fatal(v)
	}
	if v := run(logSearch, obj{"query": "PRIVATE"}); len(v["lines"].([]any)) != 0 {
		t.Fatal("raw search leak")
	}
	if _, e := call(logRead, obj{"file": "../a.log"}); e == nil {
		t.Fatal("traversal")
	}
	os.WriteFile(filepath.Join(f.root, "a.log"), []byte("changed"), 0600)
	if _, e := call(logRead, a); e != changed {
		t.Fatalf("rotation: %v", e)
	}
	os.Remove(filepath.Join(f.root, "a.log"))
	if e := os.Symlink("b.log", filepath.Join(f.root, "a.log")); e == nil {
		if _, e := call(logRead, obj{"file": "a.log"}); e != unreadable {
			t.Fatal("symlink")
		}
	}
}
