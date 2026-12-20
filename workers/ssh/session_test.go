package ssh

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/pkg/sftp"
)

// SFTP packet types the tests look at.
const (
	sftpOpen  = 3
	sftpFstat = 8
	sftpAttrs = 105
)

// sftpTap hands the client's SFTP packets to the server one at a time and
// calls before with the packet's type and path (OPEN, LSTAT, REALPATH and
// STAT; "" for the others) just before the server reads it. owner, when set
// and ok, is the owner the server reports for an open file (FSTAT).
type sftpTap struct {
	io.ReadWriteCloser
	before  func(kind byte, name string)
	owner   func() (uid uint32, ok bool)
	pending []byte
	mu      sync.Mutex
	fstat   map[uint32]bool
}

func (t *sftpTap) Read(p []byte) (int, error) {
	if len(t.pending) == 0 {
		var head [4]byte
		if _, e := io.ReadFull(t.ReadWriteCloser, head[:]); e != nil {
			return 0, e
		}
		body := make([]byte, binary.BigEndian.Uint32(head[:]))
		if _, e := io.ReadFull(t.ReadWriteCloser, body); e != nil {
			return 0, e
		}
		name := ""
		if len(body) >= 9 && slices.Contains([]byte{3, 7, 16, 17}, body[0]) {
			if n := int(binary.BigEndian.Uint32(body[5:9])); n <= len(body)-9 {
				name = string(body[9 : 9+n])
			}
		}
		if len(body) >= 5 && body[0] == sftpFstat {
			t.mu.Lock()
			if t.fstat == nil {
				t.fstat = map[uint32]bool{}
			}
			t.fstat[binary.BigEndian.Uint32(body[1:5])] = true
			t.mu.Unlock()
		}
		if len(body) > 0 && t.before != nil {
			t.before(body[0], name)
		}
		t.pending = append(head[:], body...)
	}
	n := copy(p, t.pending)
	t.pending = t.pending[n:]
	return n, nil
}

// Write gives an FSTAT answer the owner. The server writes the head of every
// answer, attributes included, at once.
func (t *sftpTap) Write(p []byte) (int, error) {
	if t.owner != nil && len(p) >= 13 && p[4] == sftpAttrs {
		t.mu.Lock()
		id := binary.BigEndian.Uint32(p[5:9])
		fstat := t.fstat[id]
		delete(t.fstat, id)
		t.mu.Unlock()
		at := 13
		if flags := binary.BigEndian.Uint32(p[9:13]); flags&1 != 0 {
			at += 8
		}
		if uid, ok := t.owner(); fstat && ok && len(p) >= at+4 && binary.BigEndian.Uint32(p[9:13])&2 != 0 {
			p = slices.Clone(p)
			binary.BigEndian.PutUint32(p[at:], uid)
		}
	}
	return t.ReadWriteCloser.Write(p)
}

func TestLogReadRefusesAFileSwappedInForTheOpen(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	stamp := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		name, decoy, secret string
		rootOwned, keepLink bool
		want                error
	}{
		{name: "a larger file", decoy: "decoy line\n", secret: strings.Repeat("SHADOW root:$6$salt$hash:19000:0:99999:7:::\n", 4), want: changed},
		{name: "same size and time, another owner", decoy: "decoy line one\n", secret: "SHADOW line 02\n", rootOwned: true, want: changed},
		{name: "the link left in place", decoy: "decoy line\n", secret: strings.Repeat("SHADOW entry\n", 4), keepLink: true, want: unreadable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secret := filepath.Join(t.TempDir(), "secret")
			var state atomic.Int32
			var target string
			f := server(t, nil, func(f *fixture) {
				target = filepath.Join(f.root, "a.log")
				f.tap = func(rw io.ReadWriteCloser) io.ReadWriteCloser {
					// Another user who can write the log folder replaces the
					// log with a link for the moment of the open, then puts it back.
					tap := &sftpTap{ReadWriteCloser: rw, before: func(kind byte, name string) {
						switch {
						case state.Load() == 0 && kind == sftpOpen && name == target:
							if os.Rename(target, target+".real") != nil || os.Symlink(secret, target) != nil {
								t.Error("swap")
							}
							state.Store(1)
						case state.Load() == 1 && !tc.keepLink:
							os.Remove(target)
							os.Rename(target+".real", target)
							state.Store(2)
						}
					}}
					if tc.rootOwned {
						// The file opened through the link belongs to root.
						tap.owner = func() (uint32, bool) { return 0, state.Load() > 0 }
					}
					return tap
				}
			})
			for name, body := range map[string]string{target: tc.decoy, secret: tc.secret} {
				if e := os.WriteFile(name, []byte(body), 0600); e != nil {
					t.Fatal(e)
				}
				os.Chtimes(name, stamp, stamp)
			}
			d := Drivers()["ssh-logs"]
			v, e := d.Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: logRead, Arguments: raw(obj{"file": "a.log"})})
			if state.Load() == 0 {
				t.Fatal("the open was not seen")
			}
			if strings.Contains(string(v.StructuredContent), "SHADOW") || e != tc.want {
				t.Fatalf("read %s, error %v", v.StructuredContent, e)
			}
		})
	}
}

func TestLogReadAcceptsAGrowingLog(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var grown atomic.Int32
	f := server(t, nil, func(f *fixture) {
		target := filepath.Join(f.root, "a.log")
		f.tap = func(rw io.ReadWriteCloser) io.ReadWriteCloser {
			// The application appends a line before every request that
			// follows the open, including the checks around it.
			return &sftpTap{ReadWriteCloser: rw, before: func(kind byte, name string) {
				if grown.Load() == 0 && !(kind == sftpOpen && name == target) || grown.Load() >= 12 {
					return
				}
				if w, e := os.OpenFile(target, os.O_APPEND|os.O_WRONLY, 0); e == nil {
					fmt.Fprintf(w, "2026-10-25T12:00:%02dZ INFO appended\n", grown.Add(1))
					w.Close()
				}
			}}
		}
	})
	if e := os.WriteFile(filepath.Join(f.root, "a.log"), []byte("2026-10-25T12:00:00Z INFO first\n"), 0600); e != nil {
		t.Fatal(e)
	}
	v, e := Drivers()["ssh-logs"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: logRead, Arguments: raw(obj{"file": "a.log"})})
	if e != nil || !strings.Contains(string(v.StructuredContent), "INFO first") || grown.Load() < 4 {
		t.Fatalf("a growing log: %v, %d appends, %s", e, grown.Load(), v.StructuredContent)
	}
}

// statInfo is what SFTP reports for a file: os.FileInfo over sftp.FileStat.
type statInfo struct{ sftp.FileStat }

func (s statInfo) Name() string       { return "a.log" }
func (s statInfo) Size() int64        { return int64(s.FileStat.Size) }
func (s statInfo) Mode() os.FileMode  { return os.FileMode(s.FileStat.Mode & 0777) }
func (s statInfo) ModTime() time.Time { return time.Unix(int64(s.Mtime), 0) }
func (s statInfo) IsDir() bool        { return false }
func (s statInfo) Sys() any           { return &s.FileStat }

type plainInfo struct{ statInfo }

func (plainInfo) Sys() any { return nil }

func TestSameFile(t *testing.T) {
	log := sftp.FileStat{Size: 100, Mode: 0100640, Mtime: 1000, UID: 0, GID: 4}
	with := func(change func(*sftp.FileStat)) os.FileInfo {
		v := log
		change(&v)
		return statInfo{v}
	}
	same := func(*sftp.FileStat) {}
	for _, tc := range []struct {
		name               string
		first, named, last os.FileInfo
		want               bool
	}{
		{"unchanged", with(same), with(same), with(same), true},
		{"appended between the reads", with(same), with(func(v *sftp.FileStat) { v.Size, v.Mtime = 120, 1001 }), with(func(v *sftp.FileStat) { v.Size, v.Mtime = 130, 1001 }), true},
		{"other permissions at the path", with(same), with(func(v *sftp.FileStat) { v.Mode = 0100600 }), with(same), true},
		{"the handle changed permissions", with(same), with(same), with(func(v *sftp.FileStat) { v.Mode = 0100600 }), false},
		{"another owner at the path", with(same), with(func(v *sftp.FileStat) { v.UID = 1000 }), with(same), false},
		{"another group at the path", with(same), with(func(v *sftp.FileStat) { v.GID = 1000 }), with(same), false},
		{"a link at the path", with(same), with(func(v *sftp.FileStat) { v.Mode = 0120640 }), with(same), false},
		{"a folder at the path", with(same), with(func(v *sftp.FileStat) { v.Mode = 040640 }), with(same), false},
		{"the handle changed owner", with(same), with(same), with(func(v *sftp.FileStat) { v.UID = 1000 }), false},
		{"the handle changed group", with(same), with(same), with(func(v *sftp.FileStat) { v.GID = 1000 }), false},
		{"the handle took the path's owner", with(same), with(func(v *sftp.FileStat) { v.UID = 1000 }), with(func(v *sftp.FileStat) { v.UID = 1000 }), false},
		{"the handle took the path's group", with(same), with(func(v *sftp.FileStat) { v.GID = 1000 }), with(func(v *sftp.FileStat) { v.GID = 1000 }), false},
		{"smaller at the path than the handle", with(same), with(func(v *sftp.FileStat) { v.Size = 99 }), with(same), false},
		{"the handle shrank after the path", with(same), with(same), with(func(v *sftp.FileStat) { v.Size = 99 }), false},
		{"older at the path than the handle", with(same), with(func(v *sftp.FileStat) { v.Mtime = 999 }), with(same), false},
		{"the handle older after the path", with(same), with(same), with(func(v *sftp.FileStat) { v.Mtime = 999 }), false},
		{"no SFTP attributes for the handle", plainInfo{statInfo{log}}, with(same), with(same), false},
		{"no SFTP attributes for the path", with(same), plainInfo{statInfo{log}}, with(same), false},
		{"no SFTP attributes the second time", with(same), with(same), plainInfo{statInfo{log}}, false},
	} {
		if got := sameFile(tc.first, tc.named, tc.last); got != tc.want {
			t.Errorf("%s: sameFile = %v", tc.name, got)
		}
	}
}

// entry is one name of a listing a test server makes up.
type entry struct {
	name string
	dir  bool
}

func (e entry) Name() string { return e.name }
func (e entry) Size() int64  { return 1 }
func (e entry) Mode() os.FileMode {
	if e.dir {
		return os.ModeDir | 0755
	}
	return 0644
}
func (e entry) ModTime() time.Time { return time.Unix(1, 0) }
func (e entry) IsDir() bool        { return e.dir }
func (e entry) Sys() any           { return nil }

// endless is a folder listing that does not end: the client alone decides
// when it has read enough. It stops after limit entries only so that a
// broken bound fails the test rather than the machine.
type endless struct {
	served *atomic.Int64
	limit  int64
}

func (l endless) ListAt(out []os.FileInfo, offset int64) (int, error) {
	if offset >= l.limit {
		return 0, io.EOF
	}
	for i := range out {
		out[i] = entry{name: fmt.Sprintf("f%08d", offset+int64(i))}
	}
	l.served.Add(int64(len(out)))
	return len(out), nil
}

// folder answers a stat: every path is a folder.
type folder struct{}

func (folder) ListAt(out []os.FileInfo, offset int64) (int, error) {
	if offset > 0 || len(out) == 0 {
		return 0, io.EOF
	}
	out[0] = entry{name: "srv", dir: true}
	return 1, io.EOF
}

// hostile is an SFTP server whose every folder lists without end.
type hostile struct{ listing endless }

func (h hostile) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	if r.Method == "List" {
		return h.listing, nil
	}
	return folder{}, nil
}
func (hostile) Fileread(*sftp.Request) (io.ReaderAt, error)  { return nil, os.ErrPermission }
func (hostile) Filewrite(*sftp.Request) (io.WriterAt, error) { return nil, os.ErrPermission }
func (hostile) Filecmd(*sftp.Request) error                  { return os.ErrPermission }

// counted counts what the server writes.
type counted struct {
	io.ReadWriteCloser
	n *atomic.Int64
}

func (c counted) Write(p []byte) (int, error) {
	c.n.Add(int64(len(p)))
	return c.ReadWriteCloser.Write(p)
}

func TestListingsStopAtTheirBudget(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	var served, sent atomic.Int64
	f := server(t, nil, func(f *fixture) {
		f.tap = func(rw io.ReadWriteCloser) io.ReadWriteCloser { return counted{rw, &sent} }
		f.serve = func(rw io.ReadWriteCloser) {
			// About 113 bytes an entry: the limit is four times the budget.
			h := hostile{endless{served: &served, limit: 600_000}}
			fs := sftp.NewRequestServer(rw, sftp.Handlers{FileGet: h, FilePut: h, FileCmd: h, FileList: h})
			fs.Serve()
			fs.Close()
		}
	})
	f.conn.Type, f.conn.Name = "ssh", "test"
	v, e := Drivers()["ssh"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: listTool, Arguments: raw(obj{"path": "/srv"})})
	var out struct {
		Entries         []obj
		Truncated       bool
		TruncatedReason string
	}
	if e != nil || json.Unmarshal(v.StructuredContent, &out) != nil || !v.Truncated || v.TruncatedReason != "scan_limit" || !out.Truncated || out.TruncatedReason != "scan_limit" || len(out.Entries) != 1000 {
		t.Fatalf("an endless listing: %v, truncated %v (%s), %d entries", e, out.Truncated, out.TruncatedReason, len(out.Entries))
	}
	if n := sent.Load(); n > listBudget+1<<20 || served.Load() >= 600_000 {
		t.Fatalf("ssh_list_dir read %d bytes, %d entries of an endless listing", n, served.Load())
	}
	// The log folder browser lists the same way.
	sent.Store(0)
	logs := f.conn
	logs.Type = "ssh-logs"
	b := Drivers()["ssh-logs"].BrowseFiles(ctx, f.session, gpp.BrowseFilesParams{Connection: logs, Path: "/srv"})
	var list struct {
		Entries   []obj
		Truncated bool
	}
	if !b.OK || json.Unmarshal(b.Details, &list) != nil || !list.Truncated || len(list.Entries) != 1000 {
		t.Fatalf("an endless log folder: %+v", b.Error)
	}
	if n := sent.Load(); n > listBudget+1<<20 {
		t.Fatalf("the log browser read %d bytes of an endless listing", n)
	}
}

func TestListingWithinTheBudgetIsWhole(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var served atomic.Int64
	f := server(t, nil, func(f *fixture) {
		f.serve = func(rw io.ReadWriteCloser) {
			h := hostile{endless{served: &served, limit: 500}}
			fs := sftp.NewRequestServer(rw, sftp.Handlers{FileGet: h, FilePut: h, FileCmd: h, FileList: h})
			fs.Serve()
			fs.Close()
		}
	})
	f.conn.Type, f.conn.Name = "ssh", "test"
	v, e := Drivers()["ssh"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: listTool, Arguments: raw(obj{"path": "/srv"})})
	var out struct {
		Entries   []obj
		Truncated bool
	}
	if e != nil || json.Unmarshal(v.StructuredContent, &out) != nil || out.Truncated || v.Truncated || len(out.Entries) != 500 {
		t.Fatalf("a listing within the budget: %v, truncated %v, %d entries", e, out.Truncated, len(out.Entries))
	}
}

// The meter counts only while a listing is armed.
func TestMeter(t *testing.T) {
	m := &meter{Reader: strings.NewReader(strings.Repeat("x", 1000))}
	buf := make([]byte, 30)
	m.Read(buf)
	stopped := 0
	m.arm(40, func() { stopped++ })
	m.Read(buf)
	if m.disarm() || stopped != 0 {
		t.Fatal("30 bytes of 40")
	}
	m.arm(40, func() { stopped++ })
	m.Read(buf)
	m.Read(buf)
	m.Read(buf)
	if !m.disarm() || stopped != 1 {
		t.Fatalf("past the budget: stopped %d times", stopped)
	}
	m.arm(40, func() { stopped++ })
	if m.disarm() || stopped != 1 {
		t.Fatal("a new listing starts afresh")
	}
}
