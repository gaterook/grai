package localpath

import (
	"errors"
	"io/fs"
	"testing"
)

// walk resolves p without accepting a missing tail.
func (r *resolver) walk(p string, rule LinkRule) (string, error) {
	real, _, err := r.resolve(p, rule, false)
	return real, err
}

const testVolume = `\\?\Volume{0d3f2a8e-1111-2222-3333-444455556666}\`

func windowsFS() *fakeFS {
	f := newFakeFS().dir(`C:\repo`, `C:\other`, `C:\elsewhere`, `D:\dev`, `C:\loop`, `C:\Users`, `C:\Users\me`)
	f.file(`C:\other\x.db`, `C:\elsewhere\x.db`, `D:\dev\x.db`, `C:\repo\x.db`)
	f.link(`C:\repo\docs`, `\\attacker\share`)
	f.link(`C:\repo\mapped`, `Z:\data`)
	f.link(`C:\repo\rel`, `..\other`)
	f.link(`C:\repo\rooted`, `\elsewhere`)
	f.link(`C:\repo\device`, `C:\other\NUL`)
	f.link(`C:\repo\stream`, `x.db:secret`)
	f.link(`C:\repo\nt`, `\??\UNC\attacker\share`)
	f.link(`C:\repo\empty`, ``)
	f.link(`C:\loop\a`, `C:\loop\b`)
	f.link(`C:\loop\b`, `C:\loop\a`)
	// A junction shows as ModeIrregular without ModeDir.
	f.entries[`C:\dev`] = &fakeEntry{mode: fs.ModeIrregular | 0o777, target: `D:\dev`, dirAttr: true}
	f.entries[`C:\vol`] = &fakeEntry{mode: fs.ModeIrregular | 0o777, target: testVolume + `data`, dirAttr: true}
	f.entries[`C:\badvol`] = &fakeEntry{mode: fs.ModeIrregular | 0o777, target: `\\?\Volume{99999999-1111-2222-3333-444455556666}\data`, dirAttr: true}
	f.entries[testVolume+`data`] = &fakeEntry{mode: fs.ModeDir | 0o755}
	f.entries[testVolume+`data\x.db`] = &fakeEntry{mode: 0o644, nlink: 1}
	// A name-surrogate reparse point whose target cannot be read.
	f.entries[`C:\odd`] = &fakeEntry{mode: fs.ModeIrregular | 0o777, noTarget: true, dirAttr: true}
	// Cloud-file placeholders are not name surrogates: Go keeps ModeDir.
	f.entries[`C:\Users\me\OneDrive`] = &fakeEntry{mode: fs.ModeIrregular | fs.ModeDir | 0o777, noTarget: true, dirAttr: true}
	f.entries[`C:\Users\me\OneDrive\x.db`] = &fakeEntry{mode: fs.ModeIrregular | 0o666, noTarget: true}
	return f
}

func TestResolveNeverTouchesNetworkTargets(t *testing.T) {
	cases := []struct {
		path    string
		want    error
		forbid  string
		follows bool
	}{
		{`C:\repo\docs\x.db`, ErrNetworkPath, `\\`, false},
		{`C:\repo\mapped\x.db`, ErrNetworkPath, `Z:`, false},
		{`C:\repo\nt\x.db`, ErrNetworkPath, `\\`, false},
		{`C:\badvol\x.db`, ErrNetworkPath, `\\?\Volume{99999999`, false},
		{`C:\repo\device`, ErrPathForm, `C:\other\NUL`, false},
		{`C:\repo\stream`, ErrPathForm, `C:\repo\x.db:secret`, false},
		{`C:\repo\empty\x`, ErrPathForm, `C:\repo\empty\x`, false},
	}
	for _, rule := range []LinkRule{FollowLocalLinks, RefuseLinks} {
		for _, c := range cases {
			f := windowsFS()
			r := fakeResolver("windows", f, "Z", testVolume)
			got, err := r.walk(c.path, rule)
			if rule == RefuseLinks && !errors.Is(err, ErrLink) && c.path != `C:\badvol\x.db` {
				t.Errorf("RefuseLinks %q = %q, %v; want a link refusal", c.path, got, err)
				continue
			}
			if rule == FollowLocalLinks || c.path == `C:\badvol\x.db` {
				if err != c.want {
					t.Errorf("%q = %q, %v; want %v", c.path, got, err, c.want)
				}
			}
			if touched := f.touched(c.forbid); len(touched) > 0 {
				t.Errorf("%q touched %q", c.path, touched)
			}
		}
	}
}

func TestResolveFollowsLocalLinks(t *testing.T) {
	cases := map[string]string{
		`C:\repo\rel\x.db`:          `C:\other\x.db`,
		`C:\repo\rooted\x.db`:       `C:\elsewhere\x.db`,
		`C:\dev\x.db`:               `D:\dev\x.db`,
		`C:\vol\x.db`:               testVolume + `data\x.db`,
		`C:\repo\..\repo\x.db`:      `C:\repo\x.db`,
		`C:/repo/rel/./x.db`:        `C:\other\x.db`,
		`C:\Users\me\OneDrive\x.db`: `C:\Users\me\OneDrive\x.db`,
	}
	for in, want := range cases {
		got, err := fakeResolver("windows", windowsFS(), "Z", testVolume).walk(in, FollowLocalLinks)
		if err != nil || got != want {
			t.Errorf("%q = %q, %v; want %q", in, got, err, want)
		}
	}
	// Junctions are made by people and installers, never by Git or archive
	// tools, so RefuseLinks follows them; their targets are still checked.
	for _, in := range []string{`C:\dev\x.db`, `C:\vol\x.db`} {
		if got, err := fakeResolver("windows", windowsFS(), "Z", testVolume).walk(in, RefuseLinks); err != nil || got != cases[in] {
			t.Errorf("RefuseLinks %q = %q, %v", in, got, err)
		}
	}
	f := windowsFS()
	f.entries[`C:\dev`].target = `Z:\dev`
	if _, err := fakeResolver("windows", f, "Z", testVolume).walk(`C:\dev\x.db`, RefuseLinks); err != ErrNetworkPath {
		t.Errorf("a junction to a mapped network drive: %v", err)
	}
}

func TestResolveRefusesWhatItCannotCheck(t *testing.T) {
	f := windowsFS()
	if _, err := fakeResolver("windows", f, "").walk(`C:\odd\x.db`, FollowLocalLinks); !errors.Is(err, ErrLink) {
		t.Errorf("an unreadable name surrogate: %v", err)
	}
	_, err := fakeResolver("windows", windowsFS(), "").walk(`C:\loop\a\x.db`, FollowLocalLinks)
	var le *LinkError
	if !errors.As(err, &le) {
		t.Fatalf("a link loop: %v", err)
	}
	if _, err := fakeResolver("windows", windowsFS(), "").walk(`C:\repo\missing\x.db`, FollowLocalLinks); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing folder: %v", err)
	}
	got, missing, err := fakeResolver("windows", windowsFS(), "").resolve(`C:\repo\rel\new\..\y.db`, FollowLocalLinks, true)
	if err != nil || !missing || got != `C:\other\y.db` {
		t.Errorf("a missing tail: %q %v %v", got, missing, err)
	}
	// A refused symlink names where the path leads.
	_, err = fakeResolver("windows", windowsFS(), "").walk(`C:\repo\rel\x.db`, RefuseLinks)
	if !errors.As(err, &le) || le.Link != `C:\repo\rel` || le.Real != `C:\other\x.db` {
		t.Errorf("RefuseLinks on a Windows symlink: %#v", err)
	}
}

// posixFS models macOS: /var is a root-owned link in the root-owned "/".
func posixFS() *fakeFS {
	f := newFakeFS().dir("/private", "/private/var", "/Users", "/Users/me", "/Users/me/real", "/opt", "/opt/shared", "/opt/sticky", "/opt/mine")
	f.entries["/"] = &fakeEntry{mode: fs.ModeDir | 0o755, uid: 0}
	for _, d := range []string{"/private", "/private/var", "/Users", "/opt"} {
		f.entries[d].uid = 0
	}
	f.file("/private/var/x", "/Users/me/real/x", "/opt/target")
	f.link("/var", "private/var").uid = 0
	f.link("/Users/me/link", "real")
	f.link("/Users/me/file", "real/x")
	f.link("/Users/me/net", "//server/share")
	f.link("/Users/me/abs", "/Users/me/real")
	// Root-owned links in a folder others may write to.
	f.entries["/opt/shared"].uid, f.entries["/opt/shared"].mode = 0, fs.ModeDir|0o777
	f.link("/opt/shared/l", "/opt/target").uid = 0
	f.entries["/opt/sticky"].uid, f.entries["/opt/sticky"].mode = 0, fs.ModeDir|fs.ModeSticky|0o777
	f.link("/opt/sticky/l", "/opt/target").uid = 0
	// A root-owned link in a folder this user owns.
	f.link("/opt/mine/l", "/opt/target").uid = 0
	f.link("/opt/rootlink", "/opt/target").uid = 0
	// A link this user owns in a root-owned folder.
	f.link("/opt/userlink", "/opt/target")
	return f
}

func TestResolveLinkOwnership(t *testing.T) {
	type row struct {
		path string
		euid int
		ok   bool
		want string
	}
	rows := []row{
		{"/var/x", 501, true, "/private/var/x"},
		{"/opt/rootlink", 501, true, "/opt/target"},
		{"/opt/sticky/l", 501, true, "/opt/target"},
		{"/opt/shared/l", 501, false, "/opt/target"},
		{"/opt/mine/l", 501, false, "/opt/target"},
		{"/opt/userlink", 501, false, "/opt/target"},
		{"/Users/me/link/x", 501, false, "/Users/me/real/x"},
		{"/Users/me/file", 501, false, "/Users/me/real/x"},
		{"/Users/me/abs/x", 501, false, "/Users/me/real/x"},
		// Running as root, every link could be the user's.
		{"/var/x", 0, false, "/private/var/x"},
	}
	for _, goos := range []string{"darwin", "linux"} {
		for _, c := range rows {
			r := fakeResolver(goos, posixFS(), "")
			r.euid = c.euid
			got, _, err := r.resolve(c.path, RefuseLinks, false)
			if c.ok {
				if err != nil || got != c.want {
					t.Errorf("%s euid %d %q = %q, %v; want %q", goos, c.euid, c.path, got, err, c.want)
				}
				continue
			}
			var le *LinkError
			if !errors.As(err, &le) || le.Real != c.want {
				t.Errorf("%s euid %d %q = %q, %#v; want a link refusal naming %q", goos, c.euid, c.path, got, err, c.want)
			}
			if got, err := r.walk(c.path, FollowLocalLinks); err != nil || got != c.want {
				t.Errorf("FollowLocalLinks %q = %q, %v", c.path, got, err)
			}
		}
	}
	// Windows has no owners to trust: symlinks are refused.
	f := newFakeFS().dir(`C:\a`).file(`C:\a\x`)
	f.link(`C:\l`, `C:\a`).uid = 0
	if _, _, err := fakeResolver("windows", f, "").resolve(`C:\l\x`, RefuseLinks, false); !errors.Is(err, ErrLink) {
		t.Errorf("a Windows symlink under RefuseLinks: %v", err)
	}
}

func TestResolvePOSIXTargets(t *testing.T) {
	f := posixFS()
	if _, _, err := fakeResolver("darwin", f, "").resolve("/Users/me/net/x", FollowLocalLinks, false); err != ErrPathForm {
		t.Errorf("a link to //server: %v", err)
	}
	if touched := f.touched("//server"); len(touched) > 0 {
		t.Errorf("touched %q", touched)
	}
	if _, _, err := fakeResolver("darwin", posixFS(), "").resolve("rel/x", FollowLocalLinks, false); err != ErrPathForm {
		t.Errorf("a relative path: %v", err)
	}
}

// The exported Resolve checks the path before any file-system call.
func TestResolveChecksFirst(t *testing.T) {
	f := newFakeFS()
	saved := fsys
	fsys = f
	defer func() { fsys = saved }()
	for _, p := range []string{"//server/share/x.db", `\\server\share\x.db`, "rel/x.db", "~/x.db", ""} {
		if _, err := Resolve(p, FollowLocalLinks); !errors.Is(err, ErrRefused) {
			t.Errorf("Resolve(%q) = %v", p, err)
		}
	}
	if len(f.calls) != 0 {
		t.Fatalf("file-system calls before the check: %q", f.calls)
	}
}
