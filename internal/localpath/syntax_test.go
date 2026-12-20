package localpath

import (
	"errors"
	"strings"
	"testing"
)

func TestCheckSyntaxWindows(t *testing.T) {
	network := []string{
		`\\s\sh\x.db`, `//s/sh/x.db`, `\/s/sh/x.db`, `/\s\sh\x.db`,
		`\\?\C:\x.db`, `\\?\UNC\s\sh\x.db`, `\\.\C:\x.db`, `\\.\pipe\p`,
		`\??\C:\x.db`, `\??\UNC\s\sh\x.db`, `/??/UNC/s/sh/x`, `\??\c:\x.db`,
		`\\s@SSL\DavWWWRoot\x.db`, `\\wsl$\Ubuntu\x.db`, `\\wsl.localhost\Ubuntu\x.db`,
		`\\?\Volume{0d3f2a8e-1111-2222-3333-444455556666}\x.db`,
	}
	form := []string{
		`C:\x\NUL`, `C:\x\nul.db`, `C:\x\COM1.sqlite`, `C:\x\com0`, `C:\x\LPT9.txt`, `C:\x\LPT¹`, `C:\x\com³.db`,
		`C:\x\CONIN$`, `C:\x\conout$.log`, `C:\x\AUX`, `C:\x\prn.x.y`, `C:\x\CON .txt`, `C:\NUL\x.db`,
		`C:\x\db.sqlite:s`, `C:\x\db::$DATA`, `C:\x:y\z`, `C:x.db`, `\x.db`, `x.db`, `..\x.db`, `~\x.db`,
		`C:\x\f.`, `C:\x\f `, `C:\x\dir.\f`, `C:\x\a*b`, `C:\x\a?b`, `C:\x\a"b`, `C:\x\a|b`, `C:\x\a<b`, `C:\x\a>b`,
		"C:\\x\\a\x01b", "C:\\x\\a\x7fb", "C:\\x\\a\nb", "C:\\x\\a\x00b", `1:\x`, `CC:\x`,
	}
	ok := []string{
		`C:\Users\me\app.db`, `D:\a b\c.sqlite`, `c:/Users/me/app.db`, `C:\`, `C:\x\.\y\..\z.db`,
		`C:\x\console.db`, `C:\x\COM10`, `C:\x\LPT`, `C:\x\nul_x.db`, `C:\x\conin.db`, `C:\x\.hidden`,
		`C:\café\naïve.db`, `C:\x\a b c.db`, `C:\x\\y.db`,
	}
	for _, p := range network {
		if err := CheckSyntax("windows", p); err != ErrNetworkPath {
			t.Errorf("CheckSyntax(windows, %q) = %v, want ErrNetworkPath", p, err)
		}
	}
	for _, p := range form {
		if err := CheckSyntax("windows", p); err != ErrPathForm {
			t.Errorf("CheckSyntax(windows, %q) = %v, want ErrPathForm", p, err)
		}
	}
	for _, p := range ok {
		if err := CheckSyntax("windows", p); err != nil {
			t.Errorf("CheckSyntax(windows, %q) = %v, want nil", p, err)
		}
	}
}

func TestCheckSyntaxPOSIX(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		for _, p := range []string{"/home/me/app.db", "/", `/a\b/c.db`, "/Users/me/a b.db", "/x/NUL", "/x/a:b", "/x/a*?.db"} {
			if err := CheckSyntax(goos, p); err != nil {
				t.Errorf("CheckSyntax(%s, %q) = %v", goos, p, err)
			}
		}
		for _, p := range []string{"//s/x", "//server/share/x.db", "///x", "rel.db", "./x.db", "~/x.db", `\\s\x`, `C:\x.db`, "", "/a\x00b", "/a\nb", "/a\x1fb", "/a\x7fb"} {
			if err := CheckSyntax(goos, p); err != ErrPathForm {
				t.Errorf("CheckSyntax(%s, %q) = %v, want ErrPathForm", goos, p, err)
			}
		}
	}
}

func TestCheckSyntaxLength(t *testing.T) {
	long := "/" + strings.Repeat("a", maxPathBytes-1)
	if err := CheckSyntax("linux", long); err != nil {
		t.Fatalf("a path of %d bytes: %v", len(long), err)
	}
	if err := CheckSyntax("linux", long+"a"); err != ErrPathForm {
		t.Fatalf("a path of %d bytes: %v", len(long)+1, err)
	}
	if err := CheckSyntax("windows", `C:\`+strings.Repeat("a", maxPathBytes)); err != ErrPathForm {
		t.Fatalf("an overlong Windows path: %v", err)
	}
}

func TestExpandHome(t *testing.T) {
	cases := []struct {
		goos, p, home, want string
		err                 error
	}{
		{"linux", "~", "/home/me", "/home/me", nil},
		{"linux", "~/x.db", "/home/me", "/home/me/x.db", nil},
		{"linux", "~/x.db", "/home/me/", "/home/me/x.db", nil},
		{"linux", "~/", "/home/me", "/home/me/", nil},
		{"linux", `~\x.db`, "/home/me", "", ErrPathForm},
		{"linux", "~user/x", "/home/me", "", ErrPathForm},
		{"linux", "~/x", "", "", ErrPathForm},
		{"linux", "~/x", "relative", "", ErrPathForm},
		{"linux", "/abs/x", "", "/abs/x", nil},
		{"linux", "rel/~x", "/home/me", "rel/~x", nil},
		{"darwin", "~/Library/x", "/Users/me", "/Users/me/Library/x", nil},
		{"windows", `~\x.db`, `C:\Users\me`, `C:\Users\me\x.db`, nil},
		{"windows", `~/x.db`, `C:\Users\me`, `C:\Users\me\x.db`, nil},
		{"windows", `~`, `C:\Users\me`, `C:\Users\me`, nil},
		{"windows", `~admin\x`, `C:\Users\me`, "", ErrPathForm},
		{"windows", `~\x`, `\\server\home\me`, "", ErrPathForm},
	}
	for _, c := range cases {
		got, err := expandHome(c.goos, c.p, c.home)
		if got != c.want || err != c.err {
			t.Errorf("expandHome(%s, %q, %q) = %q, %v; want %q, %v", c.goos, c.p, c.home, got, err, c.want, c.err)
		}
	}
}

func TestClassifyDosTarget(t *testing.T) {
	cases := []struct {
		target string
		kind   dosKind
		next   string
	}{
		{`\Device\HarddiskVolume3`, dosLocal, ""},
		{`\Device\Harddisk2\DP(1)0-0+5`, dosLocal, ""},
		{`\Device\CdRom0`, dosLocal, ""},
		{`\Device\Floppy0`, dosLocal, ""},
		{`\Device\RamDisk0`, dosLocal, ""},
		{`\device\harddiskvolume1`, dosLocal, ""},
		{`\Device\LanmanRedirector\;Z:0000000000012345\s\sh`, dosRemote, ""},
		{`\Device\Mup\;LanmanRedirector\;Z:000\s\sh`, dosRemote, ""},
		{`\??\UNC\s\sh`, dosRemote, ""},
		{`\DosDevices\UNC\s\sh`, dosRemote, ""},
		{`\Device\WebDavRedirector\s\DavWWWRoot`, dosRemote, ""},
		{`\Device\RdpDr\;Z:1\tsclient\C`, dosRemote, ""},
		{`\Device\P9Rdr\;W:1\wsl.localhost\Ubuntu`, dosRemote, ""},
		{`\Device\NfsRdr\;N:1\s\export`, dosRemote, ""},
		{`\Device\VBoxMiniRdr\;V:\vboxsvr\share`, dosRemote, ""},
		{`\??\C:\work`, dosSubst, "C:"},
		{`\??\d:\`, dosSubst, "D:"},
		{`\??\E:`, dosSubst, "E:"},
		{`\Device\VeraCryptVolumeZ`, dosUnknown, ""},
		{`\??\Volume{0d3f2a8e-1111-2222-3333-444455556666}`, dosUnknown, ""},
		{``, dosUnknown, ""},
	}
	for _, c := range cases {
		kind, next := classifyDosTarget(c.target)
		if kind != c.kind || next != c.next {
			t.Errorf("classifyDosTarget(%q) = %v %q, want %v %q", c.target, kind, next, c.kind, c.next)
		}
	}
}

func TestVolumeGUIDRoot(t *testing.T) {
	const g = `\\?\Volume{0d3f2a8e-1111-2222-3333-444455556666}`
	for p, want := range map[string][2]string{
		g:                {g + `\`, ""},
		g + `\`:          {g + `\`, ""},
		g + `\data\x.db`: {g + `\`, `data\x.db`},
		`//?/Volume{0d3f2a8e-1111-2222-3333-444455556666}/a`: {g + `\`, "a"},
	} {
		root, rest, ok := volumeGUIDRoot(p)
		if !ok || root != want[0] || rest != want[1] {
			t.Errorf("volumeGUIDRoot(%q) = %q %q %v", p, root, rest, ok)
		}
	}
	for _, p := range []string{`\\?\Volume{0d3f2a8e}\x`, `\\?\Volume{0d3f2a8e-1111-2222-3333-44445555666g}\x`, g + `x`, `\\?\C:\x`, `C:\x`} {
		if _, _, ok := volumeGUIDRoot(p); ok {
			t.Errorf("volumeGUIDRoot(%q) accepted", p)
		}
	}
}

func TestWithin(t *testing.T) {
	cases := []struct {
		goos, path, dir string
		want            bool
	}{
		{"linux", "/home/me/.ssh/id", "/home/me/.ssh", true},
		{"linux", "/home/me/.ssh", "/home/me/.ssh", true},
		{"linux", "/home/me/.ssh/", "/home/me/.ssh", true},
		{"linux", "/home/me/.sshx/id", "/home/me/.ssh", false},
		{"linux", "/home/me/.SSH/id", "/home/me/.ssh", false},
		{"linux", "/home/me/a/../.ssh/id", "/home/me/.ssh", true},
		{"linux", "/x", "/", true},
		{"darwin", "/Users/me/.SSH/id", "/Users/me/.ssh", true},
		{"darwin", "/users/ME/library/keychains/x", "/Users/me/Library/Keychains", true},
		{"windows", `c:\users\me\.ssh\id`, `C:\Users\me\.ssh`, true},
		{"windows", `C:/Users/me/.ssh/id`, `C:\Users\me\.ssh`, true},
		{"windows", `C:\Users\me\.sshx`, `C:\Users\me\.ssh`, false},
		{"windows", `D:\Users\me\.ssh`, `C:\Users\me\.ssh`, false},
		{"linux", "", "/x", false},
	}
	for _, c := range cases {
		if got := within(c.goos, c.path, c.dir); got != c.want {
			t.Errorf("within(%s, %q, %q) = %v", c.goos, c.path, c.dir, got)
		}
	}
}

func TestRefusalsAreStable(t *testing.T) {
	for _, err := range []error{ErrNetworkPath, ErrPathForm, ErrLink, ErrHardLink, &LinkError{Link: "/a"}, &SensitiveError{Root: "~/.ssh"}} {
		if !errors.Is(err, ErrRefused) {
			t.Errorf("%v does not match ErrRefused", err)
		}
	}
	if !errors.Is(&LinkError{Link: "/a"}, ErrLink) || errors.Is(ErrPathForm, ErrLink) {
		t.Error("ErrLink matching is wrong")
	}
	want := map[error]string{
		ErrNetworkPath:                  "GRAI opens only files on this computer's own drives, not network shares, device paths or mapped network drives. Copy the file to a folder on this computer and choose it there.",
		ErrPathForm:                     `Use a full path to a file on this computer, such as /Users/me/data/app.db, ~/data/app.db or C:\data\app.db, without device names, streams or wildcards.`,
		&SensitiveError{Root: "~/.ssh"}: "GRAI does not open files in folders that hold credentials, keys, browser data or programs that start automatically (~/.ssh). Copy the database to another folder and choose it there.",
		&SensitiveError{Root: "~/Library", Folder: true}: "GRAI does not let queries read a folder that holds credentials, keys, browser data or programs that start automatically, or a folder that contains one (~/Library). Choose a folder that holds only the data files.",
		&SensitiveError{Root: "Cookies", Name: true}:     "GRAI does not open files with names that browsers and key stores use for credentials (Cookies). Copy the database to a file with another name and choose it there.",
		&LinkError{Link: "/a/l"}:                         "GRAI does not follow this link (/a/l). Choose the file itself.",
		&LinkError{Link: "/a/l", Real: "/b/x.db"}:        "GRAI does not follow this link (/a/l, which leads to /b/x.db). Choose the file itself.",
	}
	for err, text := range want {
		if err.Error() != text {
			t.Errorf("message:\n got %q\nwant %q", err.Error(), text)
		}
	}
}
