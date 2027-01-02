package localpath

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

type testTree struct {
	base, home, grai string
	roots            Roots
}

// newTestTree makes a fake home with a credential folder and a project.
func newTestTree(t *testing.T) testTree {
	t.Helper()
	base := t.TempDir()
	tr := testTree{base: base, home: filepath.Join(base, "home"), grai: filepath.Join(base, "grai-home")}
	for _, d := range []string{".ssh", "projects", ".config"} {
		mustMkdir(t, filepath.Join(tr.home, d))
	}
	mustMkdir(t, tr.grai)
	mustWrite(t, filepath.Join(tr.home, ".ssh", "id"))
	mustWrite(t, filepath.Join(tr.home, "projects", "app.db"))
	tr.roots = SensitiveRoots(Env{GOOS: runtime.GOOS, UserHome: tr.home, GraiHome: tr.grai})
	return tr
}

func mustMkdir(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(p, 0o700); err != nil {
		t.Fatal(err)
	}
}

func mustWrite(t *testing.T, p string) {
	t.Helper()
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}
}

func wantSensitive(t *testing.T, err error, root string, folder bool) {
	t.Helper()
	var se *SensitiveError
	if !errors.As(err, &se) || se.Name || se.Folder != folder || se.Root != root {
		t.Fatalf("err = %#v, want a refusal naming %q (folder %v)", err, root, folder)
	}
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("%v does not match ErrRefused", err)
	}
}

func homeDisplay(parts ...string) string {
	return "~" + string(filepath.Separator) + filepath.Join(parts...)
}

func TestCheckFileRefusesCredentialFolders(t *testing.T) {
	tr := newTestTree(t)
	wantSensitive(t, tr.roots.CheckFile(filepath.Join(tr.home, ".ssh", "id")), homeDisplay(".ssh"), false)
	wantSensitive(t, tr.roots.CheckFile(filepath.Join(tr.home, ".ssh")), homeDisplay(".ssh"), false)
	wantSensitive(t, tr.roots.CheckFile(filepath.Join(tr.home, ".ssh", "missing.db")), homeDisplay(".ssh"), false)
	// A root that does not exist yet is refused by name.
	wantSensitive(t, tr.roots.CheckFile(filepath.Join(tr.home, ".aws", "new.db")), homeDisplay(".aws"), false)
	wantSensitive(t, tr.roots.CheckFile(filepath.Join(tr.home, ".config", "gcloud", "x.db")), homeDisplay(".config", "gcloud"), false)
	wantSensitive(t, tr.roots.CheckFile(filepath.Join(tr.home, "snap", "firefox", "common", ".mozilla", "p", "x.db")), homeDisplay("snap", "firefox", "common", ".mozilla"), false)
	wantSensitive(t, tr.roots.CheckFile(filepath.Join(tr.home, ".gemini", "config", "mcp_config.json")), homeDisplay(".gemini"), false)
	wantSensitive(t, tr.roots.CheckFile(filepath.Join(tr.grai, "store.db")), tr.grai, false)
	for _, ok := range []string{
		filepath.Join(tr.home, "projects", "app.db"),
		filepath.Join(tr.home, "projects", "new.db"),
		filepath.Join(tr.home, ".sshx", "a.db"),
		filepath.Join(tr.home, ".config", "app.db"),
	} {
		if err := tr.roots.CheckFile(ok); err != nil {
			t.Errorf("CheckFile(%q) = %v", ok, err)
		}
	}
	if err := tr.roots.CheckFile("//server/share/x.db"); !errors.Is(err, ErrRefused) {
		t.Errorf("a network path: %v", err)
	}
	if err := tr.roots.CheckFile("relative.db"); !errors.Is(err, ErrPathForm) {
		t.Errorf("a relative path: %v", err)
	}
}

func TestCheckFileFollowsLinksIntoRoots(t *testing.T) {
	tr := newTestTree(t)
	// A link into .ssh is resolved before the check.
	symlinkOrSkip(t, filepath.Join("..", ".ssh"), filepath.Join(tr.home, "projects", "keys"))
	wantSensitive(t, tr.roots.CheckFile(filepath.Join(tr.home, "projects", "keys", "id")), homeDisplay(".ssh"), false)
	// A root that is itself a link is followed to where it leads.
	elsewhere := filepath.Join(tr.base, "elsewhere", "aws")
	mustMkdir(t, elsewhere)
	mustWrite(t, filepath.Join(elsewhere, "credentials"))
	symlinkOrSkip(t, elsewhere, filepath.Join(tr.home, ".aws"))
	wantSensitive(t, tr.roots.CheckFile(filepath.Join(elsewhere, "credentials")), homeDisplay(".aws"), false)
}

func TestSensitiveNames(t *testing.T) {
	tr := newTestTree(t)
	dir := filepath.Join(tr.home, "projects")
	for _, name := range []string{"Cookies", "Login Data", "Login Data For Account", "Web Data", "key3.db", "KEY4.DB",
		"cert9.db", "cookies.SQLITE", "logins.json", "credentials.db", "access_tokens.db"} {
		err := tr.roots.CheckFile(filepath.Join(dir, name))
		var se *SensitiveError
		if !errors.As(err, &se) || !se.Name || se.Root != name {
			t.Errorf("CheckFile(%q) = %#v", name, err)
		}
	}
	for _, name := range []string{"cookies.db", "Cookies.bak", "key4.db.copy", "my logins.json"} {
		if err := tr.roots.CheckFile(filepath.Join(dir, name)); err != nil {
			t.Errorf("CheckFile(%q) = %v", name, err)
		}
	}
	// The name the link leads to counts.
	mustWrite(t, filepath.Join(dir, "Cookies"))
	symlinkOrSkip(t, "Cookies", filepath.Join(dir, "plain.db"))
	if err := tr.roots.CheckFile(filepath.Join(dir, "plain.db")); err == nil {
		t.Error("a link to a file named Cookies was accepted")
	}
}

func TestCheckFileRefusesHardLinks(t *testing.T) {
	tr := newTestTree(t)
	a := filepath.Join(tr.home, "projects", "app.db")
	if err := tr.roots.CheckFile(a); err != nil {
		t.Fatal(err)
	}
	b := filepath.Join(tr.base, "other-name.db")
	if err := os.Link(a, b); err != nil {
		t.Skipf("cannot create hard links here: %v", err)
	}
	for _, p := range []string{a, b} {
		if err := tr.roots.CheckFile(p); err != ErrHardLink {
			t.Errorf("CheckFile(%q) = %v, want ErrHardLink", p, err)
		}
	}
	// Folders are not files: listing and data folders do not count names.
	if err := tr.roots.CheckFolder(filepath.Join(tr.home, "projects")); err != nil {
		t.Errorf("CheckFolder = %v", err)
	}
}

func TestCheckFolder(t *testing.T) {
	tr := newTestTree(t)
	for _, p := range []string{tr.home, tr.base, filepath.Dir(tr.base)} {
		if err := tr.roots.CheckFolder(p); err == nil {
			t.Errorf("CheckFolder(%q) accepted a folder that contains credential folders", p)
		}
	}
	wantSensitive(t, tr.roots.CheckFolder(filepath.Join(tr.home, ".ssh")), homeDisplay(".ssh"), true)
	wantSensitive(t, tr.roots.CheckFolder(filepath.Join(tr.home, ".ssh", "sub")), homeDisplay(".ssh"), true)
	// .config contains gcloud and the browser profiles, even before they exist.
	if err := tr.roots.CheckFolder(filepath.Join(tr.home, ".config")); err == nil {
		t.Error("CheckFolder(~/.config) accepted")
	}
	if err := tr.roots.CheckFolder(filepath.Join(tr.home, "projects")); err != nil {
		t.Errorf("CheckFolder(~/projects) = %v", err)
	}
	// A folder that contains GRAI's home.
	outer := filepath.Join(tr.base, "outer")
	inner := filepath.Join(outer, "grai")
	mustMkdir(t, inner)
	roots := SensitiveRoots(Env{GOOS: runtime.GOOS, UserHome: tr.home, GraiHome: inner})
	wantSensitive(t, roots.CheckFolder(outer), inner, true)
	// A link to the home is resolved first.
	link := filepath.Join(tr.base, "home-link")
	symlinkOrSkip(t, tr.home, link)
	if err := tr.roots.CheckFolder(link); err == nil {
		t.Error("CheckFolder through a link to the home accepted")
	}
}

func TestCheckFolderMacLibrary(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	mustMkdir(t, filepath.Join(home, "Library", "Keychains"))
	mustMkdir(t, filepath.Join(home, "Library", "Application Support", "Google", "Chrome Beta"))
	mustMkdir(t, filepath.Join(home, "Documents"))
	roots := SensitiveRoots(Env{GOOS: "darwin", UserHome: home})
	if runtime.GOOS != "darwin" {
		// Roots of another system are judged by name only.
		roots = SensitiveRoots(Env{GOOS: runtime.GOOS, UserHome: home})
		roots.addUnder(home, macHomeRoots)
	}
	if err := roots.CheckFolder(filepath.Join(home, "Library")); err == nil {
		t.Error("CheckFolder(~/Library) accepted: it contains Keychains")
	}
	wantSensitive(t, roots.CheckFile(filepath.Join(home, "Library", "Application Support", "Google", "Chrome Beta", "Default", "History")),
		homeDisplay("Library", "Application Support", "Google"), false)
	if err := roots.CheckFolder(filepath.Join(home, "Documents")); err != nil {
		t.Errorf("CheckFolder(~/Documents) = %v", err)
	}
}

func TestCheckListing(t *testing.T) {
	tr := newTestTree(t)
	if err := tr.roots.CheckListing(tr.home); err != nil {
		t.Errorf("CheckListing(~) = %v", err)
	}
	if err := tr.roots.CheckListing(filepath.Join(tr.home, "projects")); err != nil {
		t.Errorf("CheckListing(~/projects) = %v", err)
	}
	wantSensitive(t, tr.roots.CheckListing(filepath.Join(tr.home, ".ssh")), homeDisplay(".ssh"), true)
	wantSensitive(t, tr.roots.CheckListing(filepath.Join(tr.home, ".ssh", "sub")), homeDisplay(".ssh"), true)
}

// Missing roots are matched by name: case-folded where file systems ignore
// case by default, exact on Linux.
func TestRootsByNameFollowTheSystemsCase(t *testing.T) {
	// A missing folder, so only names decide (and no automounter is asked).
	absent := filepath.ToSlash(filepath.Join(t.TempDir(), "absent"))
	if runtime.GOOS == "windows" {
		absent = "/absent-" + filepath.Base(filepath.Dir(absent))
	}
	for _, c := range []struct {
		goos, home, path string
		refused          bool
	}{
		{"darwin", absent + "/Users/me", absent + "/Users/me/.SSH/x.db", true},
		{"darwin", absent + "/Users/me", absent + "/users/ME/library/keychains/x", true},
		{"linux", absent + "/home/me", absent + "/home/me/.SSH/x.db", false},
		{"linux", absent + "/home/me", absent + "/home/me/.ssh/x.db", true},
		{"windows", `C:\Users\nobody`, `c:\users\NOBODY\.Ssh\x.db`, true},
		{"windows", `C:\Users\nobody`, `C:\Users\nobody\AppData\Roaming\microsoft\credentials\x`, true},
		{"windows", `C:\Users\nobody`, `C:\Users\nobody\AppData\Local\Google\Chrome SxS\x`, true},
		{"windows", `C:\Users\nobody`, `C:\Users\nobody\Documents\x.db`, false},
	} {
		roots := SensitiveRoots(Env{GOOS: c.goos, UserHome: c.home})
		err := roots.CheckFile(c.path)
		if refused := errors.Is(err, ErrRefused); refused != c.refused {
			t.Errorf("%s CheckFile(%q) = %v, want refused %v", c.goos, c.path, err, c.refused)
		}
	}
}

func TestSensitiveRootsList(t *testing.T) {
	decode := func(r Roots) []string {
		var out []string
		if err := json.Unmarshal([]byte(r.Encode()), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	linux := decode(SensitiveRoots(Env{GOOS: "linux", UserHome: "/home/me", GraiHome: "/home/me/.grai", XDGConfigHome: "/cfg", XDGDataHome: "/data"}))
	for _, want := range []string{
		"/home/me/.ssh", "/home/me/.pki/nssdb", "/home/me/.local/share/kwalletd", "/home/me/snap/firefox/common/.mozilla",
		"/home/me/snap/chromium/common/chromium", "/home/me/snap/thunderbird/common/.thunderbird",
		"/home/me/.var/app/org.mozilla.firefox", "/home/me/.var/app/com.microsoft.Edge",
		"/home/me/.config/google-chrome-beta", "/home/me/.config/microsoft-edge-dev", "/home/me/.config/environment.d",
		"/home/me/.config/autostart-scripts", "/home/me/.config/plasma-workspace/env", "/home/me/.local/share/systemd/user",
		"/cfg/gcloud", "/cfg/google-chrome-unstable", "/cfg/plasma-workspace/env", "/data/keyrings", "/data/kwalletd",
		"/home/me/.grai", "/home/me/.gemini", "/home/me/.claude.json", "/home/me/.vault-token",
	} {
		if !slices.Contains(linux, want) {
			t.Errorf("linux roots lack %q", want)
		}
	}
	darwin := decode(SensitiveRoots(Env{GOOS: "darwin", UserHome: "/Users/me"}))
	for _, want := range []string{
		"/Users/me/Library/Application Support/Google", "/Users/me/Library/Application Support/Microsoft Edge Canary",
		"/Users/me/Library/Application Support/Arc/User Data", "/Users/me/Library/Application Support/com.operasoftware.OperaGX",
		"/Users/me/Library/Keychains", "/Users/me/Library/Group Containers/2BUA8C4S2C.com.1password",
		"/Users/me/Library/Application Support/Antigravity", "/Library/LaunchAgents", "/Library/LaunchDaemons",
	} {
		if !slices.Contains(darwin, want) {
			t.Errorf("darwin roots lack %q", want)
		}
	}
	winRoots := SensitiveRoots(Env{GOOS: "windows", UserHome: `C:\Users\me`, AppData: `D:\Profiles\me\Roaming`})
	windows := decode(winRoots)
	for _, want := range []string{
		`C:\Users\me\.ssh`, `C:\Users\me\AppData\Roaming\Microsoft\Credentials`, `D:\Profiles\me\Roaming\Microsoft\Credentials`,
		`C:\Users\me\AppData\Local\Google`, `C:\Users\me\AppData\Local\Microsoft\Edge SxS`,
		`C:\Users\me\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`,
		`C:\Users\me\.gemini`, `D:\Profiles\me\Roaming\Antigravity`,
	} {
		if !slices.Contains(windows, want) {
			t.Errorf("windows roots lack %q", want)
		}
	}
	var se *SensitiveError
	if err := winRoots.CheckFile(`C:\Users\me\AppData\Roaming\Microsoft\Protect\x`); !errors.As(err, &se) || se.Root != `~\AppData\Roaming\Microsoft\Protect` {
		t.Errorf("windows display: %#v", err)
	}
}

func TestRootsTravelToWorkers(t *testing.T) {
	// Missing folders, so only names decide (and no automounter is asked).
	a := filepath.ToSlash(filepath.Join(t.TempDir(), "absent"))
	if runtime.GOOS == "windows" {
		a = "/absent-" + filepath.Base(filepath.Dir(a))
	}
	home, grai := a+"/home/me", a+"/srv/grai"
	core := SensitiveRoots(Env{GOOS: "linux", UserHome: home, GraiHome: grai, XDGConfigHome: a + "/cfg"})
	encoded := core.Encode()
	// The worker knows only its home; the core's list adds the rest.
	worker := fromEnv("linux", encoded, home, grai)
	for _, p := range []string{a + "/cfg/gcloud/x", grai + "/x", home + "/.ssh/x"} {
		if err := worker.CheckFile(p); !errors.Is(err, ErrRefused) {
			t.Errorf("worker CheckFile(%q) = %v", p, err)
		}
	}
	// Without the variable the worker falls back to its home.
	fallback := fromEnv("linux", "", home, grai)
	if err := fallback.CheckFile(home + "/.ssh/x"); !errors.Is(err, ErrRefused) {
		t.Errorf("fallback: %v", err)
	}
	if err := fallback.CheckFile(a + "/cfg/gcloud/x"); err != nil {
		t.Errorf("fallback knows XDG_CONFIG_HOME: %v", err)
	}
	// Windows workers derive %APPDATA% from the home.
	win := fromEnv("windows", "not json", `C:\Users\me`, `C:\Users\me\.grai`)
	if err := win.CheckFile(`C:\Users\me\AppData\Roaming\Microsoft\Credentials\x`); !errors.Is(err, ErrRefused) {
		t.Errorf("windows fallback: %v", err)
	}
	// A zero Roots knows nothing and accepts nothing.
	if err := (Roots{}).CheckFile(a + "/tmp/x.db"); !errors.Is(err, ErrRefused) {
		t.Errorf("a zero Roots: %v", err)
	}
	// Without a home, nothing is accepted unless the core sent its list.
	lost := fromEnv("linux", "", "", grai)
	if err := lost.CheckFile(a + "/tmp/x.db"); !errors.Is(err, ErrRefused) {
		t.Errorf("an unknown home: %v", err)
	}
	if got := lost.Encode(); got != "[]" {
		t.Errorf("Encode without a home = %s", got)
	}
	if err := fromEnv("linux", encoded, "", grai).CheckFile(a + "/tmp/x.db"); err != nil {
		t.Errorf("an unknown home with the core's list: %v", err)
	}
	if err := fromEnv("linux", `["relative", "//x"]`, "", grai).CheckFile(a + "/tmp/x.db"); !errors.Is(err, ErrRefused) {
		t.Errorf("an unknown home with a list of invalid paths: %v", err)
	}
}

func TestContains(t *testing.T) {
	tr := newTestTree(t)
	inside := filepath.Join(tr.home, "projects", "app.db")
	if !Contains(tr.home, inside) || !Contains(tr.home, tr.home) {
		t.Fatal("Contains misses a file inside the folder")
	}
	if Contains(filepath.Join(tr.home, "projects"), tr.home) || Contains(tr.home, tr.base) || Contains(tr.home, tr.home+"x") {
		t.Fatal("Contains reports a folder that does not hold the path")
	}
	link := filepath.Join(tr.base, "alias")
	symlinkOrSkip(t, tr.home, link)
	if !Contains(tr.home, filepath.Join(link, "projects")) || !Contains(link, inside) {
		t.Error("Contains misses a path through a link")
	}
}

// caseInsensitive reports whether the file system under dir ignores case.
func caseInsensitive(t *testing.T, dir string) bool {
	p := filepath.Join(dir, "CaseProbe")
	mustWrite(t, p)
	_, err := os.Stat(filepath.Join(dir, "caseprobe"))
	return err == nil
}

func TestCaseVariantsOfHomeAndGraiHome(t *testing.T) {
	tr := newTestTree(t)
	upper := filepath.Join(tr.base, "HOME")
	if !caseInsensitive(t, tr.base) {
		if Contains(tr.home, filepath.Join(upper, "x")) {
			t.Error("a case-sensitive file system: HOME is another folder")
		}
		t.Skip("the file system here is case-sensitive")
	}
	if !Contains(tr.home, filepath.Join(upper, "projects")) {
		t.Error("Contains misses a case variant of the home")
	}
	wantSensitive(t, tr.roots.CheckFile(filepath.Join(upper, ".SSH", "id")), homeDisplay(".ssh"), false)
	wantSensitive(t, tr.roots.CheckFolder(strings.ToUpper(tr.grai[:len(tr.base)])+strings.ToUpper(tr.grai[len(tr.base):])), tr.grai, true)
}

// Only identity catches a home spelled in another Unicode normalization on
// a file system that ignores it (APFS).
func TestIdentityCatchesUnicodeVariants(t *testing.T) {
	base := t.TempDir()
	nfc := filepath.Join(base, "caf\u00e9")
	nfd := filepath.Join(base, "cafe\u0301")
	mustMkdir(t, filepath.Join(nfc, ".ssh"))
	mustWrite(t, filepath.Join(nfc, ".ssh", "id"))
	if _, err := os.Stat(nfd); err != nil {
		t.Skip("the file system here tells Unicode normalizations apart")
	}
	roots := SensitiveRoots(Env{GOOS: runtime.GOOS, UserHome: nfc})
	wantSensitive(t, roots.CheckFile(filepath.Join(nfd, ".ssh", "id")), homeDisplay(".ssh"), false)
	if err := roots.CheckFolder(nfd); err == nil {
		t.Error("CheckFolder of the home in another normalization accepted")
	}
	if !Contains(nfc, filepath.Join(nfd, ".ssh")) {
		t.Error("Contains misses another normalization")
	}
}
