package localpath

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"strings"
)

// ProtectedPathsEnv carries the core's sensitive roots to workers as a JSON
// array of absolute paths (Roots.Encode).
const ProtectedPathsEnv = "GRAI_WORKER_PROTECTED_PATHS"

// SensitiveError refuses a path in or around a folder that holds credentials,
// keys, browser data or programs that start automatically (E3, E4), or a file
// whose name credential stores use.
type SensitiveError struct {
	// Root is the folder or file name that caused the refusal, with the
	// user's home shown as ~.
	Root string
	// Folder marks the refusal of a data folder or a listing (E4).
	Folder bool
	// Name marks a refusal by the file's name alone.
	Name bool
}

func (e *SensitiveError) Error() string {
	switch {
	case e.Name:
		return fmt.Sprintf("GRAI does not open files with names that browsers and key stores use for credentials (%s). Copy the database to a file with another name and choose it there.", e.Root)
	case e.Folder:
		return fmt.Sprintf("GRAI does not let queries read a folder that holds credentials, keys, browser data or programs that start automatically, or a folder that contains one (%s). Choose a folder that holds only the data files.", e.Root)
	}
	return fmt.Sprintf("GRAI does not open files in folders that hold credentials, keys, browser data or programs that start automatically (%s). Copy the database to another folder and choose it there.", e.Root)
}

func (e *SensitiveError) Unwrap() error { return ErrRefused }

// Env is what the sensitive roots are computed from.
type Env struct {
	GOOS     string
	UserHome string
	GraiHome string
	// AppData and LocalAppData are Windows' %APPDATA% and %LOCALAPPDATA%.
	// The usual folders under UserHome are added as well, so workers whose
	// environment lacks them still check them.
	AppData      string
	LocalAppData string
	// XDGConfigHome and XDGDataHome are Linux's $XDG_CONFIG_HOME and
	// $XDG_DATA_HOME, when set.
	XDGConfigHome string
	XDGDataHome   string
}

// EnvFromOS describes this process's environment, for the core.
func EnvFromOS(graiHome string) Env {
	home, _ := os.UserHomeDir()
	e := Env{GOOS: runtime.GOOS, UserHome: home, GraiHome: graiHome}
	switch runtime.GOOS {
	case "windows":
		e.AppData, e.LocalAppData = os.Getenv("APPDATA"), os.Getenv("LOCALAPPDATA")
	case "linux":
		e.XDGConfigHome, e.XDGDataHome = os.Getenv("XDG_CONFIG_HOME"), os.Getenv("XDG_DATA_HOME")
	}
	return e
}

// homeRoots lie in the user's home on every system.
var homeRoots = []string{
	".ssh", ".aws", ".azure", ".kube", ".gnupg", ".docker", ".password-store", ".oci", ".terraform.d",
	".pki/nssdb", ".mozilla", ".thunderbird",
	".config/gcloud", ".config/gh",
	".config/google-chrome", ".config/google-chrome-beta", ".config/google-chrome-unstable",
	".config/chromium", ".config/BraveSoftware",
	".config/microsoft-edge", ".config/microsoft-edge-beta", ".config/microsoft-edge-dev",
	".config/vivaldi", ".config/opera",
	".config/autostart", ".config/autostart-scripts", ".config/systemd/user",
	".config/environment.d", ".config/plasma-workspace/env",
	".local/share/keyrings", ".local/share/kwalletd", ".local/share/systemd/user",
	"snap/firefox/common/.mozilla", "snap/chromium/common/chromium", "snap/thunderbird/common/.thunderbird",
	".var/app/org.mozilla.firefox", ".var/app/com.google.Chrome", ".var/app/org.chromium.Chromium",
	".var/app/com.brave.Browser", ".var/app/com.microsoft.Edge",
	".codex", ".cursor", ".gemini", ".claude", ".claude.json", ".gaterook", ".mcp-gateway",
	".netrc", ".git-credentials", ".pgpass", ".vault-token",
}

// xdgConfigRoots lie in $XDG_CONFIG_HOME on Linux.
var xdgConfigRoots = []string{
	"gcloud", "gh",
	"google-chrome", "google-chrome-beta", "google-chrome-unstable", "chromium", "BraveSoftware",
	"microsoft-edge", "microsoft-edge-beta", "microsoft-edge-dev", "vivaldi", "opera",
	"autostart", "autostart-scripts", "systemd/user", "environment.d", "plasma-workspace/env",
}

// xdgDataRoots lie in $XDG_DATA_HOME on Linux.
var xdgDataRoots = []string{"keyrings", "kwalletd", "systemd/user"}

// macHomeRoots lie in the user's home on macOS.
var macHomeRoots = []string{
	"Library/Keychains", "Library/Cookies", "Library/Safari", "Library/Containers/com.apple.Safari",
	"Library/LaunchAgents", "Library/Thunderbird",
	"Library/Application Support/Google", "Library/Application Support/Chromium",
	"Library/Application Support/BraveSoftware",
	"Library/Application Support/Microsoft Edge", "Library/Application Support/Microsoft Edge Beta",
	"Library/Application Support/Microsoft Edge Dev", "Library/Application Support/Microsoft Edge Canary",
	"Library/Application Support/Arc/User Data", "Library/Application Support/Vivaldi",
	"Library/Application Support/com.operasoftware.Opera", "Library/Application Support/com.operasoftware.OperaGX",
	"Library/Application Support/Firefox", "Library/Application Support/1Password",
	"Library/Application Support/Claude", "Library/Application Support/Cursor",
	"Library/Application Support/Antigravity",
	"Library/Group Containers/2BUA8C4S2C.com.1password",
}

// macSystemRoots are absolute on macOS.
var macSystemRoots = []string{"/Library/LaunchAgents", "/Library/LaunchDaemons"}

// appDataRoots lie in %APPDATA% on Windows.
var appDataRoots = []string{
	"Microsoft/Credentials", "Microsoft/Protect", "Microsoft/Crypto", "Microsoft/SystemCertificates",
	"Microsoft/Windows/Start Menu/Programs/Startup",
	"gcloud", "gnupg", "Mozilla", "Thunderbird", "Opera Software", "Claude", "Cursor", "Antigravity",
}

// localAppDataRoots lie in %LOCALAPPDATA% on Windows.
var localAppDataRoots = []string{
	"Microsoft/Credentials", "Microsoft/Vault",
	"Google", "Chromium/User Data", "BraveSoftware/Brave-Browser/User Data",
	"Microsoft/Edge/User Data", "Microsoft/Edge Beta", "Microsoft/Edge Dev", "Microsoft/Edge SxS",
	"Vivaldi/User Data", "1Password",
}

// sensitiveNames are file names that browsers, Electron apps and key stores
// use for cookies, saved logins and keys, wherever they are.
var sensitiveNames = []string{
	"Cookies", "Login Data", "Login Data For Account", "Web Data",
	"key3.db", "key4.db", "cert9.db", "cookies.sqlite", "logins.json",
	"credentials.db", "access_tokens.db",
}

// Roots is a set of sensitive roots.
type Roots struct {
	goos  string
	home  string
	roots []root
	// unknownHome makes every check refuse: without the user's home the
	// roots inside it are unknown.
	unknownHome bool
}

type root struct{ abs, display string }

// SensitiveRoots computes the sensitive roots of env.
func SensitiveRoots(env Env) Roots {
	goos := env.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	r := Roots{goos: goos}
	home := strings.TrimSpace(env.UserHome)
	if CheckSyntax(goos, home) != nil {
		r.unknownHome = true
		home = ""
	} else {
		home = cleanFor(goos, home)
		r.home = home
	}
	if home != "" {
		r.addUnder(home, homeRoots)
	}
	switch goos {
	case "linux":
		if env.XDGConfigHome != "" {
			r.addUnder(env.XDGConfigHome, xdgConfigRoots)
		}
		if env.XDGDataHome != "" {
			r.addUnder(env.XDGDataHome, xdgDataRoots)
		}
	case "darwin":
		if home != "" {
			r.addUnder(home, macHomeRoots)
		}
		for _, p := range macSystemRoots {
			r.add(p)
		}
	case "windows":
		if home != "" {
			r.addUnder(r.join(home, "AppData/Roaming"), appDataRoots)
			r.addUnder(r.join(home, "AppData/Local"), localAppDataRoots)
		}
		if env.AppData != "" {
			r.addUnder(env.AppData, appDataRoots)
		}
		if env.LocalAppData != "" {
			r.addUnder(env.LocalAppData, localAppDataRoots)
		}
	}
	if env.GraiHome != "" {
		r.add(env.GraiHome)
	}
	return r
}

// FromEnv returns the roots a worker checks: the core's list from
// GRAI_WORKER_PROTECTED_PATHS together with the list derived from home.
func FromEnv(home, graiHome string) Roots {
	return fromEnv(runtime.GOOS, os.Getenv(ProtectedPathsEnv), home, graiHome)
}

func fromEnv(goos, encoded, home, graiHome string) Roots {
	r := SensitiveRoots(Env{GOOS: goos, UserHome: home, GraiHome: graiHome})
	var paths []string
	if json.Unmarshal([]byte(encoded), &paths) != nil {
		return r
	}
	valid := 0
	for _, p := range paths {
		if CheckSyntax(goos, strings.TrimSpace(p)) == nil {
			valid++
			r.add(p)
		}
	}
	if valid > 0 {
		// The core encodes its list only when it knew the user's home.
		r.unknownHome = false
	}
	return r
}

// Encode returns the roots as a JSON array of absolute paths, for
// GRAI_WORKER_PROTECTED_PATHS. Without the user's home it returns an empty
// array, so workers rely on their own home.
func (r Roots) Encode() string {
	if r.unknownHome {
		return "[]"
	}
	b, _ := json.Marshal(r.Paths())
	return string(b)
}

// Paths returns a copy of the absolute paths, for the core's sandbox rules.
func (r Roots) Paths() []string {
	paths := make([]string, len(r.roots))
	for i, rt := range r.roots {
		paths[i] = rt.abs
	}
	return paths
}

func (r *Roots) join(base, rel string) string {
	base = cleanFor(r.goos, strings.TrimSpace(base))
	sep := separatorFor(r.goos)
	if sep == `\` {
		rel = strings.ReplaceAll(rel, "/", `\`)
	}
	if strings.HasSuffix(base, sep) {
		return base + rel
	}
	return base + sep + rel
}

func (r *Roots) addUnder(base string, rels []string) {
	if CheckSyntax(r.goos, strings.TrimSpace(base)) != nil {
		return
	}
	for _, rel := range rels {
		r.add(r.join(base, rel))
	}
}

// add adds an absolute root once; it reports whether the root was new.
func (r *Roots) add(p string) bool {
	p = strings.TrimSpace(p)
	if CheckSyntax(r.goos, p) != nil {
		return false
	}
	p = cleanFor(r.goos, p)
	for _, rt := range r.roots {
		if within(r.goos, p, rt.abs) && within(r.goos, rt.abs, p) {
			return false
		}
	}
	r.roots = append(r.roots, root{abs: p, display: r.display(p)})
	return true
}

// display shows p with the user's home as ~.
func (r *Roots) display(p string) string {
	if r.home == "" || !within(r.goos, p, r.home) {
		return p
	}
	rest := p[len(r.home):]
	if strings.HasSuffix(r.home, separatorFor(r.goos)) {
		rest = separatorFor(r.goos) + rest
	}
	return "~" + rest
}

type checkMode int

const (
	checkFile checkMode = iota
	checkFolder
	checkListing
)

// CheckFile refuses a file that is a sensitive root or lies inside one, a file
// whose name credential stores use, and a regular file with more than one
// name. p is resolved first (links followed after their targets pass
// CheckLocal); a missing file is checked by name.
func (r Roots) CheckFile(p string) error { return r.check(p, checkFile) }

// CheckFolder refuses a data folder that is a sensitive root, lies inside
// one, or contains one.
func (r Roots) CheckFolder(p string) error { return r.check(p, checkFolder) }

// CheckListing refuses listing a folder that is a sensitive root or lies
// inside one. Listing is not recursive, so containing a root is allowed.
func (r Roots) CheckListing(p string) error { return r.check(p, checkListing) }

func (r Roots) check(p string, mode checkMode) error {
	if r.unknownHome || r.goos == "" {
		// Without the user's home (or for a zero Roots) the roots are unknown.
		return &SensitiveError{Root: "~", Folder: mode != checkFile}
	}
	c := newChecker(r.goos)
	real, missing, err := c.res.resolve(p, FollowLocalLinks, true)
	if err != nil {
		return err
	}
	if mode == checkFile {
		if name, bad := c.sensitiveName(p, real, missing); bad {
			return &SensitiveError{Root: name, Name: true}
		}
	}
	ancestors := c.ancestorInfos(real)
	var realInfo fs.FileInfo
	if mode == checkFolder {
		realInfo = c.stat(real)
	}
	for _, rt := range r.roots {
		rootReal := c.realOf(rt.abs)
		if within(r.goos, real, rt.abs) || rootReal != "" && within(r.goos, real, rootReal) {
			return &SensitiveError{Root: rt.display, Folder: mode != checkFile}
		}
		rootInfo := c.stat(rt.abs)
		if rootInfo != nil {
			for _, a := range ancestors {
				if c.res.fs.SameFile(rootInfo, a) {
					return &SensitiveError{Root: rt.display, Folder: mode != checkFile}
				}
			}
		}
		if mode != checkFolder {
			continue
		}
		if within(r.goos, rt.abs, real) || rootReal != "" && within(r.goos, rootReal, real) {
			return &SensitiveError{Root: rt.display, Folder: true}
		}
		if realInfo != nil && rootInfo != nil && rootReal != "" {
			for _, a := range c.ancestorInfos(rootReal) {
				if c.res.fs.SameFile(realInfo, a) {
					return &SensitiveError{Root: rt.display, Folder: true}
				}
			}
		}
	}
	if mode == checkFile && !missing {
		return c.checkLinkCount(real)
	}
	return nil
}

// Contains reports whether path is dir or lies inside it: by name (case
// folded on darwin and windows), by the names with links resolved, and by
// the file identity of dir against path and each folder above it. It
// replaces string comparisons that a differently cased or linked path would
// pass.
func Contains(dir, path string) bool {
	c := newChecker(runtime.GOOS)
	return c.contains(dir, path)
}

type checker struct {
	goos  string
	res   *resolver
	stats map[string]fs.FileInfo
	reals map[string]string
}

func newChecker(goos string) *checker {
	res := newResolver(newMemoFS(fsys))
	if goos != res.goos {
		// Roots of another system are only checked by name.
		res.goos, res.sep = goos, separatorFor(goos)
		res.checkLocal = func(p string) error { return CheckSyntax(goos, p) }
	} else {
		// One drive check per drive letter and check.
		drives := map[string]error{}
		res.checkLocal = func(p string) error {
			if err := CheckSyntax(goos, p); err != nil {
				return err
			}
			key := ""
			if goos == "windows" {
				key = strings.ToUpper(p[:1])
			}
			if err, ok := drives[key]; ok {
				return err
			}
			err := checkDrive(p)
			drives[key] = err
			return err
		}
	}
	return &checker{goos: goos, res: res, stats: map[string]fs.FileInfo{}, reals: map[string]string{}}
}

func (c *checker) contains(dir, path string) bool {
	if within(c.goos, path, dir) {
		return true
	}
	rd, rp := c.realOf(dir), c.realOf(path)
	if rd != "" && within(c.goos, path, rd) || rp != "" && within(c.goos, rp, dir) ||
		rd != "" && rp != "" && within(c.goos, rp, rd) {
		return true
	}
	di := c.stat(dir)
	if di == nil {
		return false
	}
	walk := rp
	if walk == "" {
		walk = path
	}
	for _, a := range c.ancestorInfos(walk) {
		if c.res.fs.SameFile(di, a) {
			return true
		}
	}
	return false
}

// stat returns the info of p with links followed, or nil.
func (c *checker) stat(p string) fs.FileInfo {
	if info, ok := c.stats[p]; ok {
		return info
	}
	var info fs.FileInfo
	if c.res.checkPath(p) == nil {
		if i, err := c.res.fs.Stat(p); err == nil {
			info = i
		}
	}
	c.stats[p] = info
	return info
}

// realOf returns the real path of p, its missing tail joined lexically, or ""
// when p cannot be resolved.
func (c *checker) realOf(p string) string {
	if real, ok := c.reals[p]; ok {
		return real
	}
	real, _, err := c.res.resolve(p, FollowLocalLinks, true)
	if err != nil {
		real = ""
	}
	c.reals[p] = real
	return real
}

// ancestorInfos returns the infos of p and every folder above it that exists.
func (c *checker) ancestorInfos(p string) []fs.FileInfo {
	if c.res.checkPath(p) != nil {
		return nil
	}
	var out []fs.FileInfo
	vol, _ := c.res.split(p)
	for cur := p; ; cur = c.res.parent(cur, vol) {
		if info := c.stat(cur); info != nil {
			out = append(out, info)
		}
		if len(cur) <= len(vol) {
			return out
		}
	}
}

// sensitiveName applies the name rule to the name as given, the real name
// and, on Windows, the long form of a short (8.3) real name.
func (c *checker) sensitiveName(p, real string, missing bool) (string, bool) {
	names := []string{baseName(c.goos, p), baseName(c.goos, real)}
	if c.goos == "windows" && !missing && strings.Contains(names[1], "~") {
		if long, err := c.res.fs.LongName(real); err == nil {
			names = append(names, baseName(c.goos, long))
		}
	}
	for _, n := range names {
		for _, s := range sensitiveNames {
			if strings.EqualFold(n, s) {
				return n, true
			}
		}
	}
	return "", false
}

func (c *checker) checkLinkCount(real string) error {
	info, err := c.res.fs.Lstat(real)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return nil
	}
	n, err := c.res.fs.LinkCount(real, info)
	if err != nil {
		return err
	}
	if n > 1 {
		return ErrHardLink
	}
	return nil
}

func baseName(goos, p string) string {
	if goos == "windows" {
		p = strings.ReplaceAll(p, "/", `\`)
	}
	p = strings.TrimRight(p, separatorFor(goos))
	if i := strings.LastIndex(p, separatorFor(goos)); i >= 0 {
		return p[i+1:]
	}
	return p
}

// memoFS remembers the answers of one check, so roots that share folders do
// not repeat calls.
type memoFS struct {
	base   fileSystem
	lstats map[string]memoInfo
	stats  map[string]memoInfo
	links  map[string]memoLink
}

type memoInfo struct {
	info fs.FileInfo
	err  error
}

type memoLink struct {
	target string
	err    error
}

func newMemoFS(base fileSystem) *memoFS {
	return &memoFS{base: base, lstats: map[string]memoInfo{}, stats: map[string]memoInfo{}, links: map[string]memoLink{}}
}

func (m *memoFS) Lstat(name string) (fs.FileInfo, error) {
	if v, ok := m.lstats[name]; ok {
		return v.info, v.err
	}
	info, err := m.base.Lstat(name)
	m.lstats[name] = memoInfo{info, err}
	return info, err
}

func (m *memoFS) Stat(name string) (fs.FileInfo, error) {
	if v, ok := m.stats[name]; ok {
		return v.info, v.err
	}
	info, err := m.base.Stat(name)
	m.stats[name] = memoInfo{info, err}
	return info, err
}

func (m *memoFS) Readlink(name string) (string, error) {
	if v, ok := m.links[name]; ok {
		return v.target, v.err
	}
	t, err := m.base.Readlink(name)
	m.links[name] = memoLink{t, err}
	return t, err
}

func (m *memoFS) SameFile(a, b fs.FileInfo) bool { return m.base.SameFile(a, b) }

func (m *memoFS) LinkCount(name string, info fs.FileInfo) (uint64, error) {
	return m.base.LinkCount(name, info)
}

func (m *memoFS) LongName(name string) (string, error) { return m.base.LongName(name) }
