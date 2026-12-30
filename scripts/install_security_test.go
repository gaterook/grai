package scripts

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/updater/updatertest"
	"github.com/gaterook/grai/internal/version"
)

const testRelease = "1.0.0"

// testArchiveName is the installer archive of testRelease for this platform.
func testArchiveName() string {
	if runtime.GOOS == "windows" {
		return "grai-" + testRelease + "-windows-" + runtime.GOARCH + ".zip"
	}
	return "grai-" + testRelease + "-" + runtime.GOOS + "-" + runtime.GOARCH + ".tar.gz"
}

var (
	archiveOnce  sync.Once
	archiveBytes []byte
	archiveErr   error
)

// testArchive is the installer archive of testRelease. Its grai is this
// test executable, which TestMain turns into a stand-in CLI.
func testArchive(t *testing.T) []byte {
	t.Helper()
	archiveOnce.Do(func() {
		self, err := os.Executable()
		if err != nil {
			archiveErr = err
			return
		}
		exe, err := os.ReadFile(self)
		if err != nil {
			archiveErr = err
			return
		}
		var buf bytes.Buffer
		if runtime.GOOS == "windows" {
			zw := zip.NewWriter(&buf)
			w, err := zw.Create("grai.exe")
			if err == nil {
				_, err = w.Write(exe)
			}
			if err == nil {
				err = zw.Close()
			}
			archiveBytes, archiveErr = buf.Bytes(), err
			return
		}
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		err = tw.WriteHeader(&tar.Header{Name: "grai", Mode: 0o755, Size: int64(len(exe)), Typeflag: tar.TypeReg})
		if err == nil {
			_, err = tw.Write(exe)
		}
		if err == nil {
			err = tw.Close()
		}
		if err == nil {
			err = gz.Close()
		}
		archiveBytes, archiveErr = buf.Bytes(), err
	})
	if archiveErr != nil {
		t.Fatal(archiveErr)
	}
	return archiveBytes
}

// mirror serves a release by file name and records every request.
type mirror struct {
	*httptest.Server
	mu    sync.Mutex
	files map[string][]byte
	hits  []string
}

func newMirror(t *testing.T, files map[string][]byte) *mirror {
	t.Helper()
	m := &mirror{files: files}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.hits = append(m.hits, r.URL.Path)
		b, ok := m.files[strings.TrimPrefix(r.URL.Path, "/")]
		m.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(m.Close)
	return m
}

func (m *mirror) requested(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, h := range m.hits {
		if h == "/"+name {
			return true
		}
	}
	return false
}

// releaseFiles returns the release files: the archive, checksums.txt and,
// unless sig is nil, checksums.txt.sig.
func releaseFiles(t *testing.T, sig func(sums []byte) []byte) map[string][]byte {
	t.Helper()
	archive := testArchive(t)
	sums := updatertest.Checksums(map[string][]byte{testArchiveName(): archive, "grai-" + testRelease + ".mcpb": []byte("bundle")})
	files := map[string][]byte{testArchiveName(): archive, "checksums.txt": sums}
	if sig != nil {
		files["checksums.txt.sig"] = sig(sums)
	}
	return files
}

// installerTestKeys builds the legacy environment override. It must no
// longer change which keys an installer trusts, even on loopback.
func installerTestKeys(t *testing.T, id string, key *rsa.PrivateKey) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		e := big.NewInt(int64(key.PublicKey.E)).Bytes()
		return fmt.Sprintf("%s %s %s", id, base64.StdEncoding.EncodeToString(key.PublicKey.N.Bytes()), base64.StdEncoding.EncodeToString(e))
	}
	return "key " + id + "\n" + updatertest.PEM(t, key)
}

// installer runs an installer in a home of its own.
type installer struct {
	root, home, bin string
	script          string
	env             map[string]string
}

func newInstaller(t *testing.T) *installer {
	t.Helper()
	switch runtime.GOOS {
	case "windows":
		if _, err := exec.LookPath("powershell.exe"); err != nil {
			t.Skip("no Windows PowerShell")
		}
	case "darwin", "linux":
	default:
		t.Skip("unsupported installer platform")
	}
	root := t.TempDir()
	in := &installer{root: root, home: filepath.Join(root, "grai home"), bin: filepath.Join(root, "bin"), script: installScript}
	if runtime.GOOS == "windows" {
		in.script = powershellScript
	}
	in.env = map[string]string{
		"HOME": root, "USERPROFILE": root, "TMPDIR": root, "TMP": root, "TEMP": root, "LOCALAPPDATA": root,
		"GRAI_HOME": in.home, "GRAI_BIN_DIR": in.bin, "GRAI_VERSION": testRelease, "GRAI_SKIP_RUNTIME": "1",
		"GRAI_REPO": "", "GRAI_BASE_URL": "", "GRAI_JAVA_BASE_URL": "", "GRAI_INSTALL_TEST_KEYS": "",
		"TEST_GRAI_PACKAGES": "", "TEST_GRAI_REFRESH": "", "TEST_REFRESH_CALL": "", "NO_PROXY": "127.0.0.1,localhost,::1", "no_proxy": "127.0.0.1,localhost,::1",
		"http_proxy": "", "https_proxy": "", "HTTP_PROXY": "", "HTTPS_PROXY": "", "ALL_PROXY": "", "all_proxy": "",
		"CURL_HOME": root, "WGETRC": filepath.Join(root, "wgetrc"),
	}
	// Neither the user's curl nor wget settings apply.
	if err := os.WriteFile(in.env["WGETRC"], nil, 0o644); err != nil {
		t.Fatal(err)
	}
	return in
}

// run runs the installer with extra environment and flags, and reports
// its output and whether it succeeded.
func (in *installer) run(t *testing.T, extra map[string]string, flags ...string) (string, error) {
	t.Helper()
	env := map[string]string{}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	for k, v := range in.env {
		env[k] = v
	}
	for k, v := range extra {
		env[k] = v
	}
	var list []string
	for k, v := range env {
		list = append(list, k+"="+v)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "powershell.exe", append([]string{"-NoProfile", "-NonInteractive", "-File", in.script, "-NoPathUpdate"}, flags...)...)
	} else {
		cmd = exec.CommandContext(ctx, "sh", append([]string{in.script}, flags...)...)
	}
	cmd.Env = list
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (in *installer) installed() bool {
	name := "grai"
	if runtime.GOOS == "windows" {
		name = "grai.exe"
	}
	_, err := os.Stat(filepath.Join(in.bin, name))
	return err == nil
}

func repoFlag() string {
	if runtime.GOOS == "windows" {
		return "-Repo"
	}
	return "--repo"
}

// Unsafe sources are refused before anything is downloaded.
func TestInstallerRefusesInsecureBase(t *testing.T) {
	in := newInstaller(t)
	log := filepath.Join(in.root, "downloads.log")
	if runtime.GOOS != "windows" {
		// Any download attempt is recorded and fails.
		tools := fakeTools(t, "curl")
		writeScript(t, filepath.Join(tools, "curl"), "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \""+log+"\"\nexit 22\n")
		in.env["PATH"] = tools
	}
	scheme := "must use https:// (plain http is allowed only for 127.0.0.1, localhost or [::1])."
	for _, tc := range []struct {
		name  string
		env   map[string]string
		flags []string
		want  string
	}{
		{"http mirror", map[string]string{"GRAI_BASE_URL": "http://mirror.example.com/rel"}, nil, "GRAI_BASE_URL " + scheme},
		{"loopback look-alike", map[string]string{"GRAI_BASE_URL": "http://127.0.0.1.example.com/rel"}, nil, "GRAI_BASE_URL " + scheme},
		{"localhost look-alike", map[string]string{"GRAI_BASE_URL": "http://localhost.example.com:80/rel"}, nil, "GRAI_BASE_URL " + scheme},
		{"port look-alike", map[string]string{"GRAI_BASE_URL": "http://127.0.0.1:80.example.com/rel"}, nil, "GRAI_BASE_URL " + scheme},
		{"other scheme", map[string]string{"GRAI_BASE_URL": "ftp://127.0.0.1/rel"}, nil, "GRAI_BASE_URL " + scheme},
		{"user info", map[string]string{"GRAI_BASE_URL": "https://user:secret@mirror.example.com/rel"}, nil, "GRAI_BASE_URL must not include a user name or password."},
		{"loopback user info", map[string]string{"GRAI_BASE_URL": "http://user@127.0.0.1:1/rel"}, nil, "GRAI_BASE_URL must not include a user name or password."},
		{"fragment", map[string]string{"GRAI_BASE_URL": "https://mirror.example.com/rel#x"}, nil, "#fragment"},
		{"http Java mirror", map[string]string{"GRAI_JAVA_BASE_URL": "http://cdn.example.com/zulu"}, nil, "GRAI_JAVA_BASE_URL " + scheme},
		{"repository path", map[string]string{"GRAI_REPO": "a/b/c"}, nil, "must be OWNER/NAME"},
		{"repository dots", map[string]string{"GRAI_REPO": "../grai"}, nil, "must be OWNER/NAME"},
		{"repository flag", nil, []string{repoFlag(), "a b/c"}, "must be OWNER/NAME"},
		{"version path", map[string]string{"GRAI_VERSION": "1.0.0/../../x"}, nil, "Invalid GRAI version"},
	} {
		out, err := in.run(t, tc.env, tc.flags...)
		if err == nil || !strings.Contains(out, tc.want) {
			t.Errorf("%s: got %v, want %q\n%s", tc.name, err, tc.want, out)
		}
		if b, _ := os.ReadFile(log); len(b) > 0 {
			t.Fatalf("%s: downloaded %s", tc.name, b)
		}
		if in.installed() {
			t.Fatalf("%s: installed", tc.name)
		}
	}
}

// fakeTools returns a PATH directory with links to the tools the installer
// needs, without java and without the tools named in omit.
func fakeTools(t *testing.T, omit ...string) string {
	t.Helper()
	dir := t.TempDir()
	skip := map[string]bool{}
	for _, name := range omit {
		skip[name] = true
	}
	for _, name := range strings.Fields("sh awk basename cat chmod cp curl dirname env grep gzip head mkdir mktemp mv openssl rm sed sha256sum shasum sleep tar tr uname wc wget") {
		if skip[name] {
			continue
		}
		if path, err := exec.LookPath(name); err == nil {
			if err := os.Symlink(path, filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	return dir
}

func writeScript(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// fakeDownloader writes curl, GNU wget or BusyBox wget stand-ins that log
// their arguments to $FAKE_LOG and serve $FAKE_RELEASE/<last URL segment>.
func fakeDownloader(t *testing.T, dir, kind string) {
	t.Helper()
	serve := `
out=""; url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o|-O) out="$2"; shift 2 ;;
    -w|--proto|--proto-redir|--max-redirs|--retry|--retry-delay) shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
printf '%s\n' "$url" >> "$FAKE_LOG.urls"
name="${url##*/}"
[ -f "$FAKE_RELEASE/$name" ] || exit 8
cp "$FAKE_RELEASE/$name" "$out"
`
	switch kind {
	case "curl":
		writeScript(t, filepath.Join(dir, "curl"), "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$FAKE_LOG\"\n"+serve)
	case "gnu-wget":
		writeScript(t, filepath.Join(dir, "wget"), "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'GNU Wget 1.21.4 built on linux-gnu.'; exit 0; fi\n"+
			"printf '%s\\n' \"$*\" >> \"$FAKE_LOG\"\necho '  HTTP/1.1 302 Found' >&2\n[ -z \"$FAKE_LOCATION\" ] || echo \"  Location: $FAKE_LOCATION\" >&2\necho '  HTTP/1.1 200 OK' >&2\n"+serve)
	case "busybox-wget":
		writeScript(t, filepath.Join(dir, "wget"), "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'BusyBox v1.36.1 (2024-06-10 07:11:47 UTC) multi-call binary.' >&2; exit 1; fi\n"+
			"printf '%s\\n' \"$*\" >> \"$FAKE_LOG\"\n"+serve)
	default:
		t.Fatalf("unknown downloader %s", kind)
	}
}

func readLog(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

func writeRelease(t *testing.T, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// The download tools run with the flags that keep downloads on https, and
// BusyBox wget only when the signature is checked.
func TestInstallerDownloadFlags(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("install.sh")
	}
	signer := updatertest.Signer{ID: "test-1", Key: updatertest.NewKey(t)}
	script := fixtureInstaller(t, signer)
	release := writeRelease(t, releaseFiles(t, func(sums []byte) []byte {
		return updatertest.Sign(t, sums, signer)
	}))
	for _, tc := range []struct {
		name, kind, base string
		env              map[string]string
		flags, want      string
		fail             string
	}{
		{name: "curl, https mirror", kind: "curl", base: "https://mirror.example.com/rel",
			flags: "--proto =https --proto-redir =https --tlsv1.2 --max-redirs 8 -fsSL --retry 3 --retry-delay 1 -o "},
		{name: "curl, loopback http mirror", kind: "curl", base: "http://127.0.0.1:1/rel",
			flags: "--proto =http,https --proto-redir =https --tlsv1.2 --max-redirs 8 -fsSL "},
		{name: "curl, [::1] mirror", kind: "curl", base: "http://[::1]:1/rel", flags: "--proto =http,https --proto-redir =https "},
		{name: "GNU wget", kind: "gnu-wget", base: "https://mirror.example.com/rel",
			flags: "--https-only --secure-protocol=TLSv1_2 --max-redirect=8 -S -q -O "},
		{name: "GNU wget, redirect within https", kind: "gnu-wget", base: "https://mirror.example.com/rel",
			env: map[string]string{"FAKE_LOCATION": "https://objects.example.com/x"}, flags: "--https-only "},
		{name: "GNU wget, redirect to http", kind: "gnu-wget", base: "https://mirror.example.com/rel",
			env: map[string]string{"FAKE_LOCATION": "http://objects.example.com/x"}, fail: "refused a redirect to plain http"},
		{name: "GNU wget, redirect to HTTP", kind: "gnu-wget", base: "https://mirror.example.com/rel",
			env: map[string]string{"FAKE_LOCATION": "HTTP://objects.example.com/x"}, fail: "refused a redirect to plain http"},
		{name: "BusyBox wget, signed", kind: "busybox-wget", base: "http://127.0.0.1:1/rel", flags: "-q -O "},
		{name: "no download tool", kind: "", base: "https://mirror.example.com/rel", fail: "Either curl or wget is required to download GRAI."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := newInstaller(t)
			in.script = script
			tools := fakeTools(t, "curl", "wget")
			if tc.kind != "" {
				fakeDownloader(t, tools, tc.kind)
			}
			log := filepath.Join(in.root, "downloads.log")
			env := map[string]string{"PATH": tools, "GRAI_BASE_URL": tc.base, "FAKE_LOG": log, "FAKE_RELEASE": release}
			for k, v := range tc.env {
				env[k] = v
			}
			out, err := in.run(t, env)
			if tc.fail != "" {
				if err == nil || !strings.Contains(out, tc.fail) || in.installed() {
					t.Fatalf("got %v, want %q\n%s", err, tc.fail, out)
				}
				if strings.Contains(readLog(t, log+".urls"), testArchiveName()) {
					t.Fatal("the archive was downloaded")
				}
				return
			}
			if err != nil || !in.installed() || !strings.Contains(out, "signed by GRAI release key test-1") {
				t.Fatalf("%v\n%s", err, out)
			}
			calls := readLog(t, log)
			if !strings.Contains(calls, tc.flags) {
				t.Fatalf("calls %q lack %q", calls, tc.flags)
			}
			// Every call, not just the first, uses the flags.
			for _, line := range strings.Split(strings.TrimSpace(calls), "\n") {
				if !strings.Contains(line, tc.flags) {
					t.Fatalf("call %q lacks %q", line, tc.flags)
				}
			}
		})
	}
}

// All sources require signature verification, including the official one.
func TestInstallerOfficialSource(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("install.sh")
	}
	signer := updatertest.Signer{ID: "grai-2027", Key: updatertest.NewKey(t)}
	signed := func(sums []byte) []byte {
		return updatertest.Sign(t, sums, signer)
	}
	good := writeRelease(t, releaseFiles(t, signed))
	bad := writeRelease(t, releaseFiles(t, func(sums []byte) []byte {
		return updatertest.Sign(t, sums, updatertest.Signer{ID: "grai-2027", Key: updatertest.NewKey(t)})
	}))
	unsigned := writeRelease(t, releaseFiles(t, nil))
	script := fixtureInstaller(t, signer)
	official := "https://github.com/gaterook/grai/releases/download/v" + testRelease + "/" + testArchiveName()
	for _, tc := range []struct {
		name      string
		openssl   bool
		downloads string
		release   string
		env       map[string]string
		flags     []string
		want      string
		fail      bool
	}{
		{name: "signed", openssl: true, release: good, want: "checksums.txt is signed by GRAI release key grai-2027"},
		{name: "bad signature", openssl: true, release: bad, fail: true, want: "the signature of checksums.txt does not verify with any GRAI release key"},
		{name: "no openssl", release: good, fail: true, want: "openssl is required"},
		{name: "no openssl, GRAI_REPO", release: good, env: map[string]string{"GRAI_REPO": "gaterook/grai"}, fail: true,
			want: "openssl is required to verify releases from gaterook/grai (GRAI_REPO or --repo)."},
		{name: "no openssl, --repo", release: good, flags: []string{"--repo", "someone/grai"}, fail: true,
			want: "openssl is required to verify releases from someone/grai"},
		{name: "no openssl, mirror", release: good, env: map[string]string{"GRAI_BASE_URL": "https://mirror.example.com/rel"}, fail: true,
			want: "openssl is required to verify releases from GRAI_BASE_URL."},
		{name: "no openssl, BusyBox wget", downloads: "busybox-wget", release: good, fail: true, want: "openssl is required"},
		{name: "unsigned, BusyBox wget", openssl: true, downloads: "busybox-wget", release: unsigned, fail: true, want: "checksums.txt.sig is missing"},
		{name: "openssl, BusyBox wget", openssl: true, downloads: "busybox-wget", release: good, want: "signed by GRAI release key grai-2027"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := newInstaller(t)
			in.script = script
			omit := []string{"curl", "wget"}
			if !tc.openssl {
				omit = append(omit, "openssl")
			}
			tools := fakeTools(t, omit...)
			downloads := tc.downloads
			if downloads == "" {
				downloads = "curl"
			}
			fakeDownloader(t, tools, downloads)
			log := filepath.Join(in.root, "downloads.log")
			env := map[string]string{"PATH": tools, "FAKE_LOG": log, "FAKE_RELEASE": tc.release}
			for k, v := range tc.env {
				env[k] = v
			}
			out, err := in.run(t, env, tc.flags...)
			urls := readLog(t, log+".urls")
			if tc.fail {
				if err == nil || !strings.Contains(out, tc.want) || in.installed() || strings.Contains(urls, testArchiveName()) {
					t.Fatalf("got %v, want %q; downloads %q\n%s", err, tc.want, urls, out)
				}
				if !tc.openssl && urls != "" {
					t.Fatalf("started downloading without openssl: %s", urls)
				}
				return
			}
			if err != nil || !strings.Contains(out, tc.want) || !in.installed() {
				t.Fatalf("got %v, want %q\n%s", err, tc.want, out)
			}
			if !strings.Contains(urls, official) {
				t.Fatalf("downloads %q, want %s", urls, official)
			}
		})
	}
}

// Without a version the installer asks GRAI's site and falls back to GitHub.
// The site is a hint: it chooses neither the source nor an older release.
func TestInstallerFindsTheNewestVersion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("install.sh")
	}
	signer := updatertest.Signer{ID: "test-1", Key: updatertest.NewKey(t)}
	script := fixtureInstaller(t, signer)
	const (
		site = "https://grai.gaterook.com/update/manifest.json"
		api  = "https://api.github.com/repos/gaterook/grai/releases/latest"
		page = "https://github.com/gaterook/grai/releases/latest"
	)
	folder := "https://github.com/gaterook/grai/releases/download/v" + testRelease + "/"
	manifest := func(v string) string {
		return "{\n  \"version\": \"" + v + "\",\n  \"assets\": [{\"url\": \"https://evil.example/" + testArchiveName() + "\"}]\n}\n"
	}
	for _, tc := range []struct {
		name      string
		downloads string
		site      string // the site's file, or "" for none
		installed string // the version in run/installed.json
		unsigned  bool
		env       map[string]string
		flags     []string
		fallback  bool // GitHub was asked
		skipped   bool // the site was not asked
		fail      string
	}{
		{name: "site", site: manifest(testRelease)},
		{name: "site, wget", downloads: "gnu-wget", site: manifest(testRelease)},
		{name: "site, BusyBox wget", downloads: "busybox-wget", site: manifest(testRelease)},
		{name: "one line", site: `{"version":"` + testRelease + `","assets":[]}`},
		{name: "same as installed", site: manifest(testRelease), installed: testRelease},
		{name: "no site", fallback: true},
		{name: "HTML", site: "<!doctype html><title>404</title>", fallback: true},
		{name: "pre-release", site: manifest(testRelease + "-beta.1"), fallback: true},
		{name: "path", site: manifest("1.0.0/../../../evil"), fallback: true},
		{name: "shell", site: manifest("1.0.0$(touch pwned)"), fallback: true},
		{name: "older than this installer", site: manifest("0.7.4"), fallback: true},
		{name: "older than the installed GRAI", site: manifest("0.9.9"), installed: "0.10.0", fallback: true},
		{name: "installed one is broken", site: manifest(testRelease), installed: `"`},
		{name: "unsigned", site: manifest(testRelease), unsigned: true, fail: "checksums.txt.sig is missing"},
		{name: "GRAI_REPO", site: manifest("9.9.9"), env: map[string]string{"GRAI_REPO": "gaterook/grai"}, fallback: true, skipped: true},
		{name: "--repo", site: manifest("9.9.9"), flags: []string{"--repo", "gaterook/grai"}, fallback: true, skipped: true},
		{name: "GRAI_BASE_URL", site: manifest("9.9.9"), env: map[string]string{"GRAI_BASE_URL": "https://mirror.example.com/rel"}, fallback: true, skipped: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sign := func(sums []byte) []byte { return updatertest.Sign(t, sums, signer) }
			if tc.unsigned {
				sign = nil
			}
			files := releaseFiles(t, sign)
			files["latest"] = []byte(`{"tag_name": "v` + testRelease + `"}`)
			if tc.site != "" {
				files["manifest.json"] = []byte(tc.site)
			}
			in := newInstaller(t)
			in.script = script
			if tc.installed != "" {
				if err := os.MkdirAll(filepath.Join(in.home, "run"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(in.home, "run", "installed.json"), []byte("{\n  \"version\": \""+tc.installed+"\"\n}\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			tools := fakeTools(t, "curl", "wget")
			if tc.downloads == "" {
				tc.downloads = "curl"
			}
			fakeDownloader(t, tools, tc.downloads)
			log := filepath.Join(in.root, "downloads.log")
			env := map[string]string{"PATH": tools, "FAKE_LOG": log, "FAKE_RELEASE": writeRelease(t, files), "GRAI_VERSION": ""}
			for k, v := range tc.env {
				env[k] = v
			}
			out, err := in.run(t, env, tc.flags...)
			urls := readLog(t, log+".urls")
			if tc.fail != "" {
				if err == nil || !strings.Contains(out, tc.fail) || in.installed() {
					t.Fatalf("got %v, want %q\n%s", err, tc.fail, out)
				}
				return
			}
			if err != nil || !in.installed() || !strings.Contains(out, "Installing GRAI v"+testRelease) {
				t.Fatalf("%v\n%s", err, out)
			}
			if asked := strings.Contains(urls, api) || strings.Contains(urls, page); asked != tc.fallback {
				t.Errorf("asked GitHub for the version: %t\n%s", asked, urls)
			}
			if asked := strings.Contains(urls, site); asked == tc.skipped {
				t.Errorf("asked the site: %t\n%s", asked, urls)
			}
			// A silent site must not hold up the installation for long.
			if tc.downloads == "curl" && !tc.skipped && !strings.Contains(readLog(t, log), "--retry 0 --max-time 30 -o ") {
				t.Errorf("the site has no time limit\n%s", readLog(t, log))
			}
			for _, url := range strings.Fields(urls) {
				if tc.env["GRAI_BASE_URL"] == "" && url != site && url != api && url != page && !strings.HasPrefix(url, "https://github.com/gaterook/grai/releases/download/v") {
					t.Errorf("downloaded %s", url)
				}
			}
			if tc.env["GRAI_BASE_URL"] == "" && !strings.Contains(urls, folder+testArchiveName()) {
				t.Errorf("no archive from %s\n%s", folder, urls)
			}
			if strings.Contains(tc.name, "older") && strings.Contains(urls, "/v0.") {
				t.Errorf("looked at the older release\n%s", urls)
			}
		})
	}
}

// The installers refuse a site that names an older release than their own.
func TestInstallersKnowThisRelease(t *testing.T) {
	for path, want := range map[string]string{
		installScript:    `GRAI_LEAST_VERSION="` + version.Version + `"`,
		powershellScript: `$GraiLeastVersion = "` + version.Version + `"`,
	} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), want) || !strings.Contains(string(b), `"`+updater.DefaultManifestURL+`"`) {
			t.Errorf("%s lacks %s or the address of the site's file", path, want)
		}
	}
}

// An unmodified installer must never trust signatures made with a test key,
// including when a local mirror sends exactly the archive it signed.
func TestInstallerRequiresPinnedKey(t *testing.T) {
	signer := updatertest.Signer{ID: "test-1", Key: updatertest.NewKey(t)}
	signed := releaseFiles(t, func(sums []byte) []byte { return updatertest.Sign(t, sums, signer) })
	unsigned := releaseFiles(t, nil)
	for _, tc := range []struct {
		name     string
		files    map[string][]byte
		override string
		want     string
	}{
		{"unsigned", unsigned, "", "checksums.txt.sig is missing"},
		{"untrusted", signed, "", "does not verify"},
		{"environment key", signed, installerTestKeys(t, signer.ID, signer.Key), "does not verify"},
		{"blank environment key", unsigned, " ", "checksums.txt.sig is missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := newInstaller(t)
			m := newMirror(t, tc.files)
			out, err := in.run(t, map[string]string{"GRAI_BASE_URL": m.URL, "GRAI_INSTALL_TEST_KEYS": tc.override})
			// Windows PowerShell can wrap the error across multiple lines.
			if err == nil || !strings.Contains(strings.Join(strings.Fields(out), " "), tc.want) ||
				in.installed() || !m.requested("checksums.txt.sig") || m.requested(testArchiveName()) {
				t.Fatalf("expected refusal before downloading the archive: %v\n%s", err, out)
			}
		})
	}
	t.Run("missing embedded keys", func(t *testing.T) {
		in := newInstaller(t)
		in.script = fixtureInstaller(t, updatertest.Signer{})
		m := newMirror(t, unsigned)
		out, err := in.run(t, map[string]string{"GRAI_BASE_URL": m.URL})
		if err == nil || !strings.Contains(out, "This installer has no trusted GRAI release key.") || in.installed() || m.requested("checksums.txt") {
			t.Fatalf("installer with no release keys did not fail closed: %v\n%s", err, out)
		}
	})
}

// With release keys, the installer checks checksums.txt.sig before it
// downloads the archive, and refuses a release that is not signed.
func TestInstallerVerifiesSignature(t *testing.T) {
	key, other := updatertest.NewKey(t), updatertest.NewKey(t)
	sign := func(signers ...updatertest.Signer) func([]byte) []byte {
		return func(sums []byte) []byte { return updatertest.Sign(t, sums, signers...) }
	}
	ours := updatertest.Signer{ID: "test-1", Key: key}
	script := fixtureInstaller(t, ours)
	for _, tc := range []struct {
		name   string
		files  map[string][]byte
		edit   func(map[string][]byte)
		want   string
		failed bool
		// archiveFetched: refused after the archive is downloaded.
		archiveFetched bool
	}{
		{name: "signed", files: releaseFiles(t, sign(ours)), want: "checksums.txt is signed by GRAI release key test-1"},
		{name: "rotation", files: releaseFiles(t, sign(updatertest.Signer{ID: "test-0", Key: other}, ours)), want: "signed by GRAI release key test-1"},
		{name: "unknown key", files: releaseFiles(t, sign(updatertest.Signer{ID: "test-2", Key: other})), failed: true,
			want: "GRAI did not install v1.0.0: the signature of checksums.txt does not verify with any GRAI release key. Nothing was changed."},
		{name: "other key under our ID", files: releaseFiles(t, sign(updatertest.Signer{ID: "test-1", Key: other})), failed: true, want: "does not verify"},
		{name: "our key under another ID", files: releaseFiles(t, sign(updatertest.Signer{ID: "test-9", Key: key})), failed: true, want: "does not verify"},
		{name: "missing signature", files: releaseFiles(t, nil), failed: true,
			want: "GRAI did not install v1.0.0: checksums.txt is not signed by a GRAI release key (checksums.txt.sig is missing). Nothing was changed."},
		{name: "altered checksums.txt", files: releaseFiles(t, sign(ours)), failed: true, want: "does not verify",
			edit: func(f map[string][]byte) {
				f["checksums.txt"] = append(append([]byte{}, f["checksums.txt"]...), []byte(strings.Repeat("0", 64)+"  extra.zip\n")...)
			}},
		{name: "malformed header", files: releaseFiles(t, sign(ours)), failed: true, want: "does not verify",
			edit: func(f map[string][]byte) {
				f["checksums.txt.sig"] = bytes.Replace(f["checksums.txt.sig"], []byte("v1"), []byte("v2"), 1)
			}},
		{name: "signed duplicate line", files: releaseFiles(t, nil), failed: true, archiveFetched: true, want: "checksums.txt lists " + testArchiveName() + " twice.",
			edit: func(f map[string][]byte) {
				f["checksums.txt"] = append(append([]byte{}, f["checksums.txt"]...), []byte(strings.Repeat("0", 64)+"  "+testArchiveName()+"\n")...)
				f["checksums.txt.sig"] = updatertest.Sign(t, f["checksums.txt"], ours)
			}},
		{name: "unknown algorithm", files: releaseFiles(t, sign(ours)), failed: true, want: "does not verify",
			edit: func(f map[string][]byte) {
				f["checksums.txt.sig"] = bytes.Replace(f["checksums.txt.sig"], []byte(" rsa-pkcs1v15-sha256 "), []byte(" rsa-pss-sha256 "), 1)
			}},
		{name: "extra field", files: releaseFiles(t, sign(ours)), failed: true, want: "does not verify",
			edit: func(f map[string][]byte) {
				f["checksums.txt.sig"] = bytes.Replace(f["checksums.txt.sig"], []byte("\ntest-1 "), []byte("\ntest-1 x "), 1)
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.edit != nil {
				tc.edit(tc.files)
			}
			m := newMirror(t, tc.files)
			in := newInstaller(t)
			in.script = script
			out, err := in.run(t, map[string]string{"GRAI_BASE_URL": m.URL})
			if tc.failed {
				if err == nil || !strings.Contains(out, tc.want) || in.installed() {
					t.Fatalf("got %v, want %q\n%s", err, tc.want, out)
				}
				if m.requested(testArchiveName()) && !tc.archiveFetched {
					t.Fatal("the archive was downloaded before the signature verified")
				}
				return
			}
			if err != nil || !strings.Contains(out, tc.want) || !in.installed() || !m.requested("checksums.txt.sig") {
				t.Fatalf("got %v, want %q\n%s", err, tc.want, out)
			}
		})
	}

	// GNU wget, when it is installed here, works the same way.
	if runtime.GOOS == "windows" {
		return
	}
	if wget, err := exec.LookPath("wget"); err == nil {
		if v, _ := exec.Command(wget, "--version").Output(); bytes.Contains(v, []byte("GNU Wget")) {
			for _, signed := range []bool{true, false} {
				files := releaseFiles(t, sign(updatertest.Signer{ID: "test-2", Key: other}))
				if signed {
					files = releaseFiles(t, sign(ours))
				}
				m := newMirror(t, files)
				in := newInstaller(t)
				in.script = script
				out, err := in.run(t, map[string]string{"PATH": fakeTools(t, "curl"), "GRAI_BASE_URL": m.URL})
				if signed != (err == nil) || signed != in.installed() || signed != m.requested(testArchiveName()) {
					t.Fatalf("GNU wget, signed %v: %v\n%s", signed, err, out)
				}
			}
		}
	}
}

// A mirror that redirects from https to plain http is refused, with the
// real curl and, when it is installed here, GNU wget.
func TestInstallerRefusesRedirectToHTTP(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("install.sh")
	}
	signer := updatertest.Signer{ID: "test-1", Key: updatertest.NewKey(t)}
	script := fixtureInstaller(t, signer)
	files := releaseFiles(t, func(sums []byte) []byte { return updatertest.Sign(t, sums, signer) })
	// mirrors returns a plain http mirror and an https mirror that, while
	// redirect is set, redirects every request to it.
	mirrors := func(t *testing.T, redirect *atomic.Bool) (*mirror, map[string]string) {
		plain := newMirror(t, files)
		tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if redirect.Load() {
				http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusFound)
				return
			}
			b, ok := files[strings.TrimPrefix(r.URL.Path, "/")]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Write(b)
		}))
		t.Cleanup(tlsServer.Close)
		root := t.TempDir()
		ca := filepath.Join(root, "ca.pem")
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsServer.Certificate().Raw}), 0o644); err != nil {
			t.Fatal(err)
		}
		wgetrc := filepath.Join(root, "wgetrc")
		if err := os.WriteFile(wgetrc, []byte("ca_certificate = "+ca+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return plain, map[string]string{"GRAI_BASE_URL": tlsServer.URL, "CURL_CA_BUNDLE": ca, "SSL_CERT_FILE": ca, "WGETRC": wgetrc}
	}

	tools := map[string]string{"curl": fakeTools(t, "wget")}
	if wget, err := exec.LookPath("wget"); err == nil {
		if v, _ := exec.Command(wget, "--version").Output(); bytes.Contains(v, []byte("GNU Wget")) {
			tools["GNU wget"] = fakeTools(t, "curl")
		}
	}
	for name, path := range tools {
		t.Run(name, func(t *testing.T) {
			var redirect atomic.Bool
			plain, trust := mirrors(t, &redirect)
			env := map[string]string{"PATH": path}
			for k, v := range trust {
				env[k] = v
			}
			// The mirror works over https without the redirect.
			in := newInstaller(t)
			in.script = script
			if out, err := in.run(t, env); err != nil || !in.installed() {
				t.Fatalf("https mirror: %v\n%s", err, out)
			}
			redirect.Store(true)
			in = newInstaller(t)
			in.script = script
			out, err := in.run(t, env)
			if err == nil || in.installed() {
				t.Fatalf("redirect to http: %v\n%s", err, out)
			}
			if name == "GNU wget" && !strings.Contains(out, "refused a redirect to plain http") {
				t.Fatalf("redirect to http: %s", out)
			}
			if name == "curl" && plain.requested("checksums.txt") {
				t.Fatal("curl followed the redirect to plain http")
			}
		})
	}
}

// install.ps1 runs only on Windows; these checks keep its download rules in
// place where it cannot run. On Windows the tests above run it.
func TestWindowsInstallerDownloadRules(t *testing.T) {
	b, err := os.ReadFile(powershellScript)
	if err != nil {
		t.Fatal(err)
	}
	ps := string(b)
	if strings.Contains(ps, "GRAI_INSTALL_TEST_KEYS") {
		t.Fatal("install.ps1 must use only its embedded release keys")
	}
	for _, bypass := range []string{"Invoke-WebRequest -", "Invoke-RestMethod", "Start-BitsTransfer", "Net.WebClient", "DownloadFile("} {
		if strings.Contains(ps, bypass) {
			t.Errorf("install.ps1 downloads with %s instead of Invoke-GraiDownload", bypass)
		}
	}
	for _, want := range []string{
		"$handler.AllowAutoRedirect = $false",
		"if ($hop -ge 8)",
		`if ($uri.Scheme -eq "https" -and $next.Scheme -ne "https")`,
		`$uri = Assert-GraiUrl "A redirect of $shown" $next.AbsoluteUri`,
		`return @("127.0.0.1", "localhost", "[::1]") -contains $Uri.Host`,
		"must use https:// (plain http is allowed only for 127.0.0.1, localhost or [::1]).",
		"[Security.Cryptography.RSASignaturePadding]::Pkcs1",
		"This installer has no trusted GRAI release key.",
		"checksums.txt is not signed by a GRAI release key (checksums.txt.sig is missing). Nothing was changed.",
		"the signature of checksums.txt does not verify with any GRAI release key. Nothing was changed.",
		"& $Exe clients refresh --from-installer 2>&1",
		`$found -cnotmatch '^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}\z'`,
		"[Version]$found -lt [Version]$GraiLeastVersion",
		`$askSite = -not ($env:GRAI_REPO -or $PSBoundParameters.ContainsKey("Repo") -or $BaseUrl)`,
	} {
		if !strings.Contains(ps, want) {
			t.Errorf("install.ps1 lacks %q", want)
		}
	}
	// The order of the main flow: names and URLs first, the signature
	// before the archive.
	order := []string{
		`$null = Assert-GraiUrl "GRAI_BASE_URL" $BaseUrl`,
		`$null = Assert-GraiUrl "GRAI_JAVA_BASE_URL" $env:GRAI_JAVA_BASE_URL`,
		"$Version = Resolve-LatestVersion",
		`Invoke-GraiDownload "$BaseUrl/checksums.txt" $ChecksumsFile`,
		"$signer = Get-GraiSigner $ChecksumsFile $SignatureFile $GraiReleaseKeys",
		`Invoke-GraiDownload "$BaseUrl/$BinArchive" $BinZipPath`,
		"Assert-Checksum -ChecksumsPath $ChecksumsFile -ArchivePath $BinZipPath",
		"$packageCli = Test-GraiPackages $ExtractedExe",
		"$refresh = Invoke-GraiRefresh $TargetExe",
	}
	last := -1
	for _, step := range order {
		i := strings.Index(ps, step)
		if i < 0 || i < last {
			t.Fatalf("install.ps1: %q is missing or out of order", step)
		}
		last = i
	}
}

func TestInstallerRefreshesClients(t *testing.T) {
	signer := updatertest.Signer{ID: "test-1", Key: updatertest.NewKey(t)}
	script := fixtureInstaller(t, signer)
	m := newMirror(t, releaseFiles(t, func(sums []byte) []byte { return updatertest.Sign(t, sums, signer) }))
	for _, tc := range []struct {
		mode, want, absent string
	}{
		{"", "Refreshed GRAI's client setups.", "WARNING"},
		// A release before clients refresh has nothing to refresh.
		{"old", "", "refresh"},
		{"fail", "Could not refresh GRAI's AI client setups. Run grai clients refresh.", "Refreshed"},
	} {
		t.Run("mode "+tc.mode, func(t *testing.T) {
			in := newInstaller(t)
			in.script = script
			call := filepath.Join(in.root, "refresh-call")
			out, err := in.run(t, map[string]string{"GRAI_BASE_URL": m.URL, "TEST_GRAI_REFRESH": tc.mode, "TEST_REFRESH_CALL": call})
			if err != nil || !in.installed() {
				t.Fatalf("install failed: %v\n%s", err, out)
			}
			got, err := os.ReadFile(call)
			if want := "clients\nrefresh\n--from-installer\n" + in.home; err != nil || string(got) != want {
				t.Fatalf("refresh call %q, want %q (%v)", got, want, err)
			}
			if !strings.Contains(out, tc.want) || strings.Contains(strings.ReplaceAll(out, "grai clients refresh", ""), tc.absent) {
				t.Fatalf("output lacks %q or has %q:\n%s", tc.want, tc.absent, out)
			}
		})
	}
}
