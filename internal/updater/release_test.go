package updater

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/gaterook/grai/internal/updater/updatertest"
)

func TestAssetName(t *testing.T) {
	for _, tc := range []struct{ v, goos, arch, want string }{
		{"0.8.0", "darwin", "arm64", "grai-0.8.0-darwin-arm64.tar.gz"},
		{"v0.8.0", "linux", "amd64", "grai-0.8.0-linux-amd64.tar.gz"},
		{"1.0.0-rc.1", "windows", "arm64", "grai-1.0.0-rc.1-windows-arm64.zip"},
	} {
		if got := AssetName(tc.v, tc.goos, tc.arch); got != tc.want {
			t.Errorf("AssetName(%q, %q, %q) = %q, want %q", tc.v, tc.goos, tc.arch, got, tc.want)
		}
	}
}

func TestParseChecksums(t *testing.T) {
	h := strings.Repeat("ab", 32)
	H := strings.ToUpper(h)
	good := h + "  grai-1.0.0-linux-amd64.tar.gz\n" + h + " *grai-1.0.0-windows-amd64.zip\n\n" + H + "  grai.mcpb"
	table, err := ParseChecksums([]byte(good))
	if err != nil || len(table) != 3 || table["grai-1.0.0-windows-amd64.zip"] != h || table["grai.mcpb"] != h {
		t.Fatalf("valid file: %v %v", table, err)
	}
	for name, text := range map[string]string{
		"short hash":      h[:62] + "  a.tar.gz\n",
		"non-hex":         strings.Repeat("zz", 32) + "  a.tar.gz\n",
		"one space":       h + " a.tar.gz\n",
		"three spaces":    h + "   a.tar.gz\n",
		"tab":             h + "\ta.tar.gz\n",
		"path":            h + "  dist/a.tar.gz\n",
		"backslash":       h + "  dist\\a.tar.gz\n",
		"escaped line":    "\\" + h + "  a\\nb\n",
		"carriage return": h + "  a.tar.gz\r\n",
		"trailing space":  h + "  a.tar.gz \n",
		"dot-dot":         h + "  ..\n",
		"empty name":      h + "  \n",
		"duplicate":       h + "  a.tar.gz\n" + h + " *a.tar.gz\n",
		"comment":         "# checksums\n" + h + "  a.tar.gz\n",
		"bsd format":      "SHA256 (a.tar.gz) = " + h + "\n",
		"not utf-8":       h + "  a\xff.tar.gz\n",
		"too large":       strings.Repeat(h+"  a.tar.gz\n", MaxChecksumsBytes/70+1),
	} {
		if _, err := ParseChecksums([]byte(text)); !errors.Is(err, ErrInvalidChecksums) {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
}

type tarEntry struct {
	name     string
	typeflag byte
	body     string
	size     int64 // declared size when no body is written
}

func tarGz(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Typeflag: e.typeflag, Mode: 0o755, Size: int64(len(e.body))}
		if e.typeflag == tar.TypeSymlink || e.typeflag == tar.TypeLink {
			hdr.Linkname, hdr.Size = "target", 0
		}
		if e.typeflag == tar.TypeDir {
			hdr.Size = 0
		}
		if e.size > 0 {
			hdr.Size = e.size
			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}
			// A header that claims more data than follows: the size check
			// must refuse it before anything is read.
			tw.Flush()
			gw.Close()
			return buf.Bytes()
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type zipEntry struct {
	name    string
	mode    os.FileMode
	body    string
	rawSize uint64
}

func zipOf(t *testing.T, entries ...zipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		if e.rawSize > 0 {
			w, err := zw.CreateRaw(&zip.FileHeader{Name: e.name, Method: zip.Store, UncompressedSize64: e.rawSize, CompressedSize64: uint64(len(e.body))})
			if err != nil {
				t.Fatal(err)
			}
			w.Write([]byte(e.body))
			continue
		}
		hdr := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		mode := e.mode
		if mode == 0 {
			mode = 0o755
		}
		hdr.SetMode(mode)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestExtractRequiresSingleRootBinary(t *testing.T) {
	reg := byte(tar.TypeReg)
	accept := map[string][]byte{
		"root binary":            tarGz(t, tarEntry{name: "grai", typeflag: reg, body: "bin"}),
		"dot prefix":             tarGz(t, tarEntry{name: "./grai", typeflag: reg, body: "bin"}),
		"extra entries ignored":  tarGz(t, tarEntry{name: "./", typeflag: tar.TypeDir}, tarEntry{name: "LICENSE", typeflag: reg, body: "text"}, tarEntry{name: "grai", typeflag: reg, body: "bin"}, tarEntry{name: "docs/grai", typeflag: reg, body: "nested"}, tarEntry{name: "docs/link", typeflag: tar.TypeSymlink}),
		"upper case is another":  tarGz(t, tarEntry{name: "GRAI", typeflag: reg, body: "other"}, tarEntry{name: "grai", typeflag: reg, body: "bin"}),
		"directory then binary ": tarGz(t, tarEntry{name: "x/", typeflag: tar.TypeDir}, tarEntry{name: "grai", typeflag: reg, body: "bin"}),
	}
	for name, archive := range accept {
		b, err := extractRootBinary(archive, "a.tar.gz", "grai", false)
		if err != nil || string(b) != "bin" {
			t.Errorf("%s: %q %v", name, b, err)
		}
	}
	refuse := map[string]struct {
		archive []byte
		want    error
	}{
		"nested only":    {tarGz(t, tarEntry{name: "x/grai", typeflag: reg, body: "bin"}), ErrBinaryNotInArchive},
		"empty":          {tarGz(t), ErrBinaryNotInArchive},
		"two roots":      {tarGz(t, tarEntry{name: "grai", typeflag: reg, body: "a"}, tarEntry{name: "./grai", typeflag: reg, body: "b"}), ErrDuplicateBinary},
		"symlink":        {tarGz(t, tarEntry{name: "grai", typeflag: tar.TypeSymlink}), ErrArchiveUnsafePath},
		"hard link":      {tarGz(t, tarEntry{name: "grai", typeflag: tar.TypeLink}), ErrArchiveUnsafePath},
		"directory":      {tarGz(t, tarEntry{name: "grai/", typeflag: tar.TypeDir}), ErrArchiveUnsafePath},
		"traversal":      {tarGz(t, tarEntry{name: "../grai", typeflag: reg, body: "bin"}), ErrArchiveUnsafePath},
		"absolute":       {tarGz(t, tarEntry{name: "/etc/x", typeflag: reg, body: "x"}, tarEntry{name: "grai", typeflag: reg, body: "bin"}), ErrArchiveUnsafePath},
		"case on unix":   {tarGz(t, tarEntry{name: "GRAI", typeflag: reg, body: "bin"}), ErrBinaryNotInArchive},
		"other format":   {[]byte("raw binary"), ErrBinaryNotInArchive},
		"declared large": {tarGz(t, tarEntry{name: "grai", typeflag: reg, size: MaxBinaryBytes + 1}), nil},
	}
	for name, tc := range refuse {
		archiveName := "a.tar.gz"
		if name == "other format" {
			archiveName = "grai-bin"
		}
		_, err := extractRootBinary(tc.archive, archiveName, "grai", false)
		if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) || (tc.want == nil && !strings.Contains(err.Error(), "exceeds")) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// Zip archives, as Windows releases use, with Windows' case rules.
	if b, err := extractRootBinary(zipOf(t, zipEntry{name: "README.txt", body: "x"}, zipEntry{name: "GRAI.EXE", body: "bin"}), "a.zip", "grai.exe", true); err != nil || string(b) != "bin" {
		t.Errorf("zip: %q %v", b, err)
	}
	for name, tc := range map[string]struct {
		archive []byte
		want    error
	}{
		"zip case duplicate": {zipOf(t, zipEntry{name: "grai.exe", body: "a"}, zipEntry{name: "GRAI.exe", body: "b"}), ErrDuplicateBinary},
		"zip nested":         {zipOf(t, zipEntry{name: "bin/grai.exe", body: "a"}), ErrBinaryNotInArchive},
		"zip symlink":        {zipOf(t, zipEntry{name: "grai.exe", mode: os.ModeSymlink | 0o777, body: "target"}), ErrArchiveUnsafePath},
		"zip traversal":      {zipOf(t, zipEntry{name: "..\\grai.exe", body: "a"}), ErrArchiveUnsafePath},
		"zip declared large": {zipOf(t, zipEntry{name: "grai.exe", body: "a", rawSize: MaxBinaryBytes + 1}), nil},
	} {
		_, err := extractRootBinary(tc.archive, "a.zip", "grai.exe", true)
		if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) || (tc.want == nil && !strings.Contains(err.Error(), "exceeds")) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A release is matched only by exact name, even when a different asset
// carries the matching platform. A name listed twice is ambiguous.
func TestManifestHasNoPlatformFallback(t *testing.T) {
	other := AssetInfo{Name: "grai_9.9.9_darwin_arm64.tar.gz", OS: "darwin", Arch: "arm64", URL: "https://github.com/x/other"}
	exact := AssetInfo{Name: AssetName("9.9.9", "darwin", "arm64"), URL: "https://github.com/x/exact"}
	u := New(Options{OS: "darwin", Arch: "arm64"})
	for _, github := range []bool{false, true} {
		m := &ReleaseManifest{Version: "9.9.9", github: github, Assets: []AssetInfo{other}}
		if _, err := u.resolveRelease(t.Context(), m, m.Version); !errors.Is(err, ErrAssetNotFound) {
			t.Fatalf("github=%v: matched the wrong name: %v", github, err)
		}
		m.Assets = append(m.Assets, exact, exact)
		if _, err := u.resolveRelease(t.Context(), m, m.Version); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("github=%v: duplicate: %v", github, err)
		}
	}
}

// releaseServer serves a direct-feed release from memory.
type releaseServer struct {
	*httptest.Server
	mu    sync.Mutex
	files map[string][]byte
	hits  []string
}

func newReleaseServer(t *testing.T) *releaseServer {
	t.Helper()
	rs := &releaseServer{files: map[string][]byte{}}
	rs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rs.mu.Lock()
		rs.hits = append(rs.hits, r.URL.Path)
		b, ok := rs.files[r.URL.Path]
		rs.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(rs.Close)
	return rs
}

func (rs *releaseServer) set(path string, b []byte) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if b == nil {
		delete(rs.files, path)
		return
	}
	rs.files[path] = b
}

func (rs *releaseServer) fetched(path string) bool {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	for _, h := range rs.hits {
		if h == path {
			return true
		}
	}
	return false
}

// publish signs the checksum list for the assets at /rel/manifest.json.
// An explicit list lets a test sign malformed input or omit both files.
func (rs *releaseServer) publish(t *testing.T, v string, assets map[string][]byte, stated map[string]string, sums *string) []ReleaseKey {
	t.Helper()
	m := ReleaseManifest{Version: v}
	for name, body := range assets {
		rs.set("/rel/"+name, body)
		m.Assets = append(m.Assets, AssetInfo{OS: runtime.GOOS, Arch: runtime.GOARCH, Name: name, URL: rs.URL + "/rel/" + name, SHA256: stated[name]})
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	rs.set("/rel/manifest.json", b)
	if sums != nil && *sums == "" {
		rs.set("/rel/checksums.txt", nil)
		rs.set("/rel/checksums.txt.sig", nil)
		return nil
	}
	data := updatertest.Checksums(assets)
	if sums != nil {
		data = []byte(*sums)
	}
	release := signTestChecksums(t, data)
	rs.set("/rel/checksums.txt", release.sums)
	rs.set("/rel/checksums.txt.sig", release.sig)
	return release.keys
}

func platformArchive(t *testing.T, body string) []byte {
	t.Helper()
	if runtime.GOOS == "windows" {
		return zipOf(t, zipEntry{name: "grai.exe", body: body})
	}
	return tarGz(t, tarEntry{name: "grai", typeflag: tar.TypeReg, body: body})
}

func writeTarget(t *testing.T) string {
	t.Helper()
	target := filepath.Join(t.TempDir(), binaryName())
	if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	return target
}

func targetBody(t *testing.T, target string) string {
	t.Helper()
	b, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func ptr(s string) *string { return &s }

func TestExactAssetOnly(t *testing.T) {
	rs := newReleaseServer(t)
	v := "9.9.9"
	exact := AssetName(v, runtime.GOOS, runtime.GOARCH)
	decoys := map[string][]byte{
		"grai-runtime-9.9.9.tar.gz": platformArchive(t, "runtime"),
		fmt.Sprintf("grai-driver-%s-%s.tar.gz", runtime.GOOS, runtime.GOARCH): platformArchive(t, "driver"),
		"grai-bin":     []byte("raw"),
		exact + ".sig": []byte("sig"),
		strings.TrimSuffix(exact, ".tar.gz") + ".sbom.json":             []byte("{}"),
		strings.ToUpper(exact):                                          platformArchive(t, "upper"),
		"grai_9.9.9_" + runtime.GOOS + "_" + runtime.GOARCH + ".tar.gz": platformArchive(t, "underscore"),
	}
	direct := Options{CurrentVersion: "1.0.0", ManifestURL: rs.URL + "/rel/manifest.json"}
	direct.ExtraKeys = rs.publish(t, v, decoys, nil, nil)
	u := New(direct)
	target := writeTarget(t)
	_, err := u.ApplyRelease(t.Context(), ReleaseRequest{Target: target})
	want := fmt.Sprintf("Release v9.9.9 has no %s; nothing was changed.", exact)
	if !errors.Is(err, ErrAssetNotFound) || err.Error() != want {
		t.Fatalf("decoys only: %v", err)
	}
	for name := range decoys {
		if rs.fetched("/rel/" + name) {
			t.Fatalf("decoy %s downloaded", name)
		}
	}
	if targetBody(t, target) != "old" {
		t.Fatal("binary changed")
	}

	// A direct feed cannot promote a decoy through its platform fields.
	if check, err := u.ForceCheck(t.Context()); !errors.Is(err, ErrAssetNotFound) || check.UpdateAvailable || check.Asset != nil {
		t.Fatalf("direct decoys: %+v %v", check, err)
	}
	if check, err := legacyUpdater(direct).ForceCheck(t.Context()); err != nil || check.UpdateAvailable || check.Asset != nil {
		t.Fatalf("legacy direct decoys: %+v %v", check, err)
	}

	// With the exact archive present, only it is downloaded.
	decoys[exact] = platformArchive(t, "new")
	direct.ExtraKeys = rs.publish(t, v, decoys, nil, nil)
	u = New(direct)
	res, err := u.ApplyRelease(t.Context(), ReleaseRequest{Target: target})
	if err != nil || !res.SignatureVerified || targetBody(t, target) != "new" || res.NewVersion != v {
		t.Fatalf("exact asset: %+v %v", res, err)
	}
	for name := range decoys {
		if name != exact && rs.fetched("/rel/"+name) {
			t.Fatalf("decoy %s downloaded", name)
		}
	}

	// The GitHub format chooses by exact name too; decoys are no assets.
	fake := &fakeNet{routes: map[string]func() *http.Response{}}
	var ghAssets []map[string]any
	for name := range decoys {
		if name == exact {
			continue
		}
		ghAssets = append(ghAssets, map[string]any{"name": name, "browser_download_url": "https://github.com/x/" + name})
	}
	rel, _ := json.Marshal(map[string]any{"tag_name": "v9.9.9", "assets": ghAssets})
	fake.routes[githubLatestURL] = ok(rel)
	opts := Options{CurrentVersion: "1.0.0", ManifestURL: githubLatestURL, HTTPClient: &http.Client{Transport: fake}}
	if check, err := New(opts).ForceCheck(t.Context()); !errors.Is(err, ErrAssetNotFound) || check.UpdateAvailable || check.Asset != nil {
		t.Fatalf("github decoys: %+v %v", check, err)
	}
	check, err := legacyUpdater(opts).ForceCheck(t.Context())
	if err != nil || check.Asset != nil || check.UpdateAvailable || len(check.Manifest.Assets) != 0 {
		t.Fatalf("legacy github decoys: %+v %v", check, err)
	}
}

func TestApplyReleaseChecksums(t *testing.T) {
	v := "9.9.9"
	exact := AssetName(v, runtime.GOOS, runtime.GOARCH)
	archive := platformArchive(t, "new")
	good := sha256Hex(archive)
	other := strings.Repeat("0", 64)
	for _, tc := range []struct {
		name   string
		sums   *string
		stated string
		body   []byte
		want   error
		notice string
	}{
		{name: "checksums.txt", notice: "signed by GRAI release key fixture"},
		{name: "manifest agrees", stated: good, notice: "signed by GRAI release key fixture"},
		{name: "no checksums.txt, manifest hash", sums: ptr(""), stated: good, notice: "SHA-256 in the release manifest"},
		{name: "no hash at all", sums: ptr(""), want: ErrMissingChecksum},
		{name: "manifest disagrees", stated: other, want: ErrChecksumConflict},
		{name: "manifest hash unusable", stated: "xyz", want: ErrInvalidManifest},
		{name: "line missing", sums: ptr(good + "  grai-9.9.8-" + runtime.GOOS + "-" + runtime.GOARCH + ".tar.gz\n"), want: ErrMissingChecksum},
		{name: "malformed", sums: ptr(good + "  " + exact + "\ngarbage\n"), want: ErrInvalidChecksums},
		{name: "duplicate line", sums: ptr(good + "  " + exact + "\n" + other + "  " + exact + "\n"), want: ErrInvalidChecksums},
		{name: "wrong line", sums: ptr(other + "  " + exact + "\n"), want: ErrChecksumMismatch},
		{name: "archive altered", body: platformArchive(t, "evil"), stated: good, sums: ptr(""), want: ErrChecksumMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rs := newReleaseServer(t)
			body := archive
			if tc.body != nil {
				body = tc.body
			}
			keys := rs.publish(t, v, map[string][]byte{exact: body}, map[string]string{exact: tc.stated}, tc.sums)
			opts := Options{CurrentVersion: "1.0.0", ManifestURL: rs.URL + "/rel/manifest.json", ExtraKeys: keys}
			u := New(opts)
			target := writeTarget(t)
			hasSums := tc.sums == nil || *tc.sums != ""
			if !hasSums {
				// Only older clients may rely on a manifest hash alone.
				if _, err := u.ApplyRelease(t.Context(), ReleaseRequest{Target: target}); !errors.Is(err, ErrSignatureMissing) || targetBody(t, target) != "old" || rs.fetched("/rel/"+exact) {
					t.Fatalf("manifest hash cannot replace signed checksums: %v", err)
				}
				u = legacyUpdater(opts)
			}
			res, err := u.ApplyRelease(t.Context(), ReleaseRequest{Target: target})
			if tc.want != nil {
				if !errors.Is(err, tc.want) || targetBody(t, target) != "old" {
					t.Fatalf("want %v, got %v (binary %q)", tc.want, err, targetBody(t, target))
				}
				if !strings.Contains(err.Error(), "othing was changed") && !errors.Is(err, ErrChecksumMismatch) {
					t.Fatalf("message: %v", err)
				}
				return
			}
			if err != nil || targetBody(t, target) != "new" {
				t.Fatalf("apply: %v", err)
			}
			if len(res.Notices) != 1 || !strings.Contains(res.Notices[0], tc.notice) || res.SignatureVerified != hasSums {
				t.Fatalf("notices: %+v", res)
			}
		})
	}

	// An explicit checksumsUrl must exist; only the implicit sibling may be
	// missing.
	rs := newReleaseServer(t)
	m, _ := json.Marshal(ReleaseManifest{Version: v, ChecksumsURL: rs.URL + "/elsewhere/checksums.txt", Assets: []AssetInfo{{Name: exact, URL: rs.URL + "/rel/" + exact, SHA256: good}}})
	rs.set("/rel/manifest.json", m)
	rs.set("/rel/"+exact, archive)
	release := signTestRelease(t, exact, archive)
	u := New(Options{CurrentVersion: "1.0.0", ManifestURL: rs.URL + "/rel/manifest.json", ExtraKeys: release.keys})
	target := writeTarget(t)
	var status *StatusError
	if _, err := u.ApplyRelease(t.Context(), ReleaseRequest{Target: target}); !errors.As(err, &status) || status.Code != 404 {
		t.Fatalf("explicit checksums URL: %v", err)
	}
	rs.set("/elsewhere/checksums.txt", release.sums)
	rs.set("/rel/checksums.txt.sig", release.sig)
	if res, err := u.ApplyRelease(t.Context(), ReleaseRequest{Target: target}); err != nil || !res.SignatureVerified || targetBody(t, target) != "new" {
		t.Fatalf("explicit checksums URL served: %v", err)
	}
}

func TestVersionBinding(t *testing.T) {
	rs := newReleaseServer(t)
	older := AssetName("9.9.8", runtime.GOOS, runtime.GOARCH)
	archive := platformArchive(t, "new")
	// The manifest claims 9.9.9, but only the 9.9.8 archive exists and is
	// listed: nothing installs.
	m, _ := json.Marshal(ReleaseManifest{Version: "9.9.9", Assets: []AssetInfo{{Name: older, URL: rs.URL + "/rel/" + older}}})
	rs.set("/rel/manifest.json", m)
	rs.set("/rel/"+older, archive)
	release := signTestRelease(t, older, archive)
	rs.set("/rel/checksums.txt", release.sums)
	rs.set("/rel/checksums.txt.sig", release.sig)
	u := New(Options{CurrentVersion: "1.0.0", ManifestURL: rs.URL + "/rel/manifest.json", ExtraKeys: release.keys})
	target := writeTarget(t)
	if _, err := u.ApplyRelease(t.Context(), ReleaseRequest{Target: target}); !errors.Is(err, ErrAssetNotFound) {
		t.Fatalf("mislabelled release: %v", err)
	}
	// An asset entry renamed to the expected name still needs its own line.
	exact := AssetName("9.9.9", runtime.GOOS, runtime.GOARCH)
	m, _ = json.Marshal(ReleaseManifest{Version: "9.9.9", Assets: []AssetInfo{{Name: exact, URL: rs.URL + "/rel/" + older}}})
	rs.set("/rel/manifest.json", m)
	if _, err := u.ApplyRelease(t.Context(), ReleaseRequest{Target: target}); !errors.Is(err, ErrMissingChecksum) {
		t.Fatalf("renamed entry: %v", err)
	}
	// A requested version must be the one the feed answers.
	if _, err := u.ApplyRelease(t.Context(), ReleaseRequest{Target: target, Version: "v9.9.8"}); !errors.Is(err, ErrVersionMismatch) {
		t.Fatalf("requested version: %v", err)
	}
	if targetBody(t, target) != "old" {
		t.Fatal("binary changed")
	}
	// Unusable versions never become file names.
	for _, bad := range []string{"../9.9.9", "9.9", "9.9.9/x", ""} {
		m, _ = json.Marshal(ReleaseManifest{Version: bad})
		rs.set("/rel/manifest.json", m)
		if _, err := u.ApplyRelease(t.Context(), ReleaseRequest{Target: target}); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("version %q: %v", bad, err)
		}
	}
}

func TestVersionRules(t *testing.T) {
	rs := newReleaseServer(t)
	v := "9.9.9"
	exact := AssetName(v, runtime.GOOS, runtime.GOARCH)
	keys := rs.publish(t, v, map[string][]byte{exact: platformArchive(t, "new")}, nil, nil)
	for _, tc := range []struct {
		name    string
		current string
		req     ReleaseRequest
		want    error
		down    bool
	}{
		{name: "newer", current: "9.9.8"},
		{name: "same", current: "9.9.9", want: ErrNoUpdateAvailable},
		{name: "same with build metadata", current: "9.9.9+12.gabcdef0", want: ErrNoUpdateAvailable},
		{name: "reinstall", current: "9.9.9", req: ReleaseRequest{Reinstall: true}},
		{name: "feed behind", current: "10.0.0", want: ErrNoUpdateAvailable},
		{name: "feed behind, reinstall", current: "10.0.0", req: ReleaseRequest{Reinstall: true}, want: ErrNoUpdateAvailable},
		{name: "requested older", current: "10.0.0", req: ReleaseRequest{Version: "v9.9.9"}, want: ErrDowngradeRefused},
		{name: "requested older, allowed", current: "10.0.0", req: ReleaseRequest{Version: "9.9.9", AllowDowngrade: true}, down: true},
		{name: "requested newer", current: "1.0.0", req: ReleaseRequest{Version: "9.9.9", AllowDowngrade: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := New(Options{CurrentVersion: tc.current, ManifestURL: rs.URL + "/rel/manifest.json", ExtraKeys: keys})
			req := tc.req
			req.Target = writeTarget(t)
			res, err := u.ApplyRelease(t.Context(), req)
			if tc.want != nil {
				if !errors.Is(err, tc.want) || targetBody(t, req.Target) != "old" {
					t.Fatalf("want %v, got %v", tc.want, err)
				}
				return
			}
			if err != nil || !res.SignatureVerified || res.Downgrade != tc.down || targetBody(t, req.Target) != "new" {
				t.Fatalf("got %+v %v", res, err)
			}
		})
	}
}

func TestGitHubChecksumsStrict(t *testing.T) {
	archive := platformArchive(t, "new")
	exact := AssetName("9.9.9", runtime.GOOS, runtime.GOARCH)
	good := sha256Hex(archive)
	serve := func(t *testing.T, sums string, digest string) Options {
		t.Helper()
		assets := []map[string]any{{"name": exact, "browser_download_url": "https://github.com/r/" + exact, "digest": digest}}
		net := &fakeNet{routes: map[string]func() *http.Response{"https://github.com/r/" + exact: ok(archive)}}
		opts := Options{CurrentVersion: "1.0.0", ManifestURL: githubLatestURL, HTTPClient: &http.Client{Transport: net}}
		if sums != "" {
			release := signTestChecksums(t, []byte(sums))
			opts.ExtraKeys = release.keys
			for name, data := range map[string][]byte{"checksums.txt": release.sums, "checksums.txt.sig": release.sig} {
				url := "https://github.com/r/" + name
				assets = append(assets, map[string]any{"name": name, "browser_download_url": url})
				net.routes[url] = ok(data)
			}
		}
		rel, _ := json.Marshal(map[string]any{"tag_name": "v9.9.9", "assets": assets})
		net.routes[githubLatestURL] = ok(rel)
		return opts
	}
	for _, tc := range []struct {
		name, sums, digest string
		want               error
	}{
		{name: "checksums", sums: good + "  " + exact + "\n"},
		{name: "digest only", digest: "sha256:" + good},
		{name: "both agree", sums: good + "  " + exact + "\n", digest: "sha256:" + good},
		{name: "digest disagrees", sums: good + "  " + exact + "\n", digest: "sha256:" + strings.Repeat("1", 64), want: ErrChecksumConflict},
		{name: "malformed checksums", sums: "junk\n", digest: "sha256:" + good, want: ErrInvalidChecksums},
		{name: "no line, digest present", sums: strings.Repeat("2", 64) + "  other.zip\n", digest: "sha256:" + good, want: ErrMissingChecksum},
		{name: "nothing", want: ErrMissingChecksum},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := serve(t, tc.sums, tc.digest)
			u := New(opts)
			target := writeTarget(t)
			if tc.sums == "" {
				if _, err := u.ApplyRelease(t.Context(), ReleaseRequest{Target: target}); !errors.Is(err, ErrSignatureMissing) || targetBody(t, target) != "old" {
					t.Fatalf("GitHub digest cannot replace signed checksums: %v", err)
				}
				u = legacyUpdater(opts)
			}
			res, err := u.ApplyRelease(t.Context(), ReleaseRequest{Target: target})
			if (tc.want == nil) != (err == nil) || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
			if err == nil && res.SignatureVerified != (tc.sums != "") {
				t.Fatalf("incorrect verification status: %+v", res)
			}
			if want := map[bool]string{true: "new", false: "old"}[tc.want == nil]; targetBody(t, target) != want {
				t.Fatalf("binary %q", targetBody(t, target))
			}
		})
	}
}

func TestOldBinaryNameMatcher(t *testing.T) {
	for _, tc := range []struct {
		name    string
		unix    bool
		windows bool
		base    string
	}{
		{"grai.old", true, true, "grai"},
		{"grai.old-abcdefghijk2", true, true, "grai"},
		{"grai.old-ABCDEFGHIJK2", false, true, "grai"},
		{"GRAI.old", false, true, "grai"},
		{"grai.exe.old-234567abcdef", true, true, "grai.exe"},
		{"grai.old-abcdefghijk", false, false, "grai"},
		{"grai.old-abcdefghijk1", false, false, "grai"},
		{"grai.old-abcdefghijk22", false, false, "grai"},
		{"grai.older", false, false, "grai"},
		{"grai.old.bak", false, false, "grai"},
		{"grai", false, false, "grai"},
		{"xgrai.old", false, false, "grai"},
		{"other.old", false, false, "grai"},
		{"grai.exe.old", false, false, "grai"},
		{"grai.old", false, false, "grai.exe"},
	} {
		if got := oldBinaryPattern(tc.base, false).MatchString(tc.name); got != tc.unix {
			t.Errorf("unix %s/%s: %t", tc.base, tc.name, got)
		}
		if got := oldBinaryPattern(tc.base, true).MatchString(tc.name); got != tc.windows {
			t.Errorf("windows %s/%s: %t", tc.base, tc.name, got)
		}
	}
	seen := map[string]bool{}
	for range 50 {
		name, err := newOldName("/x/grai")
		if err != nil || !oldBinaryPattern("grai", false).MatchString(filepath.Base(name)) || seen[name] {
			t.Fatalf("newOldName: %q %v", name, err)
		}
		seen[name] = true
	}

	dir := t.TempDir()
	exe := filepath.Join(dir, "grai")
	files := map[string]bool{ // name -> removed
		"grai": false, "grai.old": true, "grai.old-abcdefghijk2": true, "grai.old-zzzzzzzzzzzz": true,
		"grai.older": false, "notes.txt": false, "grai.old-short": false,
	}
	for name := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A directory and a link with matching names are left alone.
	if err := os.Mkdir(filepath.Join(dir, "grai.old-dirdirdirdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "keep")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	linked := runtime.GOOS != "windows" && os.Symlink(outside, filepath.Join(dir, "grai.old-linklinklink")) == nil
	if err := CleanupOldBinaries(exe); err != nil {
		t.Fatal(err)
	}
	for name, removed := range files {
		if _, err := os.Lstat(filepath.Join(dir, name)); removed != errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: removed=%t, err=%v", name, removed, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "grai.old-dirdirdirdir")); err != nil {
		t.Error("directory removed")
	}
	if linked {
		if _, err := os.Lstat(filepath.Join(dir, "grai.old-linklinklink")); err != nil {
			t.Error("link removed")
		}
	}
	if _, err := os.Stat(outside); err != nil {
		t.Error("link target removed")
	}
}

func TestCheckRechecksLegacyOffers(t *testing.T) {
	t.Setenv("GRAI_NO_AUTO_UPDATE", "")
	rs := newReleaseServer(t)
	exact := AssetName("9.9.9", runtime.GOOS, runtime.GOARCH)
	archive := platformArchive(t, "new")
	release := signTestRelease(t, exact, archive)
	signedRelease(t, rs, archive, release.sums, release.sig, "")
	u := New(Options{CurrentVersion: "1.0.0", GraiHome: t.TempDir(), ManifestURL: rs.URL + "/rel/manifest.json", ExtraKeys: release.keys})
	for _, tc := range []struct {
		name   string
		signed bool
	}{
		{"grai-bin", true},
		{AssetName("9.9.8", runtime.GOOS, runtime.GOARCH), true},
		{exact, false},
	} {
		st := UpdateState{
			LastCheckedAt: u.opts.Now(), CurrentVersion: "1.0.0", LatestVersion: "9.9.9",
			UpdateAvailable: true, SignatureVerified: tc.signed,
			Asset: &AssetInfo{OS: runtime.GOOS, Arch: runtime.GOARCH, Name: tc.name, URL: rs.URL + "/rel/" + tc.name, SHA256: sha256Hex(archive)},
		}
		if err := u.updateState(func(saved *UpdateState) { *saved = st }); err != nil {
			t.Fatal(err)
		}
		got, err := u.Check(t.Context())
		if err != nil || got.Cached || !got.UpdateAvailable || got.Asset == nil || got.Asset.Name != exact || got.Asset.SHA256 != sha256Hex(archive) {
			t.Fatalf("cached %q, signed=%t: %+v %v", tc.name, tc.signed, got, err)
		}
	}
	if rs.fetched("/rel/" + exact) {
		t.Fatal("a check fetched the archive")
	}
}

func TestApplyRefusesRawBinaryInSignedRelease(t *testing.T) {
	rs := newReleaseServer(t)
	exact := AssetName("9.9.9", runtime.GOOS, runtime.GOARCH)
	raw := []byte("a raw executable instead of an archive")
	release := signTestRelease(t, exact, raw)
	signedRelease(t, rs, raw, release.sums, release.sig, "")
	u := New(Options{CurrentVersion: "1.0.0", ManifestURL: rs.URL + "/rel/manifest.json", ExtraKeys: release.keys})
	target := writeTarget(t)
	if _, err := u.ApplyRelease(t.Context(), ReleaseRequest{Target: target}); err == nil || !rs.fetched("/rel/"+exact) || targetBody(t, target) != "old" {
		t.Fatalf("signed raw binary: %v", err)
	}
}
