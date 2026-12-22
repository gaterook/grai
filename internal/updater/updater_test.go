package updater

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/updater/updatertest"
)

// A fresh key signs the checksums for each test release. The same fixture
// serves both direct manifests and GitHub releases.
type testRelease struct {
	keys      []ReleaseKey
	sums, sig []byte
}

func signTestRelease(t *testing.T, name string, archive []byte) testRelease {
	t.Helper()
	return signTestChecksums(t, updatertest.Checksums(map[string][]byte{name: archive}))
}

func signTestChecksums(t *testing.T, sums []byte) testRelease {
	t.Helper()
	key := updatertest.NewKey(t)
	return testRelease{
		keys: []ReleaseKey{{ID: "fixture", PEM: updatertest.PEM(t, key)}},
		sums: sums,
		sig:  updatertest.Sign(t, sums, updatertest.Signer{ID: "fixture", Key: key}),
	}
}

func (r testRelease) serve(w http.ResponseWriter, req *http.Request) bool {
	switch req.URL.Path {
	case "/checksums.txt", "/assets/checksums.txt":
		_, _ = w.Write(r.sums)
	case "/checksums.txt.sig", "/assets/checksums.txt.sig":
		_, _ = w.Write(r.sig)
	default:
		return false
	}
	return true
}

func buildTarGz(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, content := range entries {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o755,
			Size: int64(len(content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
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

func buildZip(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestCompareSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0.0", "1.0.0", 0},
		{"v1.2.3", "1.2.3", 0},
		{"1.2.3", "1.2.4", -1},
		{"1.3.0", "1.2.9", 1},
		{"2.0.0", "1.99.99", 1},
		{"1.0.0-alpha", "1.0.0", -1},
		{"1.0.0-alpha.1", "1.0.0-alpha.2", -1},
		{"1.0.0-alpha.2", "1.0.0-alpha.10", -1},
		{"1.0.0-alpha", "1.0.0-beta", -1},
		{"1.0.0+build1", "1.0.0+build2", 0},
		{"0.6.0", "0.6.0-2-gf3c5cca", 0},
		{"0.6.0", "0.6.0+2.gf3c5cca", 0},
		{"0.6.0", "0.6.0-2-gf3c5cca-dirty", 0},
		{"0.6.0", "0.6.0-dirty", 0},
		{"0.6.1", "0.6.0-2-gf3c5cca", 1},
		{"0.6.1", "0.6.0+2.gf3c5cca", 1},
		{"0.6.0-rc.1-2-gf3c5cca", "0.6.0", -1},
	}
	for _, tc := range cases {
		if got := CompareSemver(tc.a, tc.b); got != tc.want {
			t.Fatalf("CompareSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestDirectManifestCheckCacheOptOutAndApplyTarGz(t *testing.T) {
	ctx := context.Background()
	newBin := []byte("#!/bin/sh\necho grai v1.2.0\n")
	archive := buildTarGz(t, map[string][]byte{"grai": newBin})
	archiveSHA := sha256Hex(archive)
	name := AssetName("1.2.0", "darwin", "arm64")
	release := signTestRelease(t, name, archive)
	var tampered atomic.Bool

	var manifestHits atomic.Int32
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if release.serve(w, r) {
			return
		}
		switch r.URL.Path {
		case "/manifest.json":
			manifestHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(ReleaseManifest{
				Version:    "1.2.0",
				ReleasedAt: "2026-12-17T00:00:00Z",
				Notes:      "Security & performance release",
				Assets: []AssetInfo{
					{
						OS:     "darwin",
						Arch:   "arm64",
						Name:   name,
						URL:    srvURL + "/downloads/" + name,
						SHA256: archiveSHA,
						Size:   int64(len(archive)),
					},
				},
			})
		case "/downloads/" + name:
			if tampered.Load() {
				_, _ = w.Write([]byte("tampered archive"))
				return
			}
			w.Header().Set("Content-Type", "application/gzip")
			_, _ = w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	home := t.TempDir()
	now := time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC)

	up := New(Options{
		ExtraKeys:      release.keys,
		CurrentVersion: "1.0.0",
		GraiHome:       home,
		ManifestURL:    srv.URL + "/manifest.json",
		CheckInterval:  6 * time.Hour,
		OS:             "darwin",
		Arch:           "arm64",
		BinaryName:     "grai",
		Now:            func() time.Time { return now },
	})

	// 1. GRAI_NO_AUTO_UPDATE=1 skips automatic Check without hitting network!
	t.Setenv("GRAI_NO_AUTO_UPDATE", "1")
	skipped, err := up.Check(ctx)
	if err != nil || !skipped.Skipped || manifestHits.Load() != 0 {
		t.Fatalf("expected skipped check with 0 hits, got res=%+v hits=%d err=%v", skipped, manifestHits.Load(), err)
	}
	t.Setenv("GRAI_NO_AUTO_UPDATE", "")

	// 2. First Check fetches manifest and caches state in <home>/run/update-state.json.
	res1, err := up.Check(ctx)
	if err != nil {
		t.Fatalf("Check 1: %v", err)
	}
	if !res1.UpdateAvailable || res1.LatestVersion != "1.2.0" || res1.Cached || manifestHits.Load() != 1 {
		t.Fatalf("unexpected Check 1 result: %+v hits=%d", res1, manifestHits.Load())
	}
	if _, err := os.Stat(up.StatePath()); err != nil {
		t.Fatalf("update-state.json missing: %v", err)
	}

	// 3. Second Check within 6h TTL returns cached state without network call.
	now = now.Add(2 * time.Hour)
	res2, err := up.Check(ctx)
	if err != nil || !res2.Cached || !res2.UpdateAvailable || manifestHits.Load() != 1 {
		t.Fatalf("expected cached Check 2 with 1 total hit, got res=%+v hits=%d err=%v", res2, manifestHits.Load(), err)
	}

	// 4. After 6h TTL expires, Check fetches again.
	now = now.Add(5 * time.Hour)
	res3, err := up.Check(ctx)
	if err != nil || res3.Cached || manifestHits.Load() != 2 {
		t.Fatalf("expected fresh Check 3 after TTL, got res=%+v hits=%d err=%v", res3, manifestHits.Load(), err)
	}

	// 5. ApplyRelease atomically replaces target binary and verifies SHA-256.
	targetPath := filepath.Join(t.TempDir(), "grai")
	if err := os.WriteFile(targetPath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	applied, err := up.ApplyRelease(ctx, ReleaseRequest{Target: targetPath})
	if err != nil {
		t.Fatalf("ApplyRelease: %v", err)
	}
	if applied.NewVersion != "1.2.0" || !applied.SignatureVerified || applied.SHA256 != archiveSHA {
		t.Fatalf("unexpected ApplyResult: %+v", applied)
	}
	installed, err := os.ReadFile(targetPath)
	if err != nil || !bytes.Equal(installed, newBin) {
		t.Fatalf("installed binary mismatch: got %q err=%v", string(installed), err)
	}

	// 6. A new download must still match the signed digest.
	tampered.Store(true)
	if _, err := up.ApplyRelease(ctx, ReleaseRequest{Target: targetPath}); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch, got %v", err)
	}
}

func TestGitHubReleasesFormatZipAndZipSlipRejection(t *testing.T) {
	ctx := context.Background()

	winBin := []byte("MZ-mock-windows-grai-binary")
	zipBytes := buildZip(t, map[string][]byte{"grai.exe": winBin})
	zipSHA := sha256Hex(zipBytes)
	release := signTestRelease(t, AssetName("2.1.0", "windows", "amd64"), zipBytes)

	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if release.serve(w, r) {
			return
		}
		switch r.URL.Path {
		case "/repos/gaterook/grai/releases/latest":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name":     "v2.1.0",
				"published_at": "2026-12-17T12:00:00Z",
				"body":         "GitHub release notes",
				"assets": []map[string]any{
					{
						"name":                 "grai-2.1.0-windows-amd64.mcpb",
						"browser_download_url": srvURL + "/assets/grai-2.1.0-windows-amd64.mcpb",
						"size":                 1024,
					},
					{
						"name":                 "grai-runtime-2.1.0.zip",
						"browser_download_url": srvURL + "/assets/grai-runtime-2.1.0.zip",
						"size":                 2048,
					},
					{
						"name":                 "grai-2.1.0-windows-amd64.zip",
						"browser_download_url": srvURL + "/assets/grai-2.1.0-windows-amd64.zip",
						"size":                 len(zipBytes),
					},
					{
						"name":                 "checksums.txt",
						"browser_download_url": srvURL + "/assets/checksums.txt",
						"size":                 len(release.sums),
					},
					{
						"name":                 "checksums.txt.sig",
						"browser_download_url": srvURL + "/assets/checksums.txt.sig",
						"size":                 len(release.sig),
					},
				},
			})
		case "/assets/grai-2.1.0-windows-amd64.zip":
			w.Header().Set("Content-Type", "application/zip")
			_, _ = w.Write(zipBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	up := New(Options{
		ExtraKeys:      release.keys,
		CurrentVersion: "2.0.0",
		GraiHome:       t.TempDir(),
		ManifestURL:    srv.URL + "/repos/gaterook/grai/releases/latest",
		OS:             "windows",
		Arch:           "amd64",
		BinaryName:     "grai.exe",
	})

	targetPath := filepath.Join(t.TempDir(), "grai.exe")
	_ = os.WriteFile(targetPath, []byte("old-win-bin"), 0o755)

	applied, err := up.ApplyRelease(ctx, ReleaseRequest{Target: targetPath})
	if err != nil {
		t.Fatalf("GitHub Releases zip ApplyRelease: %v", err)
	}
	if applied.NewVersion != "2.1.0" || !applied.SignatureVerified || applied.SHA256 != zipSHA {
		t.Fatalf("unexpected ApplyResult: %+v", applied)
	}
	got, err := os.ReadFile(targetPath)
	if err != nil || !bytes.Equal(got, winBin) {
		t.Fatalf("zip-extracted binary mismatch: got %q err=%v", string(got), err)
	}

	// Verify CleanupOldBinaries cleans up <execPath>.old cleanly.
	oldBackup := targetPath + ".old"
	_ = os.WriteFile(oldBackup, []byte("stale"), 0o600)
	if err := CleanupOldBinaries(targetPath); err != nil {
		t.Fatalf("CleanupOldBinaries: %v", err)
	}
	if _, err := os.Stat(oldBackup); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected .old file removed, got err=%v", err)
	}

	// Verify zip-slip entry rejection for both zip and tar.gz!
	evilZip := buildZip(t, map[string][]byte{"../../evil/grai.exe": []byte("pwn"), "grai.exe": winBin})
	if _, err := extractRootBinary(evilZip, "x.zip", "grai.exe", true); !errors.Is(err, ErrArchiveUnsafePath) {
		t.Fatalf("expected ErrArchiveUnsafePath for zip-slip, got %v", err)
	}
	evilTar := buildTarGz(t, map[string][]byte{"../grai": []byte("pwn")})
	if _, err := extractRootBinary(evilTar, "x.tar.gz", "grai", false); !errors.Is(err, ErrArchiveUnsafePath) {
		t.Fatalf("expected ErrArchiveUnsafePath for tar-slip, got %v", err)
	}
}
