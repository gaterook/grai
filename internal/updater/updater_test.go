package updater

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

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

func TestDirectManifestCheckCacheOptOutAndApplyTarGzEd25519(t *testing.T) {
	ctx := context.Background()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	newBin := []byte("#!/bin/sh\necho grai v1.2.0\n")
	archive := buildTarGz(t, map[string][]byte{"grai": newBin})
	archiveSHA := sha256Hex(archive)
	archiveSig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, archive))

	var manifestHits atomic.Int32
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
						OS:        "darwin",
						Arch:      "arm64",
						Name:      "grai_1.2.0_darwin_arm64.tar.gz",
						URL:       srvURL + "/downloads/grai_1.2.0_darwin_arm64.tar.gz",
						SHA256:    archiveSHA,
						Size:      int64(len(archive)),
						Signature: archiveSig,
					},
				},
			})
		case "/downloads/grai_1.2.0_darwin_arm64.tar.gz":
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
		CurrentVersion: "1.0.0",
		GraiHome:       home,
		ManifestURL:    srv.URL + "/manifest.json",
		CheckInterval:  6 * time.Hour,
		OS:             "darwin",
		Arch:           "arm64",
		BinaryName:     "grai",
		PublicKey:      pub,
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

	// 5. Apply atomically replaces target binary and verifies SHA-256 + Ed25519!
	targetPath := filepath.Join(t.TempDir(), "grai")
	if err := os.WriteFile(targetPath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	applied, err := up.Apply(ctx, targetPath)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if applied.NewVersion != "1.2.0" || !applied.SignatureVerified || applied.SHA256 != archiveSHA {
		t.Fatalf("unexpected ApplyResult: %+v", applied)
	}
	installed, err := os.ReadFile(targetPath)
	if err != nil || !bytes.Equal(installed, newBin) {
		t.Fatalf("installed binary mismatch: got %q err=%v", string(installed), err)
	}

	// 6. Tampered SHA-256 rejected!
	tamperedAsset := *res1.Asset
	tamperedAsset.SHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	if _, err := up.ApplyAsset(ctx, "1.2.0", tamperedAsset, targetPath); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch, got %v", err)
	}

	// 7. Tampered Ed25519 signature rejected!
	badSigAsset := *res1.Asset
	badSig := make([]byte, ed25519.SignatureSize)
	badSigAsset.Signature = base64.StdEncoding.EncodeToString(badSig)
	if _, err := up.ApplyAsset(ctx, "1.2.0", badSigAsset, targetPath); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid, got %v", err)
	}
}

func TestGitHubReleasesFormatZipAndZipSlipRejection(t *testing.T) {
	ctx := context.Background()

	winBin := []byte("MZ-mock-windows-grai-binary")
	zipBytes := buildZip(t, map[string][]byte{"grai.exe": winBin})
	zipSHA := sha256Hex(zipBytes)

	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
						"size":                 128,
					},
				},
			})
		case "/assets/checksums.txt":
			fmt.Fprintf(w, "%s  grai-2.1.0-windows-amd64.zip\n", zipSHA)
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
		CurrentVersion: "2.0.0",
		GraiHome:       t.TempDir(),
		ManifestURL:    srv.URL + "/repos/gaterook/grai/releases/latest",
		OS:             "windows",
		Arch:           "amd64",
		BinaryName:     "grai.exe",
	})

	targetPath := filepath.Join(t.TempDir(), "grai.exe")
	_ = os.WriteFile(targetPath, []byte("old-win-bin"), 0o755)

	applied, err := up.Apply(ctx, targetPath)
	if err != nil {
		t.Fatalf("GitHub Releases zip Apply: %v", err)
	}
	if applied.NewVersion != "2.1.0" || applied.SHA256 != zipSHA {
		t.Fatalf("unexpected ApplyResult: %+v", applied)
	}
	got, err := os.ReadFile(targetPath)
	if err != nil || !bytes.Equal(got, winBin) {
		t.Fatalf("zip-extracted binary mismatch: got %q err=%v", string(got), err)
	}

	// Verify CleanupOldBinary cleans up <execPath>.old cleanly.
	oldBackup := targetPath + ".old"
	_ = os.WriteFile(oldBackup, []byte("stale"), 0o600)
	if err := CleanupOldBinary(targetPath); err != nil {
		t.Fatalf("CleanupOldBinary: %v", err)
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
