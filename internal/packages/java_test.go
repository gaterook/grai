package packages

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

func TestJavaPinsMatchLegacyInstallers(t *testing.T) {
	sh, err := os.ReadFile("../../scripts/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	ps, err := os.ReadFile("../../scripts/install.ps1")
	if err != nil {
		t.Fatal(err)
	}
	for platform, digest := range javaPins {
		script := sh
		if strings.HasPrefix(platform, "win_") {
			script = ps
		}
		if !validDigest(digest) || !bytes.Contains(script, []byte(javaPrefix)) || !bytes.Contains(script, []byte(platform)) || !bytes.Contains(script, []byte(digest)) {
			t.Errorf("pin for %s differs from standalone installer", platform)
		}
	}
	// The installers recognise the pinned build by its release file, as
	// pinnedAzulJava does.
	implementor, java, ok := pinnedZulu(javaPrefix)
	if !ok {
		t.Fatal("javaPrefix names no Zulu build")
	}
	for name, script := range map[string][]byte{"install.sh": sh, "install.ps1": ps} {
		for _, want := range []string{`"` + implementor + `"`, `"` + java + `"`, `IMPLEMENTOR="Azul Systems, Inc."`} {
			if !bytes.Contains(script, []byte(want)) {
				t.Errorf("%s does not recognise the pinned build by %s", name, want)
			}
		}
	}
}

func TestJavaArchive(t *testing.T) {
	tests := []struct {
		name, link string
		valid      bool
	}{
		{"pkg/bin/java", "", true},
		{"pkg/legal/example/license", "../base/license", true},
		{"pkg/../../outside", "", false},
		{"pkg/..\\outside", "", false},
		{"wrong/bin/java", "", false},
		{"pkg/abs", "/etc/passwd", false},
		{"pkg/rel", "../outside", false},
		{"pkg/self", "self", false},
	}
	for _, tc := range tests {
		if tc.link != "" && runtime.GOOS == "windows" {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "pkg.tar.gz")
			f, err := os.Create(file)
			if err != nil {
				t.Fatal(err)
			}
			gz := gzip.NewWriter(f)
			tw := tar.NewWriter(gz)
			if err := tw.WriteHeader(&tar.Header{Name: "pkg/legal/base/license", Mode: 0600}); err != nil {
				t.Fatal(err)
			}
			h := &tar.Header{Name: tc.name, Mode: 0755}
			if tc.link != "" {
				h.Typeflag = tar.TypeSymlink
				h.Linkname = tc.link
			}
			for _, err := range []error{tw.WriteHeader(h), tw.Close(), gz.Close(), f.Close()} {
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := extractJava(t.Context(), file, filepath.Base(file), t.TempDir()); (err == nil) != tc.valid {
				t.Fatalf("extract tar valid=%v, error=%v", tc.valid, err)
			}
			if tc.link != "" {
				return
			}
			file = filepath.Join(t.TempDir(), "pkg.zip")
			f, err = os.Create(file)
			if err != nil {
				t.Fatal(err)
			}
			zw := zip.NewWriter(f)
			w, err := zw.Create(tc.name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(w, "payload"); err != nil {
				t.Fatal(err)
			}
			if err := zw.Close(); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			if err := extractJava(t.Context(), file, filepath.Base(file), t.TempDir()); (err == nil) != tc.valid {
				t.Fatalf("extract zip valid=%v, error=%v", tc.valid, err)
			}
		})
	}
}

func TestInstallJavaFromCache(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix test executable")
	}
	home := t.TempDir()
	dir := filepath.Join(home, "runtime", "jre")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "marker"), []byte("previous"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, major := range []int{21, 25} {
		java := fmt.Sprintf("#!/bin/sh\necho 'openjdk version \"%d.0.1\"' >&2\n", major)
		var b bytes.Buffer
		gz := gzip.NewWriter(&b)
		tw := tar.NewWriter(gz)
		if err := tw.WriteHeader(&tar.Header{Name: "pkg/bin/java", Mode: 0755, Size: int64(len(java))}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, java); err != nil {
			t.Fatal(err)
		}
		for _, err := range []error{tw.Close(), gz.Close()} {
			if err != nil {
				t.Fatal(err)
			}
		}
		a := Asset{ID: "java-25", File: "pkg.tar.gz", SHA256: fmt.Sprintf("%x", sha256.Sum256(b.Bytes()))}
		archive := ArchivePath(home, a)
		if err := os.MkdirAll(filepath.Dir(archive), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(archive, b.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		if err := Prefetch(t.Context(), home, "", a); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(dir, "marker")); err != nil {
			t.Fatal("prefetch changed runtime")
		}
		if major == 21 {
			if err := activateJava(t.Context(), home, "", a); err == nil {
				t.Fatal("accepted Java 21")
			}
			if _, err := os.Stat(filepath.Join(dir, "marker")); err != nil {
				t.Fatal("invalid JRE replaced existing one")
			}
			continue
		}
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				if err := activateJava(t.Context(), home, "", a); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if entries, err := os.ReadDir(filepath.Dir(dir)); err != nil || len(entries) != 2 {
			t.Fatalf("expected one JRE and one backup, got %v, %v", entries, err)
		}
	}
	if err := EnsureJava(t.Context(), home, ""); err != nil {
		t.Fatal(err)
	}
	if p, major, err := gpp.LocateJava("", home); err != nil || p != filepath.Join(dir, "bin", "java") || major != 25 {
		t.Fatalf("expected private Java 25, got %q %d %v", p, major, err)
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := Cleanup(t.Context(), root); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, filepath.Join(home, "packages")} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("uninstall left managed files in %s: %v", path, err)
		}
	}
	backups, err := filepath.Glob(filepath.Join(home, "runtime", ".jre-*.backup", "marker"))
	if err != nil || len(backups) != 1 {
		t.Fatalf("uninstall lost the previous JRE: %v, %v", backups, err)
	}
}

// Use the same opt-in as the standalone installer test for vendor integration.
func TestJavaVendorArchive(t *testing.T) {
	if os.Getenv("GRAI_TEST_DOWNLOAD_JAVA") != "1" {
		t.Skip("set GRAI_TEST_DOWNLOAD_JAVA=1 to download the checksum-pinned JRE")
	}
	home := t.TempDir()
	a, err := javaAsset(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := Prefetch(t.Context(), home, "https://cdn.azul.com/zulu/bin", a); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, "runtime")); !os.IsNotExist(err) {
		t.Fatal("prefetch unpacked Java")
	}
	if err := activateJava(t.Context(), home, "", a); err != nil {
		t.Fatal(err)
	}
	if p, _, err := gpp.LocateJava("", home); err != nil || !strings.HasPrefix(p, filepath.Join(home, "runtime", privateJavaDir(a))+string(os.PathSeparator)) {
		t.Fatalf("did not locate private Java 25, got %q %v", p, err)
	}
}

func TestCleanupPrivateX64Runtime(t *testing.T) {
	for _, managed := range []bool{false, true} {
		home := t.TempDir()
		dir := filepath.Join(home, "runtime", "jre-x64")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if managed {
			if err := os.WriteFile(filepath.Join(dir, jreMarker), nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		root, err := os.OpenRoot(home)
		if err != nil {
			t.Fatal(err)
		}
		if Installed(root) != managed {
			t.Fatal("unexpected Java ownership")
		}
		err = Cleanup(t.Context(), root)
		root.Close()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(dir); managed && !os.IsNotExist(err) || !managed && err != nil {
			t.Errorf("managed=%v, stat: %v", managed, err)
		}
	}
}
