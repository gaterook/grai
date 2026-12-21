package packages

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

// pinnedRelease is the release file of the Azul build GRAI pins.
func pinnedRelease(t *testing.T) string {
	t.Helper()
	implementor, java, ok := pinnedZulu(javaPrefix)
	if !ok {
		t.Fatalf("javaPrefix %q does not name a Zulu build", javaPrefix)
	}
	return fmt.Sprintf("IMPLEMENTOR=\"Azul Systems, Inc.\"\nIMPLEMENTOR_VERSION=%q\nJAVA_VERSION=%q\nOS_NAME=\"Darwin\"\n", implementor, java)
}

func TestPinnedZulu(t *testing.T) {
	// The mapping seen in a real Zulu release file: the archive
	// zulu25.38.109-ca-jre25.0.5.0.3-<platform> carries
	// IMPLEMENTOR_VERSION="Zulu25.38+109-CA" and JAVA_VERSION="25.0.5.0.3".
	for prefix, want := range map[string][2]string{
		"zulu25.38.109-ca-jre25.0.5.0.3-": {"Zulu25.38+109-CA", "25.0.5.0.3"},
		javaPrefix:                        {"Zulu25.38+201-CA", "25.0.5.1"},
	} {
		impl, java, ok := pinnedZulu(prefix)
		if !ok || impl != want[0] || java != want[1] {
			t.Errorf("pinnedZulu(%q) = %q %q %t", prefix, impl, java, ok)
		}
	}
	for _, bad := range []string{"", "zulu25-ca-jre25-", "temurin25.0.1-", "zulu25.38.201-ca-jdk25.0.5.1-"} {
		if _, _, ok := pinnedZulu(bad); ok {
			t.Errorf("pinnedZulu(%q) accepted", bad)
		}
	}
}

func mkdirs(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func names(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func TestCleanupRemovesStaleStages(t *testing.T) {
	home := t.TempDir()
	rt := filepath.Join(home, "runtime")
	hex32 := strings.Repeat("0123456789abcdef", 2)
	// Stages: only GRAI makes these names; they go whatever they hold.
	mkdirs(t, filepath.Join(rt, ".jre-123", "bin"), filepath.Join(rt, ".jre.AbC123"), filepath.Join(rt, ".jre-"+hex32))
	// Backups GRAI can attribute to itself go.
	writeFile(t, filepath.Join(rt, ".jre-99.backup", jreMarker), "")
	writeFile(t, filepath.Join(rt, "jre.backup-Xy12Z9", "release"), pinnedRelease(t))
	writeFile(t, filepath.Join(rt, "jre.backup-"+hex32, "zulu-25.jre", "Contents", "Home", "release"), pinnedRelease(t))
	// Backups it cannot attribute stay: no marker, another build, a marker
	// that is no empty regular file, a release file that links out.
	writeFile(t, filepath.Join(rt, ".jre-5.backup", "bin", "java"), "theirs")
	writeFile(t, filepath.Join(rt, "jre.backup-AAAAAA", "release"), strings.Replace(pinnedRelease(t), "+201", "+109", 1))
	writeFile(t, filepath.Join(rt, "jre.backup-BBBBBB", jreMarker), "not empty")
	outside := filepath.Join(t.TempDir(), "release")
	writeFile(t, outside, pinnedRelease(t))
	mkdirs(t, filepath.Join(rt, "jre.backup-CCCCCC"))
	links := runtime.GOOS != "windows"
	if links {
		if err := os.Symlink(outside, filepath.Join(rt, "jre.backup-CCCCCC", "release")); err != nil {
			t.Fatal(err)
		}
		// A link with a stage's name is no stage, and its target stays.
		target := t.TempDir()
		writeFile(t, filepath.Join(target, "keep"), "keep")
		if err := os.Symlink(target, filepath.Join(rt, ".jre-777")); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := os.Stat(filepath.Join(target, "keep")); err != nil {
				t.Error("followed a link out of the runtime directory")
			}
		})
	}
	// Lookalike names stay.
	mkdirs(t, filepath.Join(rt, ".jre-12a"), filepath.Join(rt, ".jre.toolong7"), filepath.Join(rt, "jre.backup"), filepath.Join(rt, ".jre-1.backup.old"), filepath.Join(rt, "jre.backup-AAAAAAA"))
	writeFile(t, filepath.Join(rt, ".jre-888"), "a file")
	// The active runtime is not a leftover.
	writeFile(t, filepath.Join(rt, "jre", "release"), "IMPLEMENTOR=\"Someone\"\n")

	root, err := os.OpenRoot(home)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	// While Java is activated, a stage of an installer that may run right
	// now stays; older leftovers go.
	old := time.Now().Add(-time.Hour)
	for _, name := range []string{".jre-123", ".jre-99.backup"} {
		if err := os.Chtimes(filepath.Join(rt, name), old, old); err != nil {
			t.Fatal(err)
		}
	}
	if err := cleanupJavaLeftovers(root, staleJavaAge); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".jre-123", ".jre-99.backup"} {
		if _, err := os.Lstat(filepath.Join(rt, name)); !os.IsNotExist(err) {
			t.Fatalf("old %s kept", name)
		}
	}
	if _, err := os.Stat(filepath.Join(rt, ".jre.AbC123")); err != nil {
		t.Fatal("a fresh stage was removed")
	}

	if err := Cleanup(t.Context(), root); err != nil {
		t.Fatal(err)
	}
	want := ".jre-1.backup.old,.jre-12a,.jre-5.backup,.jre-888,.jre.toolong7,jre,jre.backup,jre.backup-AAAAAA,jre.backup-AAAAAAA,jre.backup-BBBBBB,jre.backup-CCCCCC"
	if links {
		want = strings.Replace(want, ".jre-5.backup,", ".jre-5.backup,.jre-777,", 1)
	}
	if got := names(t, rt); got != want {
		t.Fatalf("left:\n%s\nwant:\n%s", got, want)
	}
	kept := KeptJavaRuntimes(home)
	if len(kept) != 4 || kept[0] != filepath.Join(rt, ".jre-5.backup") {
		t.Fatalf("kept: %v", kept)
	}
	if got := KeptJavaNotice(kept[0]); !strings.HasPrefix(got, "GRAI cannot tell whether it installed the Java runtime kept at ") {
		t.Fatalf("notice: %s", got)
	}
}

// fakeJava caches an archive whose java prints the given major version.
func fakeJava(t *testing.T, home string, major int) Asset {
	t.Helper()
	data := javaArchive(t, "pkg", major)
	a := Asset{ID: "java-25", File: "pkg.tar.gz", SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
	writeFile(t, ArchivePath(home, a), string(data))
	if err := Prefetch(t.Context(), home, "", a); err != nil {
		t.Fatal(err)
	}
	return a
}

func javaArchive(t *testing.T, name string, major int) []byte {
	t.Helper()
	java := fmt.Sprintf("#!/bin/sh\necho 'openjdk version \"%d.0.1\"' >&2\n", major)
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: name + "/bin/java", Mode: 0o755, Size: int64(len(java))}); err != nil {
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
	return b.Bytes()
}

func TestJavaReplacementRemovesManagedBackup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix test executable")
	}
	for name, tc := range map[string]struct {
		file, body string
		kept       bool
	}{
		"marked":            {jreMarker, "", false},
		"pinned azul build": {"release", "", false},
		"someone else's":    {"release", "IMPLEMENTOR=\"Someone\"\n", true},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			body := tc.body
			if tc.file == "release" && body == "" {
				body = pinnedRelease(t)
			}
			// A broken earlier runtime: no java at all.
			writeFile(t, filepath.Join(home, "runtime", "jre", tc.file), body)
			a := fakeJava(t, home, 25)
			if err := activateJava(t.Context(), home, "", a); err != nil {
				t.Fatal(err)
			}
			rt := filepath.Join(home, "runtime")
			got := names(t, rt)
			if !tc.kept {
				if got != "jre" {
					t.Fatalf("left %s", got)
				}
				return
			}
			kept := KeptJavaRuntimes(home)
			if len(kept) != 1 || got != filepath.Base(kept[0])+",jre" {
				t.Fatalf("left %s, kept %v", got, kept)
			}
			if b, err := os.ReadFile(filepath.Join(kept[0], "release")); err != nil || string(b) != body {
				t.Fatal("the kept runtime changed")
			}
			if _, err := os.Stat(filepath.Join(rt, "jre", jreMarker)); err != nil {
				t.Fatal("new runtime is not marked")
			}
		})
	}
}
