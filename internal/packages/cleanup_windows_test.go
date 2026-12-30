package packages

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestCleanupLockedWorker(t *testing.T) {
	for _, tc := range []string{"released", "cancelled", "still locked", "replaced"} {
		t.Run(tc, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			dir := "packages/active/" + strings.Repeat("a", 64)
			if err := root.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path := dir + "/grai-worker.exe"
			if err := root.WriteFile(cacheMarker, nil, 0600); err != nil {
				t.Fatal(err)
			}
			if err := root.WriteFile(path, []byte("worker"), 0600); err != nil {
				t.Fatal(err)
			}
			// Windows opens this handle without FILE_SHARE_DELETE.
			f, err := os.Open(filepath.Join(root.Name(), path))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if err := root.Remove(path); err == nil {
				t.Fatal("expected a locked executable")
			}
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				switch tc {
				case "released":
					time.AfterFunc(120*time.Millisecond, func() { f.Close() })
				case "replaced":
					time.AfterFunc(100*time.Millisecond, func() {
						f.Close()
						if err := root.Rename(path, path+".old"); err != nil {
							t.Error(err)
							return
						}
						if err := root.WriteFile(path, []byte("replacement"), 0600); err != nil {
							t.Error(err)
						}
					})
				case "cancelled":
					time.AfterFunc(70*time.Millisecond, cancel)
				}
				start := time.Now()
				err := Cleanup(ctx, root)
				if tc == "released" {
					if err != nil {
						t.Fatal(err)
					}
					if _, err := root.Lstat(path); !os.IsNotExist(err) {
						t.Fatalf("worker left behind: %v", err)
					}
					return
				}
				if err == nil || time.Since(start) > 3*time.Second {
					t.Fatalf("expected bounded failure, got %v after %s", err, time.Since(start))
				}
				if tc == "cancelled" && !errors.Is(err, context.Canceled) {
					t.Fatalf("expected cancellation, got %v", err)
				}
				if _, err := root.Lstat(path); err != nil {
					t.Fatalf("worker vanished: %v", err)
				}
				if tc == "replaced" {
					if b, err := root.ReadFile(path); err != nil || string(b) != "replacement" {
						t.Fatalf("replacement lost: %q, %v", b, err)
					}
				}
			})
		})
	}
}

func TestPublishJavaAfterVersionProbe(t *testing.T) {
	dir := t.TempDir()
	stage, dst := filepath.Join(dir, ".jre-123"), filepath.Join(dir, "jre-x64")
	if err := os.Mkdir(stage, 0700); err != nil {
		t.Fatal(err)
	}
	// Hold a Windows handle without FILE_SHARE_DELETE, as the JVM can do.
	f, err := os.Open(stage)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Rename(stage, dst); err == nil {
		t.Fatal("expected a locked JRE")
	}
	synctest.Test(t, func(t *testing.T) {
		// As long as a virus scanner on a busy computer. The time is not real here.
		time.AfterFunc(20*time.Second, func() { f.Close() })
		if err := publishJava(t.Context(), stage, dst); err != nil {
			t.Fatal(err)
		}
	})
	if info, err := os.Stat(dst); err != nil || !info.IsDir() {
		t.Fatalf("missing private JRE: %v", err)
	}
}
