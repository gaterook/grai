package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/packages"
)

func TestUninstallCancelsDetachedPrefetch(t *testing.T) {
	if os.Getenv("GRAI_TEST_UNINSTALL_PREFETCH") == "1" {
		packages.Release = func() packages.Index {
			return packages.Index{Version: "test", Assets: []packages.Asset{{
				ID: "driver", File: "driver.gz", SHA256: strings.Repeat("a", 64), Size: 1024,
			}}}
		}
		app := &App{HomeDir: os.Getenv("GRAI_HOME"), Stdout: os.Stdout, Stderr: os.Stderr}
		if err := app.cmdPackages(t.Context(), []string{"prefetch"}); !errors.Is(err, context.Canceled) {
			t.Fatalf("download was not canceled by uninstall: %v", err)
		}
		return
	}
	app := uninstallFixture(t)
	home := os.Getenv("GRAI_HOME")
	started := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("partial"))
		w.(http.Flusher).Flush()
		started <- struct{}{}
		<-r.Context().Done()
	}))
	defer srv.Close()
	if err := (packages.Sources{BaseURL: srv.URL}).Save(home, "test"); err != nil {
		t.Fatal(err)
	}
	// No daemon, database, vault or runtime exists yet.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestUninstallCancelsDetachedPrefetch$")
	cmd.Env = append(os.Environ(), "GRAI_TEST_UNINSTALL_PREFETCH=1", "GRAI_BASE_URL="+srv.URL, "GRAI_PREFETCH_JOB="+rand.Text())
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatalf("prefetch did not start: %v, %s", cmd.Wait(), out.String())
	}
	if code := Run(ctx, app, []string{"uninstall", "--purge"}); code != 0 {
		t.Fatalf("uninstall: %s", app.Stderr)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("prefetch process: %v, %s", err, &out)
	}
	// A child scheduled after removal cannot recreate the cache.
	if _, closeJob, err := packages.BeginJob(ctx, home, true); err == nil {
		closeJob()
		t.Fatal("detached job reopened an uninstalled cache")
	}
	for _, path := range []string{app.ExePath, home} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected %s: %v", path, err)
		}
	}
}

func TestUninstallPreservesUnrelatedPackages(t *testing.T) {
	app := uninstallFixture(t)
	home := os.Getenv("GRAI_HOME")
	if err := (packages.Sources{BaseURL: "https://example.invalid"}).Save(home, "test"); err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("b", 64)
	keep := []string{
		"grai.db", "packages/README", "packages/source-notes.json", "packages/prefetch-user.log",
		"packages/archives/user.tar.gz", "packages/active/third-party/example.jar",
		"packages/active/" + digest + "/notes", "runtime/jre/bin/java",
	}
	remove := []string{
		"packages/locks/" + digest + ".lock", "packages/archives/" + digest + ".gz",
		"packages/archives/." + digest + ".tar.gz.part-1234", "packages/active/" + digest + "/driver.jar",
	}
	for _, name := range append(keep, remove...) {
		path := filepath.Join(home, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if code := Run(t.Context(), app, []string{"uninstall"}); code != 0 {
		t.Fatal(app.Stderr)
	}
	for _, name := range keep {
		if _, err := os.Stat(filepath.Join(home, name)); err != nil {
			t.Error(err)
		}
	}
	for _, name := range append(remove, "packages/source-test.json") {
		if _, err := os.Stat(filepath.Join(home, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("unexpected %s: %v", name, err)
		}
	}
}

func TestUninstallRejectsRedirectedPackages(t *testing.T) {
	app := uninstallFixture(t)
	home := os.Getenv("GRAI_HOME")
	if err := (packages.Sources{}).Save(home, "test"); err != nil {
		t.Fatal(err)
	}
	other := t.TempDir()
	if err := os.Symlink(other, filepath.Join(home, "packages", "archives")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	archive := filepath.Join(other, strings.Repeat("f", 64)+".gz")
	if err := os.WriteFile(archive, []byte("external"), 0600); err != nil {
		t.Fatal(err)
	}
	if Run(t.Context(), app, []string{"uninstall", "--purge"}) == 0 {
		t.Fatal("accepted redirected package directory")
	}
	for _, path := range []string{app.ExePath, archive} {
		if _, err := os.Stat(path); err != nil {
			t.Error(err)
		}
	}
}
