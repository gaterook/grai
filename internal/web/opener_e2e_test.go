//go:build grai_e2e

package web

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The e2e build never opens a real browser: without GRAI_E2E_BROWSER_LOG it opens
// nothing, and with it it appends each link to that file, created with mode 0600.
func TestE2EOpenerFailsClosedAndLogsLinks(t *testing.T) {
	if !e2eBrowserHook {
		t.Fatal("the grai_e2e build must have the browser hook")
	}
	ctx := context.Background()
	_, srv, base := newSignInTestServer(t)

	t.Setenv(e2eBrowserLogEnv, "")
	if err := defaultBrowserOpener(base + "/t/x"); err == nil || !strings.Contains(err.Error(), e2eBrowserLogEnv) {
		t.Fatalf("without %s the e2e opener must fail, got %v", e2eBrowserLogEnv, err)
	}
	if _, err := srv.OpenInBrowser(ctx, ScreenConsole, "", ""); err == nil || !strings.Contains(err.Error(), e2eBrowserLogEnv) {
		t.Fatalf("without %s GRAI must open no page, got %v", e2eBrowserLogEnv, err)
	}

	log := filepath.Join(t.TempDir(), "browser.log")
	t.Setenv(e2eBrowserLogEnv, log)
	for _, screen := range []string{ScreenConsole, ScreenApprovals} {
		if _, err := srv.OpenInBrowser(ctx, screen, "", ""); err != nil {
			t.Fatalf("open %s: %v", screen, err)
		}
	}
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("the log holds %d links, want 2: %q", len(lines), raw)
	}
	for i, target := range []string{"/console", "/approvals"} {
		if !strings.HasPrefix(lines[i], base+"/t/") {
			t.Fatalf("line %d is not a sign-in link: %q", i, lines[i])
		}
		if _, got := openSignInPage(t, newJarClient(t), lines[i]); got != target {
			t.Fatalf("line %d leads to %q, want %q", i, got, target)
		}
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(log)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("the log's mode is %v, want 0600", fi.Mode().Perm())
		}
	}
}
