package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"strconv"
	"strings"
	"testing"
	"time"
)

func newJarClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Jar: jar}
}

// runningOn makes SignInLinkForTerminal act as on the given system for one test.
func runningOn(t *testing.T, goos string) {
	t.Helper()
	was := terminalLinkOS
	terminalLinkOS = goos
	t.Cleanup(func() { terminalLinkOS = was })
}

// M6: on Linux, WSL included, `grai open` may print a sign-in link with the ssh -L
// command that forwards GRAI's port, but only after GRAI could not open that page in a
// browser, once per failure and within a minute. On macOS and Windows a sign-in link
// never appears in a terminal.
func TestSignInLinkForTerminalOnlyOnLinuxAfterAFailedOpen(t *testing.T) {
	ctx := context.Background()
	_, srv, base := newSignInTestServer(t)
	opened := 0
	browserWorks := false
	srv.SetBrowserOpener(func(string) error {
		opened++
		if browserWorks {
			return nil
		}
		return errors.New("no display")
	})
	links := func() int {
		srv.linkMu.Lock()
		defer srv.linkMu.Unlock()
		return len(srv.signInLinks)
	}

	for _, goos := range []string{"darwin", "windows"} {
		runningOn(t, goos)
		if _, err := srv.OpenInBrowser(ctx, ScreenConsole, "", ""); err == nil {
			t.Fatal("the opener failed: OpenInBrowser must say so")
		}
		before := links()
		if got, err := srv.SignInLinkForTerminal(ctx, ScreenConsole, "", ""); err == nil || got.URL != "" || links() != before {
			t.Fatalf("on %s a sign-in link must never be given for a terminal: %+v %v", goos, got, err)
		}
	}

	runningOn(t, "linux")
	srv.openMu.Lock()
	srv.openFailed = nil // what the other systems recorded
	srv.openMu.Unlock()
	if _, err := srv.SignInLinkForTerminal(ctx, ScreenConsole, "", ""); err == nil {
		t.Fatal("no link before GRAI tried to open the page")
	}
	if _, err := srv.OpenInBrowser(ctx, " Console ", "", ""); err == nil {
		t.Fatal("the opener failed: OpenInBrowser must say so")
	}
	if _, err := srv.SignInLinkForTerminal(ctx, ScreenApprovals, "", ""); err == nil {
		t.Fatal("a failed open of one page gives no link to another")
	}
	if !srv.LastTerminalSignIn().IsZero() {
		t.Fatal("no terminal link was given yet")
	}
	got, err := srv.SignInLinkForTerminal(ctx, "console", "", "")
	if err != nil {
		t.Fatalf("after a failed open on Linux: %v", err)
	}
	p := strconv.Itoa(srv.Port())
	if !strings.HasPrefix(got.URL, base+"/t/") || got.Port != srv.Port() || got.SSHForward != "ssh -L "+p+":127.0.0.1:"+p {
		t.Fatalf("unexpected terminal sign-in: %+v", got)
	}
	if msg := got.Message(); !strings.Contains(msg, got.URL) || !strings.Contains(msg, got.SSHForward+" <this computer>") || !strings.Contains(msg, "two minutes") {
		t.Fatalf("unexpected message: %q", msg)
	}
	if srv.LastTerminalSignIn().IsZero() {
		t.Fatal("GRAI's status must be able to say a link was printed")
	}
	if _, target := openSignInPage(t, newJarClient(t), got.URL); target != "/console" {
		t.Fatalf("the terminal link leads to %q", target)
	}
	// One failure, one link.
	if _, err := srv.SignInLinkForTerminal(ctx, ScreenConsole, "", ""); err == nil {
		t.Fatal("a failed open gives one terminal link only")
	}

	// A failure more than a minute ago gives none.
	if _, err := srv.OpenInBrowser(ctx, ScreenApprovals, "", ""); err == nil {
		t.Fatal("the opener failed: OpenInBrowser must say so")
	}
	srv.openMu.Lock()
	srv.openFailed[openKey(ScreenApprovals, "", "")] = time.Now().Add(-terminalLinkWindow - time.Second)
	srv.openMu.Unlock()
	if _, err := srv.SignInLinkForTerminal(ctx, ScreenApprovals, "", ""); err == nil {
		t.Fatal("an old failure gives no terminal link")
	}

	// An open that worked gives none.
	browserWorks = true
	if _, err := srv.OpenInBrowser(ctx, ScreenConnect, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.SignInLinkForTerminal(ctx, ScreenConnect, "", ""); err == nil {
		t.Fatal("an open that worked gives no terminal link")
	}
	if opened != 5 {
		t.Fatalf("the opener ran %d times, want 5", opened)
	}
}
