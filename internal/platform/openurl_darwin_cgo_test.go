//go:build darwin && cgo

package platform

import (
	"errors"
	"testing"
	"time"
)

// TestLaunchServicesWaitIsBounded checks that OpenBrowser waits for
// LaunchServices only for a while: a dialog that waits for the person must not
// hold the caller, which opens pages one at a time. Quick answers still come
// through. The URL is empty throughout, so that a code path that skipped the
// fake would fail in newCFURL before it reached LaunchServices.
func TestLaunchServicesWaitIsBounded(t *testing.T) {
	release := make(chan struct{})
	oldOpen, oldWait := launchServicesOpen, launchServicesWait
	t.Cleanup(func() {
		launchServicesOpen, launchServicesWait = oldOpen, oldWait
		close(release)
	})
	launchServicesWait = 50 * time.Millisecond

	seen := make(chan string, 1)
	launchServicesOpen = func(u string) error {
		seen <- u
		<-release
		return errors.New("LaunchServices answered after the wait")
	}
	start := time.Now()
	if err := systemOpenURL(""); err != nil {
		t.Fatalf("a LaunchServices call that waits for the person: err = %v, want nil", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("waited %v for LaunchServices, want about %v", elapsed, launchServicesWait)
	}

	refused := errors.New("LaunchServices error -10814")
	launchServicesOpen = func(string) error { return refused }
	if err := systemOpenURL(""); !errors.Is(err, refused) {
		t.Fatalf("a quick refusal: err = %v, want %v", err, refused)
	}
	launchServicesOpen = func(string) error { return nil }
	if err := systemOpenURL(""); err != nil {
		t.Fatalf("a quick success: err = %v", err)
	}
	select {
	case u := <-seen:
		if u != "" {
			t.Fatalf("LaunchServices got %q, want the URL OpenBrowser passed", u)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the URL never reached LaunchServices")
	}
}

// LaunchServices receives exactly the validated URL. Tests never open a
// browser: they build the CFURL and read it back.
func TestCFURLKeepsTheURL(t *testing.T) {
	for _, raw := range []string{
		"http://127.0.0.1:43123/t/AbC_-123?next=%2Fapprovals%2F7",
		"https://localhost:8443/settings/connections/pg%20prod",
		"http://127.0.0.1:1/",
	} {
		safe, err := validateBrowserURL(raw)
		if err != nil {
			t.Fatal(err)
		}
		got, err := cfurlString(safe)
		if err != nil || got != safe {
			t.Errorf("CFURL of %q = %q (%v)", safe, got, err)
		}
	}
	if _, err := cfurlString(""); !errors.Is(err, ErrInvalidBrowserURL) {
		t.Errorf("empty URL: err = %v", err)
	}
	if info := OpenerKind(); info.Kind != "launchservices" || info.LinkInArgv {
		t.Errorf("OpenerKind = %+v", info)
	}
}
