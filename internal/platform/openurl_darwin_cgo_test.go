//go:build darwin && cgo

package platform

import (
	"errors"
	"testing"
)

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
