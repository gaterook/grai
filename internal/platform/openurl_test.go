package platform

import (
	"errors"
	"path/filepath"
	"testing"
)

// recordOpens replaces the system opener for one test, so no browser starts.
func recordOpens(t *testing.T) *[]string {
	t.Helper()
	var got []string
	openURL = func(u string) error {
		got = append(got, u)
		return nil
	}
	t.Cleanup(func() { openURL = testOpener })
	return &got
}

func TestOpenBrowserPassesOnlyValidatedURLs(t *testing.T) {
	if err := OpenBrowser("http://127.0.0.1:1/"); !errors.Is(err, errTestOpener) {
		t.Fatalf("tests can reach the system opener: %v", err)
	}
	opened := recordOpens(t)
	if err := OpenBrowser("  http://127.0.0.1:43123/t/AbC_-1?next=%2Fapprovals  "); err != nil {
		t.Fatal(err)
	}
	if len(*opened) != 1 || (*opened)[0] != "http://127.0.0.1:43123/t/AbC_-1?next=%2Fapprovals" {
		t.Fatalf("opened %q", *opened)
	}
	for _, bad := range []string{"", "file:///etc/passwd", "javascript:alert(1)", "ftp://example.com/", "http://", "/relative"} {
		if err := OpenBrowser(bad); !errors.Is(err, ErrInvalidBrowserURL) {
			t.Errorf("OpenBrowser(%q) err = %v", bad, err)
		}
	}
	if len(*opened) != 1 {
		t.Fatalf("invalid URLs reached the opener: %q", *opened)
	}
}

// The opener never depends on a PATH set by whoever started GRAI: it is
// LaunchServices or an absolute program path.
func TestOpenerKindIsHonest(t *testing.T) {
	info := OpenerKind()
	switch info.Kind {
	case "launchservices":
		if info.Path != "" || info.LinkInArgv {
			t.Fatalf("LaunchServices opener = %+v", info)
		}
	case "open", "xdg-open", "rundll32":
		if !info.LinkInArgv {
			t.Fatalf("%s passes the link in argv: %+v", info.Kind, info)
		}
		if info.Err == nil && !filepath.IsAbs(info.Path) {
			t.Fatalf("opener path %q is not absolute", info.Path)
		}
	default:
		t.Fatalf("unknown opener %+v", info)
	}
}
