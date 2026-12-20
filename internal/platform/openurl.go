package platform

// OpenerInfo describes how OpenBrowser opens links on this system, so that
// doctor can say it honestly.
type OpenerInfo struct {
	// Kind is "launchservices" (macOS builds with cgo), "open" (macOS
	// without cgo), "xdg-open" (Linux) or "rundll32" (Windows).
	Kind string
	// Path is the program that OpenBrowser starts; empty for LaunchServices.
	Path string
	// LinkInArgv reports whether the link is visible in a process's arguments
	// while the browser starts, where other programs of this user can read
	// it. LaunchServices hands the link over as an Apple Event instead.
	LinkInArgv bool
	// Err says why no opener is available; OpenBrowser then fails with it.
	Err error
}

// OpenBrowser opens an http or https URL in the person's default browser.
// It never looks programs up in a PATH set by whoever started GRAI, except
// for xdg-open on Linux when none is installed at the usual places.
func OpenBrowser(rawURL string) error {
	safeURL, err := validateBrowserURL(rawURL)
	if err != nil {
		return err
	}
	return openURL(safeURL)
}

// openURL is the system opener; tests replace it so that no browser starts.
var openURL = systemOpenURL
