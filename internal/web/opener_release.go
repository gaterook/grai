//go:build !grai_e2e

package web

import "github.com/gaterook/grai/internal/platform"

// e2eBrowserHook reports whether this build sends sign-in links to a log file instead
// of a browser. It is false in every build without the grai_e2e tag. opener_e2e.go
// declares it too, so a copy of that file without its build tag stops the package
// from compiling instead of reaching a release build.
const e2eBrowserHook = false

// defaultBrowserOpener opens a URL in the person's default browser.
func defaultBrowserOpener(u string) error {
	return platform.OpenBrowser(u)
}
