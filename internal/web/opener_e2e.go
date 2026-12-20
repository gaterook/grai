//go:build grai_e2e

package web

import (
	"errors"
	"fmt"
	"os"
)

// e2eBrowserHook is true only in builds with the grai_e2e tag, which the end-to-end
// tests use. opener_release.go declares it too, so this file without its build tag
// stops the package from compiling instead of reaching a release build.
const e2eBrowserHook = true

// e2eBrowserLogEnv names the file that an e2e build appends each URL to instead of
// opening a browser.
const e2eBrowserLogEnv = "GRAI_E2E_BROWSER_LOG"

// defaultBrowserOpener appends the URL to the file that GRAI_E2E_BROWSER_LOG names,
// creating it with mode 0600. It fails closed: without the variable it opens nothing
// and never falls back to a real browser.
func defaultBrowserOpener(u string) error {
	path := os.Getenv(e2eBrowserLogEnv)
	if path == "" {
		return errors.New("this e2e build opens no browser: " + e2eBrowserLogEnv + " is not set")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("e2e browser log: %w", err)
	}
	if _, err := fmt.Fprintln(f, u); err != nil {
		_ = f.Close()
		return fmt.Errorf("e2e browser log: %w", err)
	}
	return f.Close()
}
