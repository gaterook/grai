//go:build !grai_e2e

package web

import "testing"

// A build without the grai_e2e tag opens the person's browser: the hook that writes
// sign-in links to a file exists only in e2e builds.
func TestE2EBrowserHookIsNotInReleaseBuilds(t *testing.T) {
	if e2eBrowserHook {
		t.Fatal("the e2e browser hook is in a build without the grai_e2e tag")
	}
}
