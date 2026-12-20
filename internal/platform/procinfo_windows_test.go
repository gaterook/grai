//go:build windows

package platform

import "testing"

// On Windows an exited child whose handle is still open has no zombie state
// to check; ProcessExited already had to see it as ended.
func assertStillInProcessTable(*testing.T, int) {}
