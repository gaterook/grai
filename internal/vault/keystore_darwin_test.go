//go:build darwin

package vault

import (
	"strings"
	"testing"
)

func TestMacOSUnsignedTestBinaryFallsBackCleanlyWithoutPrompting(t *testing.T) {
	_, _, validDevID, reason := MacOSSigningInfo()
	if validDevID {
		t.Skip("running inside a Developer ID signed binary; skip unsigned-fallback assertion")
	}
	if strings.TrimSpace(reason) == "" {
		t.Fatal("expected diagnostic reason when macOS binary is not Developer ID signed")
	}

	p := NewDefaultOSKeyProtector(t.TempDir())
	avail, availReason := p.Available()
	if avail {
		t.Fatalf("unsigned/ad-hoc test binary must not report macOS Keychain available")
	}
	if strings.TrimSpace(availReason) == "" {
		t.Fatal("expected non-empty unavailability reason")
	}
}
