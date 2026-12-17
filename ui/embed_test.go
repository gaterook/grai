package ui

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

func extractBetween(t *testing.T, html, start, end string) string {
	t.Helper()
	i := strings.Index(html, start)
	if i < 0 {
		t.Fatalf("missing start marker %q", start)
	}
	rest := html[i+len(start):]
	j := strings.Index(rest, end)
	if j < 0 {
		t.Fatalf("missing end marker %q", end)
	}
	return rest[:j]
}

func TestRenderMcpAppAllScreens(t *testing.T) {
	for _, name := range ScreenNames() {
		t.Run(name, func(t *testing.T) {
			html, hashScript, hashStyle, err := RenderMcpApp(name)
			if err != nil {
				t.Fatalf("RenderMcpApp(%q) error: %v", name, err)
			}
			if !strings.HasPrefix(hashScript, "sha256-") || !strings.HasPrefix(hashStyle, "sha256-") {
				t.Fatalf("unexpected hash prefixes: script=%q style=%q", hashScript, hashStyle)
			}
			if strings.Contains(html, "{{CSP}}") || strings.Contains(html, "{{KIT_CSS}}") ||
				strings.Contains(html, "{{APP_JS}}") || strings.Contains(html, "{{BOOTSTRAP_TAG}}") {
				t.Fatalf("unreplaced template placeholder in %q", name)
			}
			if strings.Contains(html, "@font-face") || strings.Contains(html, "@charset") {
				t.Fatalf("expected @font-face and @charset stripped from %q", name)
			}
			if strings.Contains(html, `id="grai-bootstrap"`) {
				t.Fatalf("MCP App %q must not embed bootstrap tag", name)
			}
			if !strings.Contains(html, "connect-src 'none'") {
				t.Fatalf("MCP App %q must enforce connect-src 'none'", name)
			}

			styleBody := extractBetween(t, html, "<style>", "</style>")
			sumStyle := sha256.Sum256([]byte(styleBody))
			wantStyle := "sha256-" + base64.StdEncoding.EncodeToString(sumStyle[:])
			if wantStyle != hashStyle {
				t.Fatalf("style CSP hash mismatch: got %q want %q", hashStyle, wantStyle)
			}

			scriptBody := extractBetween(t, html, `<script type="module">`, "</script>")
			sumScript := sha256.Sum256([]byte(scriptBody))
			wantScript := "sha256-" + base64.StdEncoding.EncodeToString(sumScript[:])
			if wantScript != hashScript {
				t.Fatalf("script CSP hash mismatch: got %q want %q", hashScript, wantScript)
			}
			if strings.Contains(scriptBody, "from './transport.js'") {
				t.Fatalf("relative transport.js import was not stripped in %q", name)
			}
		})
	}
}

func TestRenderLoopbackPageEscapesScriptTagAndValidatesJSON(t *testing.T) {
	html, err := RenderLoopbackPage("approval-card", `{"mode":"loopback","ticket":"t1","evil":"</script><script>alert(1)</script>"}`)
	if err != nil {
		t.Fatalf("RenderLoopbackPage error: %v", err)
	}
	if !strings.Contains(html, "connect-src 'self'") {
		t.Fatal("loopback page must allow connect-src 'self'")
	}
	if !strings.Contains(html, `<script id="grai-bootstrap" type="application/json">`) {
		t.Fatal("missing bootstrap script tag")
	}
	if strings.Contains(html, `</script><script>alert(1)`) {
		t.Fatal("unescaped </script> leaked into loopback HTML")
	}

	if _, err := RenderLoopbackPage("approval-card", "{not-json"); err == nil {
		t.Fatal("expected error for invalid JSON bootstrap")
	}
	if _, _, _, err := RenderMcpApp("does-not-exist"); err == nil {
		t.Fatal("expected error for unknown screen")
	}
}

func TestNoPinOrUnlockPrompts(t *testing.T) {
	for _, name := range ScreenNames() {
		html, _, _, err := RenderMcpApp(name)
		if err != nil {
			t.Fatalf("RenderMcpApp(%q): %v", name, err)
		}
		lower := strings.ToLower(html)
		for _, forbidden := range []string{"touchid", "touch id", "enter pin", "owner pin", "unlock vault", "master passphrase"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("screen %q must not contain %q", name, forbidden)
			}
		}
	}
}
