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
			if !strings.Contains(html, "img-src 'self' data:") {
				t.Fatalf("MCP App %q must allow img-src 'self' data: for inline vendor logos", name)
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
			if strings.Contains(scriptBody, "from './form-helpers.js'") {
				t.Fatalf("relative form-helpers.js import was not stripped in %q", name)
			}
			wantHelpers := name == "connection-form" || name == "connection-edit"
			if gotHelpers := strings.Contains(scriptBody, "window.GraiFormHelpers"); gotHelpers != wantHelpers {
				t.Fatalf("screen %q form-helpers embed=%v, want %v", name, gotHelpers, wantHelpers)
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

	// Verify connection-edit renders cleanly via RenderLoopbackPage with responsive & edit CSS embedded.
	editHTML, err := RenderLoopbackPage("connection-edit", `{"mode":"loopback","csrfToken":"tok","initialData":{"id":"cn_1","name":"orders-db","type":"postgres","env":"dev"}}`)
	if err != nil {
		t.Fatalf("RenderLoopbackPage(connection-edit) error: %v", err)
	}
	if !strings.Contains(editHTML, `id="connection-edit-page"`) || !strings.Contains(editHTML, `connect-src 'self'`) {
		t.Fatal("connection-edit loopback page missing expected root or CSP")
	}
	if !strings.Contains(editHTML, `.grai-connections-table`) || !strings.Contains(editHTML, `.grai-status-btn`) {
		t.Fatal("expected responsive connections table and connection-edit CSS classes in StrippedKitCSS")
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

func TestVendorIconsAndDataURIs(t *testing.T) {
	coreTypes := map[string]string{
		"mongodb":       "mongodb.svg",
		"mysql":         "mysql.svg",
		"postgres":      "postgresql.svg",
		"redis":         "redis.svg",
		"opensearch":    "opensearch.svg",
		"elasticsearch": "elasticsearch.svg",
		"sqlite":        "sqlite.svg",
		"http":          "http.svg",
		"ssh":           "ssh.svg",
		"kubernetes":    "kubernetes.svg",
		"aws":           "aws.svg",
		"gcp":           "google-cloud.png",
		"azure":         "azure.svg",
		"cloudflare":    "cloudflare.png",
		"mcp-server":    "mcp.svg",
		"clickhouse":    "clickhouse.svg",
		"duckdb":        "duckdb.svg",
		"cassandra":     "cassandra.svg",
		"neo4j":         "neo4j.svg",
		"oracle":        "oracle.svg",
		"sqlserver":     "sqlserver.svg",
		"prometheus":    "prometheus.svg",
		"alertmanager":  "prometheus.svg",
		"loki":          "loki.svg",
		"snowflake":     "snowflake.svg",
		"s3":            "s3.svg",
		"dynamodb":      "dynamodb.svg",
		"typesense":     "typesense.png",
		"logs":          "logs.svg",
		"ssh-logs":      "logs.svg",
		"h2":            "database.svg",
		"msaccess":      "database.svg",
	}

	for typeID, wantFile := range coreTypes {
		fn, mime, data, ok := IconForType(typeID, "")
		if !ok || fn != wantFile || len(data) == 0 {
			t.Fatalf("IconForType(%q, \"\") = (%q, %q, len=%d, ok=%v), want %q", typeID, fn, mime, len(data), ok, wantFile)
		}
		if strings.HasSuffix(wantFile, ".svg") && mime != "image/svg+xml" {
			t.Fatalf("expected image/svg+xml for %s, got %q", wantFile, mime)
		}
		if strings.HasSuffix(wantFile, ".png") && mime != "image/png" {
			t.Fatalf("expected image/png for %s, got %q", wantFile, mime)
		}
		uri := IconDataURI(typeID, "")
		if !strings.HasPrefix(uri, "data:"+mime+";base64,") {
			t.Fatalf("unexpected IconDataURI for %q: %q", typeID, uri[:min(len(uri), 40)])
		}
		if gotURL := IconURL(typeID, ""); gotURL != "/assets/integrations/"+wantFile {
			t.Fatalf("IconURL(%q) = %q, want /assets/integrations/%s", typeID, gotURL, wantFile)
		}
	}

	// Compatible service marks & variant IDs
	compatCases := []struct {
		typeID string
		mark   string
		want   string
	}{
		{"postgres", "supabase.svg", "supabase.svg"},
		{"postgres", "supabase", "supabase.svg"},
		{"postgres", "cloud-sql", "gcp-cloud-sql.svg"},
		{"postgres", "edb", "edb.png"},
		{"mysql", "mariadb", "mariadb.svg"},
		{"redis", "valkey", "valkey.svg"},
		{"redis", "garnet", "garnet.png"},
		{"milvus", "zilliz", "zilliz.png"},
		{"kubernetes", "eks", "aws-eks.svg"},
		{"postgres:neon", "", "neon.svg"},
	}
	for _, tc := range compatCases {
		fn, _, data, ok := IconForType(tc.typeID, tc.mark)
		if !ok || fn != tc.want || len(data) == 0 {
			t.Fatalf("IconForType(%q, %q) = (%q, len=%d, ok=%v), want %q", tc.typeID, tc.mark, fn, len(data), ok, tc.want)
		}
	}

	// Unknown connector type falls back cleanly to logo-mark.svg
	fn, mime, data, ok := IconForType("totally-unknown-vendor", "")
	if !ok || fn != "logo-mark.svg" || mime != "image/svg+xml" || len(data) == 0 {
		t.Fatalf("expected fallback to logo-mark.svg, got (%q, %q, len=%d, ok=%v)", fn, mime, len(data), ok)
	}

	// IntegrationAsset rejects path traversal and non-image files
	for _, bad := range []string{"", "../gw-kit.css", "../../etc/passwd", "sub/mongodb.svg", "SOURCES.md", "does-not-exist.svg"} {
		if _, _, ok := IntegrationAsset(bad); ok {
			t.Fatalf("IntegrationAsset(%q) must return ok=false", bad)
		}
	}
}
