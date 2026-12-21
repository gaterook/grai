package ui

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
)

// AssetsFS holds the bundled GateRook Design Kit CSS, SVG, and theme boot assets.
//
//go:embed assets/gw-kit.css assets/theme-boot.js assets/logo-mark.svg assets/gw-browser-page.css assets/gw-browser-page-svg.json assets/fonts/*.woff2
var AssetsFS embed.FS

// ScreensFS holds the single-file GRAI screen templates, shared dual-transport helper, and layout CSS.
//
//go:embed screens/grai-screens.css screens/transport.js screens/form-helpers.js screens/approval-card.html screens/approval-card.js screens/connection-form.html screens/connection-form.js screens/connection-edit.html screens/connection-edit.js screens/console.html screens/console.js screens/overview.js screens/insights.js screens/activity-data.js screens/activity.js screens/subnav.html
//go:embed screens/sharing.html screens/sharing.js screens/sharing-*.js
var ScreensFS embed.FS

var (
	reFontFace       = regexp.MustCompile(`(?s)@font-face\s*\{[^}]*\}`)
	reCharset        = regexp.MustCompile(`@charset\s+"[^"]+";`)
	reTransportImp   = regexp.MustCompile(`(?ms)^import\s+\{[^}]*\}\s+from\s+['"]\.\/transport\.js['"];?\s*\n?`)
	reFormHelpersImp = regexp.MustCompile(`(?ms)^import\s+\{[^}]*\}\s+from\s+['"]\.\/form-helpers\.js['"];?\s*\n?`)
	rePageImp        = regexp.MustCompile(`(?ms)^import\s+\{[^}]*\}\s+from\s+['"]\./(overview|insights|activity|activity-data|sharing-[a-z]+)\.js['"];?\s*\n?`)
	reNavTab         = regexp.MustCompile(`<button class="gw-tabs__tab" id="tab-([a-z]+)" [^>]+>(.*?)</button>`)
	reExportPrefix   = regexp.MustCompile(`(?m)^export\s+`)
	reCloseStyleTag  = regexp.MustCompile(`(?i)</style`)
	reCloseScriptTag = regexp.MustCompile(`(?i)</script`)

	validScreens = map[string]struct{}{
		"approval-card":   {},
		"connection-form": {},
		"connection-edit": {},
		"console":         {},
	}

	kitCSSOnce      sync.Once
	strippedCSSOnce sync.Once
	cachedKitCSS    string
	cachedStripCSS  string

	mcpCache sync.Map // map[string]mcpRendered
)

type mcpRendered struct {
	html       string
	hashScript string
	hashStyle  string
}

// ScreenNames returns the screens available as MCP Apps.
func ScreenNames() []string {
	return []string{"approval-card", "connection-form", "connection-edit", "console"}
}

// KitCSS returns the full bundled GateRook Design Kit stylesheet.
func KitCSS() string {
	kitCSSOnce.Do(func() {
		b, err := AssetsFS.ReadFile("assets/gw-kit.css")
		if err != nil {
			panic("ui: missing embedded assets/gw-kit.css: " + err.Error())
		}
		cachedKitCSS = string(b)
	})
	return cachedKitCSS
}

// StrippedKitCSS returns gw-kit.css with @font-face and @charset rules removed
// for strict CSP single-file rendering, concatenated with GRAI screen layout CSS.
func StrippedKitCSS() string {
	strippedCSSOnce.Do(func() {
		css := reFontFace.ReplaceAllString(KitCSS(), "")
		css = reCharset.ReplaceAllString(css, "")
		extra, err := ScreensFS.ReadFile("screens/grai-screens.css")
		if err != nil {
			panic("ui: missing embedded screens/grai-screens.css: " + err.Error())
		}
		cachedStripCSS = strings.TrimSpace(css) + "\n" + strings.TrimSpace(string(extra))
	})
	return cachedStripCSS
}

// ThemeBootJS returns the GateRook synchronous theme bootstrap script.
func ThemeBootJS() string {
	b, err := AssetsFS.ReadFile("assets/theme-boot.js")
	if err != nil {
		panic("ui: missing embedded assets/theme-boot.js: " + err.Error())
	}
	return string(b)
}

// LogoMarkSVG returns the GateRook logo mark SVG.
func LogoMarkSVG() string {
	b, err := AssetsFS.ReadFile("assets/logo-mark.svg")
	if err != nil {
		panic("ui: missing embedded assets/logo-mark.svg: " + err.Error())
	}
	return string(b)
}

// BrowserPageCSS returns the standalone GateRook browser status page stylesheet.
func BrowserPageCSS() string {
	b, err := AssetsFS.ReadFile("assets/gw-browser-page.css")
	if err != nil {
		panic("ui: missing embedded assets/gw-browser-page.css: " + err.Error())
	}
	return string(b)
}

// BrowserPageSVGJSON returns the embedded browser page SVG icon catalog JSON.
func BrowserPageSVGJSON() string {
	b, err := AssetsFS.ReadFile("assets/gw-browser-page-svg.json")
	if err != nil {
		panic("ui: missing embedded assets/gw-browser-page-svg.json: " + err.Error())
	}
	return string(b)
}

func sha256CSP(content string) string {
	sum := sha256.Sum256([]byte(content))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}

func assembleAssets(name string, browser bool) (templateHTML string, css string, script string, hashScript string, hashStyle string, err error) {
	// Only GRAI's signed-in browser may render the sharing controls.
	if _, ok := validScreens[name]; !ok && !(browser && name == "sharing") {
		return "", "", "", "", "", fmt.Errorf("ui: unknown screen %q", name)
	}
	htmlBytes, err := ScreensFS.ReadFile("screens/" + name + ".html")
	if err != nil {
		return "", "", "", "", "", fmt.Errorf("ui: read screen html %q: %w", name, err)
	}
	transportBytes, err := ScreensFS.ReadFile("screens/transport.js")
	if err != nil {
		return "", "", "", "", "", fmt.Errorf("ui: read transport.js: %w", err)
	}
	screenJSBytes, err := ScreensFS.ReadFile("screens/" + name + ".js")
	if err != nil {
		return "", "", "", "", "", fmt.Errorf("ui: read screen js %q: %w", name, err)
	}

	css = StrippedKitCSS()
	if browser {
		// Only browser pages can load the kit fonts from the local daemon.
		css = strings.Join(reFontFace.FindAllString(KitCSS(), -1), "\n") + "\n" + css
	}
	if reCloseStyleTag.MatchString(css) {
		return "", "", "", "", "", errors.New("ui: stylesheet contains unescaped </style tag")
	}

	transportInline := reExportPrefix.ReplaceAllString(string(transportBytes), "")
	screenInline := reTransportImp.ReplaceAllString(string(screenJSBytes), "")
	screenInline = reFormHelpersImp.ReplaceAllString(screenInline, "")
	screenInline = reExportPrefix.ReplaceAllString(screenInline, "")

	var parts []string
	parts = append(parts, strings.TrimSpace(transportInline))
	if name == "connection-form" || name == "connection-edit" {
		formHelpersBytes, err := ScreensFS.ReadFile("screens/form-helpers.js")
		if err != nil {
			return "", "", "", "", "", fmt.Errorf("ui: read form-helpers.js: %w", err)
		}
		fhInline := reTransportImp.ReplaceAllString(string(formHelpersBytes), "")
		fhInline = reExportPrefix.ReplaceAllString(fhInline, "")
		parts = append(parts, strings.TrimSpace(fhInline))
	}
	if name == "console" || name == "sharing" {
		files := []string{"screens/overview.js", "screens/insights.js", "screens/activity-data.js", "screens/activity.js"}
		if name == "sharing" {
			files = []string{"screens/sharing-orgs.js", "screens/sharing-access.js"}
		}
		screenInline = rePageImp.ReplaceAllString(screenInline, "")
		for _, file := range files {
			module, err := ScreensFS.ReadFile(file)
			if err != nil {
				return "", "", "", "", "", fmt.Errorf("ui: read %s: %w", file, err)
			}
			inline := reTransportImp.ReplaceAllString(string(module), "")
			inline = rePageImp.ReplaceAllString(inline, "")
			parts = append(parts, strings.TrimSpace(reExportPrefix.ReplaceAllString(inline, "")))
		}
	}
	parts = append(parts, strings.TrimSpace(screenInline))
	script = strings.Join(parts, "\n\n") + "\n"
	if reCloseScriptTag.MatchString(script) {
		return "", "", "", "", "", errors.New("ui: script contains unescaped </script tag")
	}

	hashStyle = sha256CSP(css)
	hashScript = sha256CSP(script)
	templateHTML = string(htmlBytes)
	if browser || name == "console" {
		nav, err := ScreensFS.ReadFile("screens/subnav.html")
		if err != nil {
			return "", "", "", "", "", fmt.Errorf("ui: read navigation: %w", err)
		}
		if name == "console" {
			header := strings.Replace(string(nav), `id="grai-home"`, `id="grai-home" href="#overview"`, 1)
			templateHTML = strings.Replace(templateHTML, "{{NAVIGATION}}", strings.TrimSpace(header), 1)
		} else {
			// Standalone pages link to the very same tabs, with full keyboard
			// navigation for links instead of the console's roving tab index.
			current := "connections"
			if name == "approval-card" {
				current = "approvals"
			} else if name == "sharing" {
				current = "setup"
			}
			header := reNavTab.ReplaceAllString(string(nav), `<a class="gw-tabs__tab" href="/console#$1">$2</a>`)
			header = strings.Replace(header, `id="grai-home"`, `id="grai-home" href="/console#overview"`, 1)
			header = strings.Replace(header, `id="console-tabs" role="tablist"`, `id="page-links"`, 1)
			header = strings.ReplaceAll(header, "-toggle-button", "-toggle-nav")
			link := `href="/console#` + current + `"`
			header = strings.Replace(header, link, link+` aria-current="page"`, 1)
			templateHTML = strings.Replace(templateHTML, "<body>", "<body>\n"+header, 1)
		}
	}
	return templateHTML, css, script, hashScript, hashStyle, nil
}

// RenderMcpApp renders a static, self-contained single-file MCP Apps widget HTML
// document for `name` ("approval-card", "connection-form", or "console"), along
// with the exact SHA-256 CSP tokens (`sha256-<base64>`) for its inline script
// and stylesheet. No per-request data or secrets are embedded.
func RenderMcpApp(name string) (html string, cspHashScript string, cspHashStyle string, err error) {
	if cached, ok := mcpCache.Load(name); ok {
		r := cached.(mcpRendered)
		return r.html, r.hashScript, r.hashStyle, nil
	}

	tpl, css, script, hashScript, hashStyle, err := assembleAssets(name, false)
	if err != nil {
		return "", "", "", err
	}

	csp := fmt.Sprintf(
		"default-src 'none'; script-src '%s'; style-src '%s'; connect-src 'none'; img-src 'self' data:; font-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'",
		hashScript, hashStyle,
	)

	out := strings.Replace(tpl, "{{CSP}}", csp, 1)
	out = strings.Replace(out, "{{KIT_CSS}}", css, 1)
	out = strings.Replace(out, "{{BOOTSTRAP_TAG}}", "", 1)
	out = strings.Replace(out, "{{APP_JS}}", script, 1)

	mcpCache.Store(name, mcpRendered{
		html:       out,
		hashScript: hashScript,
		hashStyle:  hashStyle,
	})
	return out, hashScript, hashStyle, nil
}

func escapeJSONForScriptTag(raw string) string {
	r := strings.NewReplacer(
		"<", `\u003c`,
		">", `\u003e`,
		"&", `\u0026`,
		"\u2028", `\u2028`,
		"\u2029", `\u2029`,
	)
	return r.Replace(raw)
}

// LoopbackPage is all that a page of GRAI's loopback server says about itself. A page
// carries no data from GRAI: the browser sends GRAI's session cookie to every server on
// 127.0.0.1, so a program could fetch a page with the cookie alone. The page's script
// loads its data through GRAI's API, which also needs the session's CSRF token from the
// storage of GRAI's origin. The fields only repeat what the page's own address says.
type LoopbackPage struct {
	// QueueMode makes the approval page show the pending requests.
	QueueMode bool `json:"queueMode,omitempty"`
	// ConsoleURL is the console's path, for the approval page's links.
	ConsoleURL string `json:"consoleUrl,omitempty"`
	// Focus is the request that the approval page shows first.
	Focus string `json:"focus,omitempty"`
	// ConnectionID is the connection that the edit page loads.
	ConnectionID string `json:"connectionId,omitempty"`
	// PreselectType is the connector that the connection form opens.
	PreselectType string `json:"preselectType,omitempty"`
}

// RenderLoopbackPage renders a self-contained single-file HTML page for the
// daemon's ephemeral 127.0.0.1 loopback HTTP server, with the page's parameters as
// script-tag-escaped JSON in `<script id="grai-bootstrap" type="application/json">`.
func RenderLoopbackPage(name string, page LoopbackPage) (html string, err error) {
	tpl, css, script, hashScript, hashStyle, err := assembleAssets(name, true)
	if err != nil {
		return "", err
	}

	raw, err := json.Marshal(struct {
		Mode string `json:"mode"`
		LoopbackPage
	}{Mode: "loopback", LoopbackPage: page})
	if err != nil {
		return "", fmt.Errorf("ui: page parameters: %w", err)
	}
	trimmed := string(raw)

	csp := fmt.Sprintf(
		"default-src 'none'; script-src '%s'; style-src '%s'; connect-src 'self'; img-src 'self' data:; font-src 'self'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'self'",
		hashScript, hashStyle,
	)
	bootstrapTag := `<script id="grai-bootstrap" type="application/json">` + escapeJSONForScriptTag(trimmed) + `</script>`

	out := strings.Replace(tpl, "{{CSP}}", csp, 1)
	out = strings.Replace(out, "{{KIT_CSS}}", css, 1)
	out = strings.Replace(out, "{{BOOTSTRAP_TAG}}", bootstrapTag, 1)
	out = strings.Replace(out, "{{APP_JS}}", script, 1)
	return out, nil
}
