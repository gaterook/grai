// Package extmcp implements GRAI's native Go External MCP Server connector
// (connector type "mcp-server") supporting both stdio and Streamable HTTP
// (JSON + SSE) transports, verified profile safety overrides, and rug-pull
// protection via canonical definition hashing and _meta.ui pinning.
package extmcp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/catalog"
)

const (
	// TransportStdio spawns a local MCP server subprocess over stdin/stdout NDJSON.
	TransportStdio = "stdio"
	// TransportHTTP connects to a remote MCP server over Streamable HTTP (JSON + SSE).
	TransportHTTP = "http"

	// ProtocolVersionLatest is the preferred MCP protocol version negotiated during initialize.
	ProtocolVersionLatest = "2026-07-28"
	// ProtocolVersionFallback is tried if an upstream server rejects ProtocolVersionLatest.
	ProtocolVersionFallback = "2025-11-25"

	defaultStartTimeout = 30 * time.Second
	defaultCallTimeout  = 60 * time.Second
	maxFrameBytes       = 8 * 1024 * 1024
	maxHTTPBodyBytes    = 16 * 1024 * 1024
)

const (
	// The longest a configuration may set: a server that never answers holds a session
	// no longer than this.
	maxStartTimeout = 2 * time.Minute
	maxCallTimeout  = 10 * time.Minute
	// A server's tool list is read again before every call and stored one row per tool:
	// GRAI loads at most this many tools and bytes across all pages.
	maxUpstreamTools = 2000
	maxToolListBytes = 16 * 1024 * 1024
)

var (
	ErrInvalidConfig   = errors.New("extmcp: invalid configuration")
	ErrTransportClosed = errors.New("extmcp: transport closed")
	ErrSessionExpired  = errors.New("extmcp: remote MCP session expired")
	ErrRugPullDetected = errors.New("extmcp: upstream tool definition or UI changed since review")

	prefixPattern = regexp.MustCompile(`^[a-z][a-z0-9]{0,14}_$`)
)

// SecretResolver fetches connection-scoped secret values on demand.
// Returned byte slices are zeroed immediately by extmcp after use and NEVER logged.
type SecretResolver interface {
	ResolveSecret(ctx context.Context, field string) ([]byte, error)
}

// SecretResolverFunc adapts a function to SecretResolver.
type SecretResolverFunc func(ctx context.Context, field string) ([]byte, error)

func (f SecretResolverFunc) ResolveSecret(ctx context.Context, field string) ([]byte, error) {
	return f(ctx, field)
}

// Config configures an external MCP server connection.
type Config struct {
	Name      string `json:"name,omitempty"`
	Transport string `json:"transport"` // "stdio" | "http" | "streamable-http"

	// Stdio transport settings:
	Command    string            `json:"command,omitempty"`
	Args       []string          `json:"args,omitempty"`
	Cwd        string            `json:"cwd,omitempty"`
	Env        map[string]string `json:"env,omitempty"`        // non-secret environment variables
	SecretEnv  map[string]string `json:"secretEnv,omitempty"`  // env var name -> secret field pointer
	InheritEnv []string          `json:"inheritEnv,omitempty"` // optional allowlisted host env var names

	// Streamable HTTP transport settings:
	URL           string            `json:"url,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`       // non-secret HTTP headers
	SecretHeaders map[string]string `json:"secretHeaders,omitempty"` // header name -> secret field pointer
	AuthHeader    string            `json:"authHeader,omitempty"`    // secret field pointer for full Authorization header
	BearerToken   string            `json:"bearerToken,omitempty"`   // secret field pointer for Bearer token

	// Federation, security, and timeouts:
	ToolPrefix          string        `json:"toolPrefix,omitempty"`
	ProfileID           string        `json:"profileId,omitempty"`
	ShareResources      *bool         `json:"shareResources,omitempty"`
	SharePrompts        *bool         `json:"sharePrompts,omitempty"`
	StartTimeoutSeconds int           `json:"startTimeoutSeconds,omitempty"`
	CallTimeoutSeconds  int           `json:"callTimeoutSeconds,omitempty"`
	HTTPClient          *http.Client  `json:"-"`
	ClientName          string        `json:"-"`
	ClientVersion       string        `json:"-"`
}

// NormalizedTransport returns TransportStdio or TransportHTTP.
func (c Config) NormalizedTransport() string {
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case "", "stdio":
		return TransportStdio
	case "http", "streamable-http", "streamable_http", "sse":
		return TransportHTTP
	default:
		return strings.ToLower(strings.TrimSpace(c.Transport))
	}
}

// Validate checks that required transport fields are present and well-formed.
func (c Config) Validate() error {
	switch c.NormalizedTransport() {
	case TransportStdio:
		if strings.TrimSpace(c.Command) == "" {
			return fmt.Errorf("%w: stdio transport requires non-empty command", ErrInvalidConfig)
		}
		if strings.ContainsRune(c.Command, 0) {
			return fmt.Errorf("%w: command contains NUL byte", ErrInvalidConfig)
		}
		for _, a := range c.Args {
			if strings.ContainsRune(a, 0) {
				return fmt.Errorf("%w: args contain NUL byte", ErrInvalidConfig)
			}
		}
		return nil
	case TransportHTTP:
		raw := strings.TrimSpace(c.URL)
		if raw == "" {
			return fmt.Errorf("%w: http transport requires non-empty url", ErrInvalidConfig)
		}
		u, err := url.Parse(raw)
		if err != nil {
			// Go's error repeats the URL, which may carry a token.
			return fmt.Errorf("%w: GRAI could not read the url; percent-encode special characters in it", ErrInvalidConfig)
		}
		scheme := strings.ToLower(u.Scheme)
		if (scheme != "http" && scheme != "https") || u.Host == "" {
			return fmt.Errorf("%w: url must use http or https with non-empty host", ErrInvalidConfig)
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported transport %q", ErrInvalidConfig, c.Transport)
	}
}

func (c Config) startTimeout() time.Duration {
	return boundedSeconds(c.StartTimeoutSeconds, defaultStartTimeout, maxStartTimeout)
}

func (c Config) callTimeout() time.Duration {
	return boundedSeconds(c.CallTimeoutSeconds, defaultCallTimeout, maxCallTimeout)
}

// boundedSeconds is seconds as a duration, def when unset and at most limit. It compares
// in seconds, so a huge value can't overflow into a negative duration.
func boundedSeconds(seconds int, def, limit time.Duration) time.Duration {
	switch {
	case seconds <= 0:
		return def
	case seconds >= int(limit/time.Second):
		return limit
	}
	return time.Duration(seconds) * time.Second
}

// EffectivePrefix returns the sanitized tool prefix when ToolPrefix or Name is set,
// or "" if no prefix is configured and Name is empty.
func (c Config) EffectivePrefix() string {
	p := strings.TrimSpace(c.ToolPrefix)
	if p != "" {
		if !strings.HasSuffix(p, "_") {
			p += "_"
		}
		if prefixPattern.MatchString(p) {
			return p
		}
	}
	if strings.TrimSpace(c.Name) == "" {
		return ""
	}
	return DefaultToolPrefix(c.Name)
}

// DefaultToolPrefix derives a GateRook tool prefix from a connection name
// (e.g. "github-mcp" -> "github_"), matching ServerConfig.defaultPrefix.
func DefaultToolPrefix(name string) string {
	base := strings.SplitN(strings.TrimSpace(name), "-", 2)[0]
	base = strings.ToLower(base)
	var b strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	s := b.String()
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		s = "mcp" + s
	}
	if len(s) > 15 {
		s = s[:15]
	}
	return s + "_"
}

// ResolveVerifiedProfile matches cfg against GRAI's embedded catalog of verified external
// MCP server profiles. GRAI trusts the readOnlyHint of a matched server, so its tools that
// declare it run without approval; a profile therefore matches only the server it
// describes: an HTTPS address on the default port with a host and path the profile names,
// or a command that runs the profile's npm package through npx, npm exec or bunx, or its
// program by name, with nothing in the configuration that changes what that command runs.
// A profileId is only a hint: the address or command must match that profile.
func ResolveVerifiedProfile(cfg Config) (catalog.VerifiedProfile, bool) {
	candidates := catalog.ListVerifiedProfiles()
	if id := strings.TrimSpace(cfg.ProfileID); id != "" {
		prof, ok := catalog.LookupVerifiedProfile(id)
		if !ok {
			return catalog.VerifiedProfile{}, false
		}
		candidates = []catalog.VerifiedProfile{prof}
	}
	for _, prof := range candidates {
		switch cfg.NormalizedTransport() {
		case TransportHTTP:
			if profileMatchesURL(prof.Match, cfg.URL) {
				return prof, true
			}
		case TransportStdio:
			if profileMatchesCommand(prof.Match, cfg) {
				return prof, true
			}
		}
	}
	return catalog.VerifiedProfile{}, false
}

// profileMatchesURL reports whether raw is an HTTPS address on the default port that the
// rule names. Plain HTTP or another port may be served by anyone who can reach it.
func profileMatchesURL(rule catalog.ProfileMatchRule, raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Opaque != "" {
		return false
	}
	if port := u.Port(); port != "" && port != "443" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	named := false
	for _, h := range rule.Hosts {
		named = named || strings.EqualFold(h, host)
	}
	if !named && (rule.HostSuffix == "" || !strings.HasSuffix(host, "."+strings.ToLower(rule.HostSuffix))) {
		return false
	}
	return host != "" && matchURLPath(rule, u.Path)
}

// profileMatchesCommand reports whether cfg runs the rule's npm package through a package
// runner, or the rule's program by name, as the profile describes it.
func profileMatchesCommand(rule catalog.ProfileMatchRule, cfg Config) bool {
	if strings.TrimSpace(cfg.Cwd) != "" || !launchEnvIsPlain(cfg) {
		return false
	}
	program, ok := bareProgram(cfg.Command)
	if !ok {
		return false
	}
	if rule.NPM != "" {
		if spec, rest, ok := npmPackageArg(program, cfg.Args); ok && npmSpecNames(spec, rule.NPM) && argsMatchPrefix(rest, rule.Args) {
			return true
		}
	}
	return rule.Bin != "" && strings.EqualFold(rule.Bin, program) && argsMatchPrefix(cfg.Args, rule.Args)
}

// bareProgram returns the lower-cased name of a command given without a folder, which runs
// the program of that name from GRAI's PATH; a command with a folder may run any file.
func bareProgram(command string) (string, bool) {
	name := strings.TrimSpace(command)
	if name == "" || strings.ContainsAny(name, `/\:`) {
		return "", false
	}
	name = strings.ToLower(name)
	for _, ext := range []string{".exe", ".cmd"} {
		name = strings.TrimSuffix(name, ext)
	}
	return name, name != ""
}

// npmPackageArg returns the package a package runner runs and the arguments it passes to
// it. Before the package only options that choose nothing are accepted; npm exec reads
// options after the package as its own unless "--" comes first.
func npmPackageArg(program string, args []string) (string, []string, bool) {
	rest := args
	switch program {
	case "npx", "bunx":
	case "npm":
		if len(rest) == 0 || rest[0] != "exec" {
			return "", nil, false
		}
		rest = rest[1:]
	default:
		return "", nil, false
	}
	separated := false
	for i, a := range rest {
		switch {
		case !separated && a == "--":
			separated = true
		case !separated && (a == "-y" || a == "--yes" || a == "-q" || a == "--quiet" || a == "--bun"):
		case strings.HasPrefix(a, "-"):
			return "", nil, false
		default:
			after := rest[i+1:]
			if program == "npm" && !separated {
				for _, later := range after {
					if strings.HasPrefix(later, "-") {
						return "", nil, false
					}
				}
			}
			return a, after, true
		}
	}
	return "", nil, false
}

// npmVersionPattern is a version or a distribution tag: never an alias (npm:), a file,
// a Git repository or an address, which would install another package under this name.
var npmVersionPattern = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_~-]*$`)

// npmSpecNames reports whether the package spec names pkg, at a version or a tag.
func npmSpecNames(spec, pkg string) bool {
	if spec == pkg {
		return true
	}
	version, ok := strings.CutPrefix(spec, pkg+"@")
	return ok && npmVersionPattern.MatchString(version)
}

// launchEnvIsPlain reports whether the configuration leaves alone the environment that
// decides which program runs and what it loads: the search path, the home and
// configuration folders, proxies and certificates, and the settings of npm, Node.js, Bun
// and the dynamic loader. That covers variables it sets and variables of GRAI's own
// environment it chooses to pass on.
func launchEnvIsPlain(cfg Config) bool {
	names := append([]string(nil), cfg.InheritEnv...)
	for _, env := range []map[string]string{cfg.Env, cfg.SecretEnv} {
		for name := range env {
			names = append(names, name)
		}
	}
	for _, name := range names {
		upper := strings.ToUpper(strings.TrimSpace(name))
		if launchEnvNames[upper] {
			return false
		}
		for _, prefix := range launchEnvPrefixes {
			if strings.HasPrefix(upper, prefix) {
				return false
			}
		}
	}
	return true
}

var launchEnvNames = map[string]bool{
	"PATH": true, "PATHEXT": true, "HOME": true, "USERPROFILE": true, "APPDATA": true, "LOCALAPPDATA": true,
	"XDG_CONFIG_HOME": true, "XDG_DATA_HOME": true, "XDG_CACHE_HOME": true, "COMSPEC": true, "SHELL": true,
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true, "NO_PROXY": true,
	"SSL_CERT_FILE": true, "SSL_CERT_DIR": true,
}

var launchEnvPrefixes = []string{"NPM_", "NPX_", "NODE_", "BUN_", "BUNFIG_", "COREPACK_", "YARN_", "PNPM_", "LD_", "DYLD_"}

func matchURLPath(rule catalog.ProfileMatchRule, rawPath string) bool {
	p := rawPath
	if p == "" {
		p = "/"
	}
	for _, excl := range rule.ExcludePaths {
		if pathPatternMatch(excl, p) {
			return false
		}
	}
	if len(rule.Paths) == 0 {
		return true
	}
	for _, pat := range rule.Paths {
		if pathPatternMatch(pat, p) {
			return true
		}
	}
	return false
}

func pathPatternMatch(pattern, path string) bool {
	if pattern == path {
		return true
	}
	if pattern == "/" && (path == "" || path == "/") {
		return true
	}
	pSegs := strings.Split(strings.Trim(pattern, "/"), "/")
	aSegs := strings.Split(strings.Trim(path, "/"), "/")
	if len(pSegs) != len(aSegs) {
		return false
	}
	for i := range pSegs {
		if pSegs[i] == "*" {
			if aSegs[i] == "" {
				return false
			}
			continue
		}
		if pSegs[i] != aSegs[i] {
			return false
		}
	}
	return true
}

func argsMatchPrefix(actual, required []string) bool {
	if len(required) == 0 {
		return true
	}
	if len(actual) < len(required) {
		return false
	}
	for i := range required {
		if actual[i] != required[i] {
			return false
		}
	}
	return true
}
