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
	"path/filepath"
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
	if c.StartTimeoutSeconds > 0 {
		return time.Duration(c.StartTimeoutSeconds) * time.Second
	}
	return defaultStartTimeout
}

func (c Config) callTimeout() time.Duration {
	if c.CallTimeoutSeconds > 0 {
		return time.Duration(c.CallTimeoutSeconds) * time.Second
	}
	return defaultCallTimeout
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

// ResolveVerifiedProfile matches cfg against GRAI's embedded catalog of verified
// external MCP server profiles (by explicit ProfileID, HTTP host+path, or stdio command).
func ResolveVerifiedProfile(cfg Config) (catalog.VerifiedProfile, bool) {
	if id := strings.TrimSpace(cfg.ProfileID); id != "" {
		return catalog.LookupVerifiedProfile(id)
	}
	if cfg.NormalizedTransport() == TransportHTTP && strings.TrimSpace(cfg.URL) != "" {
		u, err := url.Parse(strings.TrimSpace(cfg.URL))
		if err == nil && u.Hostname() != "" {
			if prof, ok := catalog.MatchVerifiedProfileByHost(u.Hostname()); ok {
				if matchURLPath(prof.Match, u.Path) {
					return prof, true
				}
			}
		}
		return catalog.VerifiedProfile{}, false
	}
	if cfg.NormalizedTransport() == TransportStdio && strings.TrimSpace(cfg.Command) != "" {
		baseBin := strings.ToLower(filepath.Base(cfg.Command))
		baseBin = strings.TrimSuffix(baseBin, ".exe")
		for _, prof := range catalog.ListVerifiedProfiles() {
			if prof.Match.NPM != "" {
				for _, arg := range cfg.Args {
					if arg == prof.Match.NPM || strings.HasPrefix(arg, prof.Match.NPM+"@") {
						return prof, true
					}
				}
			}
			if prof.Match.Bin != "" && strings.EqualFold(prof.Match.Bin, baseBin) {
				if argsMatchPrefix(cfg.Args, prof.Match.Args) {
					return prof, true
				}
			}
		}
	}
	return catalog.VerifiedProfile{}, false
}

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
