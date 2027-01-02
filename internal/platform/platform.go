// Package platform provides GRAI's cross-platform OS abstraction layer for
// macOS (darwin), Linux, and Windows without CGO.
//
// It encapsulates:
//   - Home, runtime, lock, metadata, and client configuration paths
//   - Local daemon IPC listeners & dialers (Unix domain sockets on Unix; owner-only Named Pipes on Windows)
//   - Cross-platform exclusive startup file locks (flock on Unix; LockFileEx on Windows)
//   - Detached background process spawning
//   - Browser launching with strict http/https URL validation
//   - Owner-only filesystem hygiene checks (rejecting symlinks/reparse points and permissive Unix modes)
package platform

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

var (
	// ErrSymlink is returned when a path is a symlink or Windows reparse point.
	ErrSymlink = errors.New("platform: symlink or reparse point is not allowed")
	// ErrBadPermissions is returned on Unix when group/other permission bits are set.
	ErrBadPermissions = errors.New("platform: insecure permissions (must be owner-only)")
	// ErrWrongOwner is returned on Unix when a file/directory is not owned by the current effective UID.
	ErrWrongOwner = errors.New("platform: path is not owned by current user")
	// ErrNotDirectory is returned when a directory was expected.
	ErrNotDirectory = errors.New("platform: path is not a directory")
	// ErrNotRegularFile is returned when a regular file was expected.
	ErrNotRegularFile = errors.New("platform: path is not a regular file")
	// ErrDaemonAlreadyRunning is returned when ListenDaemon detects a live daemon on the IPC endpoint.
	ErrDaemonAlreadyRunning = errors.New("platform: daemon is already listening")
	// ErrInvalidBrowserURL is returned when OpenBrowser receives a non-http/https URL.
	ErrInvalidBrowserURL = errors.New("platform: browser URL must use http or https scheme")
)

// ClientConfigPaths holds OS-appropriate configuration paths for supported MCP clients.
type ClientConfigPaths struct {
	ClaudeDesktopConfig        string `json:"claudeDesktopConfig"`
	ClaudeDesktopExtensionsDir string `json:"claudeDesktopExtensionsDir"`
	CodexHome                  string `json:"codexHome"`
	CodexConfig                string `json:"codexConfig"`
	ClaudeCodeDir              string `json:"claudeCodeDir"`
	ClaudeCodeConfig           string `json:"claudeCodeConfig"`
	CursorConfig               string `json:"cursorConfig"`
	AntigravityConfig          string `json:"antigravityConfig"`
	// AntigravityOldConfig is where earlier versions of Antigravity keep their MCP servers.
	AntigravityOldConfig string `json:"antigravityOldConfig"`
}

// GraiHome returns the GRAI home directory.
// It respects the GRAI_HOME environment variable and otherwise defaults to ~/.grai.
func GraiHome() (string, error) {
	if env := strings.TrimSpace(os.Getenv("GRAI_HOME")); env != "" {
		expanded := env
		if strings.HasPrefix(expanded, "~/") || expanded == "~" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", fmt.Errorf("platform: resolve user home for GRAI_HOME: %w", err)
			}
			if expanded == "~" {
				expanded = home
			} else {
				expanded = filepath.Join(home, expanded[2:])
			}
		}
		abs, err := filepath.Abs(expanded)
		if err != nil {
			return filepath.Clean(expanded), nil
		}
		return abs, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("platform: resolve user home dir: %w", err)
	}
	return filepath.Join(home, ".grai"), nil
}

// RunDir returns the daemon runtime state directory (<home>/run).
func RunDir(home string) string {
	return filepath.Join(home, "run")
}

// UninstallMarker exists while the uninstaller holds the daemon startup locks.
func UninstallMarker(home string) string {
	return filepath.Join(RunDir(home), "uninstalling")
}

// RuntimeDir returns the embedded/downloaded runtime directory (<home>/runtime).
func RuntimeDir(home string) string {
	return filepath.Join(home, "runtime")
}

// DaemonMetaPath returns the daemon metadata JSON path (<home>/run/daemon.json).
func DaemonMetaPath(home string) string {
	return filepath.Join(RunDir(home), "daemon.json")
}

// LockPath returns the daemon startup lock file path (<home>/run/daemon.lock).
func LockPath(home string) string {
	return filepath.Join(RunDir(home), "daemon.lock")
}

// BindLockPath returns the daemon bind serialization lock path (<home>/run/daemon-bind.lock).
func BindLockPath(home string) string {
	return filepath.Join(RunDir(home), "daemon-bind.lock")
}

// SocketPath returns the Unix domain socket path (<home>/run/daemon.sock).
func SocketPath(home string) string {
	return filepath.Join(RunDir(home), "daemon.sock")
}

// PipeName returns the deterministic Windows local named pipe name for home:
// `\\.\pipe\grai-<sha256(normalizedHome)[:16]>`.
func PipeName(home string) string {
	normalized := normalizeHomeForHash(home)
	sum := sha256.Sum256([]byte(normalized))
	return `\\.\pipe\grai-` + hex.EncodeToString(sum[:])[:16]
}

// DaemonAddress returns the platform IPC address for home
// (Unix domain socket path on Unix, named pipe name on Windows).
func DaemonAddress(home string) string {
	if runtime.GOOS == "windows" {
		return PipeName(home)
	}
	return SocketPath(home)
}

func normalizeHomeForHash(home string) string {
	cleaned := filepath.Clean(strings.TrimSpace(home))
	if abs, err := filepath.Abs(cleaned); err == nil {
		cleaned = abs
	}
	if runtime.GOOS == "windows" {
		cleaned = strings.ToLower(cleaned)
	}
	return cleaned
}

// EnsureOwnerDir creates dir (with 0700 on Unix) if missing and verifies CheckOwnerOnly(dir, true).
func EnsureOwnerDir(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("platform: empty directory path")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("platform: create dir %s: %w", dir, err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("platform: stat dir %s: %w", dir, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrSymlink, dir)
		}
		if info.Mode().Perm()&0o077 != 0 {
			if err := os.Chmod(dir, 0o700); err != nil {
				return fmt.Errorf("platform: chmod dir %s: %w", dir, err)
			}
		}
	} else {
		if err := SetOwnerOnlyACL(dir, true); err != nil {
			return fmt.Errorf("platform: set owner-only ACL on %s: %w", dir, err)
		}
	}
	return CheckOwnerOnly(dir, true)
}

// ClientPaths returns OS-appropriate paths for Claude Desktop, Codex, Claude Code, Cursor, and Antigravity.
func ClientPaths() ClientConfigPaths {
	userHome, _ := os.UserHomeDir()
	paths := clientPathsForHome(userHome)
	if userHome != "" {
		// The same on macOS, Linux and Windows.
		paths.AntigravityConfig = filepath.Join(userHome, ".gemini", "config", "mcp_config.json")
		paths.AntigravityOldConfig = filepath.Join(userHome, ".gemini", "antigravity", "mcp_config.json")
	}
	return paths
}

func commonClientPaths(userHome string) (codexHome, codexCfg, claudeCodeDir, claudeCodeCfg, cursorCfg string) {
	if env := strings.TrimSpace(os.Getenv("CODEX_HOME")); env != "" {
		codexHome = filepath.Clean(env)
	} else if userHome != "" {
		codexHome = filepath.Join(userHome, ".codex")
	}
	if codexHome != "" {
		codexCfg = filepath.Join(codexHome, "config.toml")
	}
	if userHome != "" {
		claudeCodeDir = filepath.Join(userHome, ".claude")
		claudeCodeCfg = filepath.Join(userHome, ".claude.json")
		cursorCfg = filepath.Join(userHome, ".cursor", "mcp.json")
	}
	return codexHome, codexCfg, claudeCodeDir, claudeCodeCfg, cursorCfg
}

func validateBrowserURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ErrInvalidBrowserURL
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidBrowserURL, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("%w: %q", ErrInvalidBrowserURL, raw)
	}
	return u.String(), nil
}
