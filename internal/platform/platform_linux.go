//go:build linux

package platform

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// OpenBrowser opens an http or https URL in the default Linux browser via xdg-open.
func OpenBrowser(rawURL string) error {
	safeURL, err := validateBrowserURL(rawURL)
	if err != nil {
		return err
	}
	cmd := exec.Command("xdg-open", safeURL)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("platform: xdg-open: %w", err)
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func clientPathsForHome(userHome string) ClientConfigPaths {
	codexHome, codexCfg, claudeCodeDir, claudeCodeCfg, cursorCfg := commonClientPaths(userHome)
	configRoot := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME"))
	if configRoot == "" && userHome != "" {
		configRoot = filepath.Join(userHome, ".config")
	}
	out := ClientConfigPaths{
		CodexHome:        codexHome,
		CodexConfig:      codexCfg,
		ClaudeCodeDir:    claudeCodeDir,
		ClaudeCodeConfig: claudeCodeCfg,
		CursorConfig:     cursorCfg,
	}
	if configRoot != "" {
		claudeBase := filepath.Join(configRoot, "Claude")
		out.ClaudeDesktopConfig = filepath.Join(claudeBase, "claude_desktop_config.json")
		out.ClaudeDesktopExtensionsDir = filepath.Join(claudeBase, "Claude Extensions")
	}
	return out
}
