//go:build darwin

package platform

import (
	"fmt"
	"os/exec"
	"path/filepath"
)

// OpenBrowser opens an http or https URL in the default macOS browser.
func OpenBrowser(rawURL string) error {
	safeURL, err := validateBrowserURL(rawURL)
	if err != nil {
		return err
	}
	cmd := exec.Command("open", safeURL)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("platform: open browser: %w", err)
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func clientPathsForHome(userHome string) ClientConfigPaths {
	codexHome, codexCfg, claudeCodeDir, claudeCodeCfg, cursorCfg := commonClientPaths(userHome)
	var claudeBase string
	if userHome != "" {
		claudeBase = filepath.Join(userHome, "Library", "Application Support", "Claude")
	}
	out := ClientConfigPaths{
		CodexHome:        codexHome,
		CodexConfig:      codexCfg,
		ClaudeCodeDir:    claudeCodeDir,
		ClaudeCodeConfig: claudeCodeCfg,
		CursorConfig:     cursorCfg,
	}
	if claudeBase != "" {
		out.ClaudeDesktopConfig = filepath.Join(claudeBase, "claude_desktop_config.json")
		out.ClaudeDesktopExtensionsDir = filepath.Join(claudeBase, "Claude Extensions")
	}
	return out
}
