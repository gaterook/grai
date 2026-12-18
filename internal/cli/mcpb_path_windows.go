//go:build windows

package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func mcpbBinDir(home string) (string, error) {
	base, subdir := os.Getenv("LOCALAPPDATA"), "grai"
	if base == "" {
		base, subdir = home, ".local"
	}
	// A PATH entry must be a single absolute directory, even when the
	// environment supplied to the extension is malformed.
	base = strings.TrimRight(filepath.FromSlash(base), `\`)
	if !filepath.IsAbs(base) || len(filepath.VolumeName(base)) != 2 || filepath.Clean(base) != base ||
		strings.ContainsAny(base, ";\"\x00\r\n") || strings.Count(base, "%") > 1 {
		return "", errors.New("invalid Windows CLI installation directory")
	}
	dir := filepath.Join(base, subdir, "bin")
	for _, path := range []string{base, filepath.Dir(dir), dir} {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			break // The installer creates missing directories.
		}
		if err != nil {
			return "", err
		}
		// Lstat reports directory symlinks and junctions as non-directories.
		if !info.IsDir() {
			return "", errors.New("expected a directory without links for CLI installation")
		}
	}
	return dir, nil
}

func addMCPBPath(home, dir string) error {
	expected, err := mcpbBinDir(home)
	if err != nil {
		return err
	}
	if !strings.EqualFold(filepath.Clean(dir), expected) {
		return errors.New("unexpected Windows CLI installation directory")
	}
	key, _, err := registry.CreateKey(registry.CURRENT_USER, "Environment", registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open user environment: %w", err)
	}
	defer key.Close()
	changed, err := appendMCPBPath(key, expected)
	if err != nil {
		return fmt.Errorf("update user PATH: %w", err)
	}
	if changed {
		notifyMCPBPathChange()
	}
	return nil
}

type mcpbPathKey interface {
	GetStringValue(name string) (string, uint32, error)
	SetStringValue(name, value string) error
	SetExpandStringValue(name, value string) error
}

func appendMCPBPath(key mcpbPathKey, dir string) (bool, error) {
	raw, kind, err := key.GetStringValue("Path")
	if errors.Is(err, registry.ErrNotExist) {
		raw, kind = "", registry.SZ
	} else if err != nil {
		return false, err
	}

	// Expand for comparison only. Writing the expanded value would freeze
	// variable references in unrelated entries in the user's PATH.
	entries, set := raw, key.SetStringValue
	switch kind {
	case registry.EXPAND_SZ:
		entries, err = registry.ExpandString(raw)
		if err != nil {
			return false, err
		}
		set = key.SetExpandStringValue
	case registry.SZ:
	default:
		return false, registry.ErrUnexpectedType
	}
	for _, entry := range filepath.SplitList(entries) {
		if strings.EqualFold(filepath.Clean(strings.TrimSpace(entry)), dir) {
			return false, nil
		}
	}
	if raw != "" && !strings.HasSuffix(raw, ";") {
		raw += ";"
	}
	err = set("Path", raw+dir)
	return err == nil, err
}

// Tell Explorer to refresh the environment for future terminals. A window
// failing to respond does not undo the successful registry update.
func notifyMCPBPathChange() {
	const (
		hwndBroadcast   = 0xffff
		wmSettingChange = 0x001a
		smtoAbortIfHung = 0x0002
	)
	send := windows.NewLazySystemDLL("user32.dll").NewProc("SendMessageTimeoutW")
	if send.Find() == nil {
		name, _ := windows.UTF16PtrFromString("Environment")
		send.Call(hwndBroadcast, wmSettingChange, 0, uintptr(unsafe.Pointer(name)), smtoAbortIfHung, 100, 0)
	}
}
