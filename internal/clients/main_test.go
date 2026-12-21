package clients

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

var opened struct {
	sync.Mutex
	paths []string
}

// TestMain keeps every test away from the real home folder, the real client
// CLIs and the system opener: homes and configuration folders point into a
// temporary folder, PATH holds no programs, and opening a file only records
// its path.
func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "grai-clients-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, key := range []string{"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_DATA_HOME"} {
		os.Setenv(key, home)
	}
	os.Setenv("CODEX_HOME", filepath.Join(home, ".codex"))
	os.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(home, ".claude"))
	os.Setenv("GRAI_HOME", filepath.Join(home, ".grai"))
	os.Setenv("PATH", filepath.Join(home, "no-programs"))
	openLocalFile = func(path string) error {
		opened.Lock()
		defer opened.Unlock()
		opened.paths = append(opened.paths, path)
		return nil
	}
	code := m.Run()
	_ = os.RemoveAll(home)
	os.Exit(code)
}

func openedPaths() []string {
	opened.Lock()
	defer opened.Unlock()
	return append([]string(nil), opened.paths...)
}
