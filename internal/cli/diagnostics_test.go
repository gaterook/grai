package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/daemon"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/web"
)

func TestStatusExplainsUnverifiedInstallationWithoutStartingDaemon(t *testing.T) {
	home := shortHomeDir(t)
	user := t.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE", "APPDATA", "CODEX_HOME", "XDG_CONFIG_HOME"} {
		t.Setenv(k, user)
	}
	path := filepath.Join(user, "absent")
	if err := os.WriteFile(path, []byte("grai"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := updater.RecordInstallation(home, updater.RecordRequest{Path: path, Version: "4.0.0", Source: updater.SourceInstall}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	a := App{HomeDir: home, Stdout: &out, Stderr: &out}
	if err := a.cmdStatus(t.Context(), []string{"--json"}); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Running      bool                  `json:"running"`
		Installation updater.InstallStatus `json:"installation"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Running || result.Installation.InPlace || !strings.Contains(result.Installation.Problem, "missing") {
		t.Fatalf("status: %v %s", err, &out)
	}
	if _, err := os.Stat(filepath.Join(home, "grai.db")); !os.IsNotExist(err) {
		t.Fatalf("status touched DB: %v", err)
	}
}
func TestPageDiagnosticsWarnOnUncheckedPeers(t *testing.T) {
	page := daemon.PageStatus{BrowserOpener: "xdg-open", LinkInArgv: true, PeerCheck: web.PeerCheckState{Mode: web.PeerCheckActive, Degraded: true, LookupFailures: 2}, LastTerminalSignIn: time.Now()}
	checks := pageChecks(page)
	if len(checks) != 3 || checks[0].OK || !strings.Contains(checks[0].Detail, "2 connections") || !strings.Contains(checks[1].Detail, "command arguments") || checks[2].Name != "terminal_sign_in" {
		t.Fatalf("page checks: %+v", checks)
	}
	var st daemon.Status
	st.Integrity.Hold = &store.IntegrityHold{Text: "The registry changed."}
	if line := integrityLine(st); !strings.Contains(line, "PROBLEM") || !strings.Contains(line, "registry changed") {
		t.Fatal(line)
	}
}
