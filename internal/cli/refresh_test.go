package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/gaterook/grai/internal/clients"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/version"
)

func TestRefreshRecordsOnlyInstalledReleases(t *testing.T) {
	user := t.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE", "APPDATA", "XDG_CONFIG_HOME", "CODEX_HOME"} {
		t.Setenv(k, user)
	}
	var out bytes.Buffer
	a := App{HomeDir: t.TempDir(), ExePath: filepath.Join(user, "grai"), Stdout: &out, Stderr: &out}
	other := filepath.Join(user, "newer")
	for _, path := range []string{a.ExePath, other} {
		if err := os.WriteFile(path, []byte(path), 0700); err != nil {
			t.Fatal(err)
		}
	}
	prev, commit := version.Version, version.Commit
	defer func() { version.Version, version.Commit = prev, commit }()
	version.Version, version.Commit = "1.0.0", "dev"
	refresh := func(args ...string) error {
		out.Reset()
		return a.cmdClients(t.Context(), append([]string{"refresh", "--no-cli", "--json"}, args...))
	}
	if err := refresh(); err != nil {
		t.Fatal(err)
	}
	var res clients.RefreshResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || res.BinaryPath != a.ExePath {
		t.Fatalf("refresh %s: %v", out.String(), err)
	}
	if _, err := updater.ReadInstallRecord(a.HomeDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dev record: %v", err)
	}
	version.Commit = "release"
	rec, err := updater.RecordInstallation(a.HomeDir, updater.RecordRequest{Path: other, Version: "2.0.0", Source: updater.SourceUpdate})
	if err != nil {
		t.Fatal(err)
	}
	var refusal *updater.LowerFloorError
	if err := refresh(); !errors.As(err, &refusal) {
		t.Fatalf("older release: %v", err)
	}
	version.Version, a.ExePath = "2.0.0", other
	if err := refresh(); err != nil {
		t.Fatal(err)
	}
	if got, err := updater.ReadInstallRecord(a.HomeDir); err != nil || rec != got {
		t.Fatalf("lost source: %+v %v", got, err)
	}
	version.Version, a.ExePath = "1.0.0", filepath.Join(user, "grai")
	if err := refresh("--from-installer"); err != nil {
		t.Fatal(err)
	}
	if got, err := updater.ReadInstallRecord(a.HomeDir); err != nil || got.Version != "1.0.0" || got.Source != updater.SourceInstall {
		t.Fatalf("installer: %+v %v", got, err)
	}
}
