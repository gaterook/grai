package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/version"
)

func TestOldReleaseRefusesBeforeTakingLocks(t *testing.T) {
	home := testHome(t)
	newer := filepath.Join(t.TempDir(), "grai")
	if err := os.WriteFile(newer, []byte("new release"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := updater.RecordInstallation(home, updater.RecordRequest{Path: newer, Version: "2.0.0", Source: updater.SourceUpdate}); err != nil {
		t.Fatal(err)
	}
	v, commit := version.Version, version.Commit
	defer func() { version.Version, version.Commit = v, commit }()
	version.Version, version.Commit = "1.0.0", "release"
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var refusal *updater.FloorError
	if err := Run(ctx, RunConfig{HomeDir: home}); !errors.As(err, &refusal) {
		t.Fatalf("old daemon start: %v", err)
	}
	if files, err := os.ReadDir(filepath.Dir(updater.InstallRecordPath(home))); err != nil || len(files) != 1 || files[0].Name() != "installed.json" {
		t.Fatalf("startup touched run directory: %v %v", files, err)
	}
}
