package main

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/version"
)

func TestPackCrossTarget(t *testing.T) {
	// The fixture cannot run. A cross-target package must still use the
	// selected platform for the installer archive and the MCPB executable.
	arch := "arm64"
	if runtime.GOARCH == arch {
		arch = "amd64"
	}
	for _, goos := range []string{"windows", "linux", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			dist := t.TempDir()
			name := "grai"
			if goos == "windows" {
				name += ".exe"
			}
			payload := []byte("cross-build fixture")
			if err := os.WriteFile(filepath.Join(dist, name), payload, 0755); err != nil {
				t.Fatal(err)
			}
			idx := packages.Index{Version: version.Version, Assets: []packages.Asset{{ID: "go-sql", Platform: goos + "-" + arch}}}
			if err := pack(dist, goos, runtime.GOARCH, idx); err == nil {
				t.Fatal("accepted a mismatched architecture")
			}
			if err := pack(dist, goos, arch, idx); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(dist, "cli", updater.AssetName(version.Version, goos, arch))); err != nil {
				t.Fatal(err)
			}
			bundle, err := zip.OpenReader(filepath.Join(dist, "grai.mcpb"))
			if err != nil {
				t.Fatal(err)
			}
			defer bundle.Close()
			exe, err := bundle.Open("server/" + name)
			if err != nil {
				t.Fatal(err)
			}
			defer exe.Close()
			got, err := io.ReadAll(exe)
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("MCPB binary %q, error %v", got, err)
			}
		})
	}
}

func TestRejectUnsupportedTargets(t *testing.T) {
	for _, target := range [][2]string{{"freebsd", "amd64"}, {"linux", "386"}} {
		idx := packages.Index{Assets: []packages.Asset{{ID: "go-sql", Platform: target[0] + "-" + target[1]}}}
		if matchesTarget(idx, target[0], target[1]) {
			t.Fatalf("accepted %v", target)
		}
	}
}
