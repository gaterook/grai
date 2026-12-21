// Command package-cli writes the installer archive and Claude Desktop bundle
// from the same executable. It runs on the builder, including for Windows Arm.
// It refuses an executable that trusts a test update key.
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/gaterook/grai/internal/clients"
	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/version"
)

func main() {
	dist := flag.String("dist", "dist", "target directory containing the CLI executable and packages")
	goos := flag.String("os", runtime.GOOS, "target CLI operating system (darwin, linux, windows)")
	arch := flag.String("arch", runtime.GOARCH, "target CLI architecture")
	printVersion := flag.Bool("index-version", false, "print the cached version for a local rebuild")
	flag.Parse()
	if *printVersion {
		idx := packages.Release()
		if !matchesTarget(idx, *goos, *arch) || idx.Version == "" {
			os.Exit(1)
		}
		// Older indexes pin a Go DuckDB worker, even when the SQL
		// package and the target platform still match.
		if duckdb, ok := idx.Find("duckdb"); !ok || duckdb.Platform != "" {
			os.Exit(1)
		}
		for _, a := range idx.Assets {
			if info, err := os.Lstat(filepath.Join(*dist, "packages", a.File)); err != nil || !info.Mode().IsRegular() || info.Size() != a.Size {
				os.Exit(1)
			}
		}
		fmt.Println(idx.Version)
		return
	}
	if err := pack(*dist, *goos, *arch, packages.Release()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func matchesTarget(idx packages.Index, goos, arch string) bool {
	if (goos != "darwin" && goos != "linux" && goos != "windows") || (arch != "amd64" && arch != "arm64") {
		return false
	}
	sql, ok := idx.Find("go-sql")
	return ok && sql.Platform == goos+"-"+arch
}

func pack(dist, goos, arch string, idx packages.Index) error {
	if !matchesTarget(idx, goos, arch) || idx.Version != version.Version {
		return errors.New("CLI platform or version differs from the connector index")
	}
	name := "grai"
	if goos == "windows" {
		name = "grai.exe"
	}
	runnable := goos == runtime.GOOS && arch == runtime.GOARCH
	if err := checkReleaseBuild(version.Current(), filepath.Join(dist, name), runnable); err != nil {
		return err
	}
	// The updater downloads exactly this name.
	file := updater.AssetName(version.Version, goos, arch)
	if filepath.Base(file) != file {
		return errors.New("invalid archive name")
	}
	exe := filepath.Join(dist, name)
	data, err := os.ReadFile(exe)
	if err != nil {
		return err
	}
	dir := filepath.Join(dist, "cli")
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".archive-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	err = archive(io.MultiWriter(tmp, h), name, data)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, file)); err != nil {
		return err
	}
	if err := removeOtherArchives(dir, file); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "checksums.txt"), []byte(fmt.Sprintf("%x  %s\n", h.Sum(nil), file)), 0644); err != nil {
		return err
	}
	_, err = clients.ConnectClaudeDesktop(clients.Options{
		HomeDir: dist, BinaryPath: exe, OutputPath: filepath.Join(dist, "grai.mcpb"), TargetOS: goos, NoOpen: true,
	})
	return err
}

// versionTimeout bounds `grai version --json` of the executable to package.
var versionTimeout = 30 * time.Second

// checkReleaseBuild refuses to package an executable that trusts a test
// update key. self is package-cli's own build information: build.sh runs it
// with the executable's -ldflags, so a test key shows here also for a target
// the builder cannot run. When it can run the executable, the executable's
// own `version --json` must report the same version and no test key.
func checkReleaseBuild(self version.Info, exe string, runnable bool) error {
	if self.ExtraUpdateKeys {
		return errors.New("this build trusts a test update key (-X github.com/gaterook/grai/internal/version.extraUpdateKey); a release must not")
	}
	if !runnable {
		return nil
	}
	// Resolve dist/grai before running it in the isolated working directory.
	exe, err := filepath.Abs(exe)
	if err != nil {
		return err
	}
	home, err := os.MkdirTemp("", "grai-package-cli-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(home)
	ctx, cancel := context.WithTimeout(context.Background(), versionTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "version", "--json")
	cmd.Dir = home
	cmd.Env = append(os.Environ(), "GRAI_HOME="+filepath.Join(home, "grai"), "GRAI_NO_AUTO_UPDATE=1")
	cmd.WaitDelay = 5 * time.Second
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("%s version --json: %v %s", exe, err, bytes.TrimSpace(stderr.Bytes()))
	}
	var info version.Info
	if err := json.Unmarshal(out, &info); err != nil {
		return fmt.Errorf("%s version --json printed no version information: %v", exe, err)
	}
	if info.ExtraUpdateKeys {
		return fmt.Errorf("%s trusts a test update key (it reports extraUpdateKeys); a release must not", exe)
	}
	if info.Version != self.Version {
		return fmt.Errorf("%s reports version %q, but it is packaged as %q", exe, info.Version, self.Version)
	}
	return nil
}

// removeOtherArchives keeps the directory consumable as a single-version CLI
// mirror on rebuild: checksums.txt lists only keep, so archives from earlier
// builds go, including those for another architecture.
func removeOtherArchives(dir, keep string) error {
	for _, pattern := range []string{"grai-*.tar.gz", "grai-*.zip"} {
		stale, err := filepath.Glob(filepath.Join(dir, pattern))
		if err != nil {
			return err
		}
		for _, path := range stale {
			if filepath.Base(path) != keep {
				if err := os.Remove(path); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func archive(dst io.Writer, name string, data []byte) error {
	if name == "grai.exe" {
		w := zip.NewWriter(dst)
		entry, err := w.Create(name)
		if err != nil {
			return err
		}
		if _, err = entry.Write(data); err != nil {
			return err
		}
		return w.Close()
	}
	gzipWriter := gzip.NewWriter(dst)
	w := tar.NewWriter(gzipWriter)
	if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0755, Size: int64(len(data))}); err != nil {
		return err
	}
	if _, err := w.Write(data); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return gzipWriter.Close()
}
