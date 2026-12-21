// Command package-cli writes the installer archive and Claude Desktop bundle
// from the same executable. It runs on the builder, including for Windows Arm.
package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/gaterook/grai/internal/clients"
	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/version"
)

func main() {
	arch := flag.String("arch", runtime.GOARCH, "target CLI architecture")
	printVersion := flag.Bool("index-version", false, "print the cached version for a local rebuild")
	flag.Parse()
	if *printVersion {
		idx := packages.Release()
		a, ok := idx.Find("go-sql")
		if !ok || a.Platform != runtime.GOOS+"-"+*arch || idx.Version == "" {
			os.Exit(1)
		}
		for _, a := range idx.Assets {
			if info, err := os.Lstat(filepath.Join("dist", "packages", a.File)); err != nil || !info.Mode().IsRegular() || info.Size() != a.Size {
				os.Exit(1)
			}
		}
		fmt.Println(idx.Version)
		return
	}
	if err := pack("dist", runtime.GOOS, *arch, packages.Release()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func pack(dist, goos, arch string, idx packages.Index) error {
	sql, ok := idx.Find("go-sql")
	if !ok || sql.Platform != goos+"-"+arch || idx.Version != version.Version {
		return errors.New("CLI platform or version differs from the connector index")
	}
	name := "grai"
	if goos == "windows" {
		name = "grai.exe"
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
