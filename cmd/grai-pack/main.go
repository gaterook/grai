// Command grai-pack generates individual release artifacts and a build overlay.
// Go builds the CLI with the overlay so a remote feed cannot change the index.
package main

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/gaterook/grai/internal/catalog"
	"github.com/gaterook/grai/internal/packages"
)

func main() {
	root := flag.String("runtime", "dist/runtime", "source plugin host and modules")
	out := flag.String("out", "dist/packages", "output directory")
	version := flag.String("version", "", "release version")
	export := flag.Bool("export-descriptors", false, "refresh Go descriptors from a verified full reference build")
	native := flag.String("candidate-types", "all", "compatibility option, only all is supported")
	target := flag.String("target", runtime.GOOS+"-"+runtime.GOARCH, "worker platform")
	write := flag.Bool("write-contract", false, "regenerate the checked-in connector contract for review")
	flag.Parse()
	var err error
	switch {
	case *export:
		err = exportDescriptors(*root)
	case *native != "all":
		err = fmt.Errorf("partial connector builds are not supported")
	default:
		err = pack(*root, *out, *version, *target, *write)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func codesign(args ...string) ([]byte, error) {
	return exec.Command("/usr/bin/codesign", args...).CombinedOutput()
}

func signWorker(platform, id, path string, run func(...string) ([]byte, error)) error {
	identity := os.Getenv("GRAI_CODESIGN_IDENTITY")
	if identity == "" || (platform != "darwin-arm64" && platform != "darwin-amd64") {
		return nil
	}
	if out, err := run("--force", "--sign", identity, "--identifier", "com.gaterook.grai."+id,
		"--options", "runtime", "--timestamp", path); err != nil {
		return fmt.Errorf("signing %s: %w: %s", id, err, out)
	}
	if out, err := run("--verify", "--strict", path); err != nil {
		return fmt.Errorf("verifying %s: %w: %s", id, err, out)
	}
	return nil
}

func pack(root, out, version, target string, write bool) error {
	if version == "" {
		return fmt.Errorf("version is required")
	}
	if err := os.MkdirAll(out, 0755); err != nil {
		return err
	}
	idx := packages.Index{Version: version}
	// Stage the complete platform release before changing the output.
	stage, err := os.MkdirTemp(out, ".stage-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	add := func(dir, id, path string, manifest json.RawMessage, platform string) error {
		// Signing changes the executable. Both hashes must cover the final signed bytes.
		if err := signWorker(platform, id, path, codesign); err != nil {
			return err
		}
		src, err := os.Open(path)
		if err != nil {
			return err
		}
		defer src.Close()
		tmp, err := os.CreateTemp(dir, ".partial-")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		raw, encoded := sha256.New(), sha256.New()
		z := gzip.NewWriter(io.MultiWriter(tmp, encoded))
		n, err := io.Copy(z, io.TeeReader(src, raw))
		finish, closeErr := z.Close(), tmp.Close()
		if err != nil {
			return err
		}
		if finish != nil {
			return finish
		}
		if closeErr != nil {
			return closeErr
		}
		info, err := os.Stat(tmp.Name())
		if err != nil {
			return err
		}
		digest := hex.EncodeToString(encoded.Sum(nil))
		filename := "grai-runtime-" + id + "-" + digest[:20] + ".gz"
		if err = os.Rename(tmp.Name(), filepath.Join(dir, filename)); err != nil {
			return err
		}
		idx.Assets = append(idx.Assets, packages.Asset{ID: id, Name: filepath.Base(path), File: filename, SHA256: digest, RawSHA256: hex.EncodeToString(raw.Sum(nil)), Size: info.Size(), RawSize: n, Manifest: manifest, Platform: platform})
		return nil
	}
	if err := add(stage, "plugin-host", filepath.Join(root, "plugin-host.jar"), nil, ""); err != nil {
		return err
	}
	files, err := filepath.Glob(filepath.Join(root, "modules", "*.jar"))
	if err != nil {
		return err
	}
	sort.Strings(files)
	descriptors, err := nativeDescriptors(descriptorDir)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for kind := range descriptors {
		seen[kind] = true
	}
	for _, path := range files {
		if strings.HasPrefix(filepath.Base(path), "original-") {
			continue
		}
		manifest, err := readManifest(path)
		if err != nil {
			return err
		}
		var m struct {
			ID, Version string
			Types       []struct{ ID string }
		}
		if err = json.Unmarshal(manifest, &m); err != nil {
			return err
		}
		if !jdbc(m.ID) || m.Version == "" || len(m.Types) != 1 || m.Types[0].ID != m.ID || seen[m.ID] {
			return fmt.Errorf("expected only DuckDB, H2 and Access JARs, invalid or duplicate module %q", path)
		}
		seen[m.ID] = true
		if err = add(stage, m.ID, path, manifest, ""); err != nil {
			return err
		}
	}
	for _, c := range catalog.ListConnectorTypes() {
		if c.Type != "mcp-server" && !seen[c.Type] {
			return fmt.Errorf("no driver packaged for %s", c.Type)
		}
	}
	selection, err := allNativeTypes(seen)
	if err != nil {
		return err
	}
	if err := buildNative(&idx, stage, target, selection, descriptors, add); err != nil {
		return err
	}
	if err := checkRouting(idx, target); err != nil {
		return err
	}
	if err := checkContract(idx, write); err != nil {
		return err
	}
	retain := map[string]bool{}
	for _, a := range idx.Assets {
		if err := os.Rename(filepath.Join(stage, a.File), filepath.Join(out, a.File)); err != nil {
			return err
		}
		retain[a.File] = true
	}
	stale, err := filepath.Glob(filepath.Join(out, "grai-runtime-*.gz"))
	if err != nil {
		return err
	}
	for _, path := range stale {
		if !retain[filepath.Base(path)] {
			if err := os.Remove(path); err != nil {
				return err
			}
		}
	}
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	if err = json.NewEncoder(z).Encode(idx); err != nil {
		return err
	}
	if err = z.Close(); err != nil {
		return err
	}
	abs, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	gen := filepath.Join(abs, "_release.go")
	if err = os.WriteFile(gen, []byte("package packages\nconst releaseData = "+strconv.QuoteToASCII(buf.String())+"\n"), 0644); err != nil {
		return err
	}
	orig, err := filepath.Abs("internal/packages/release.go")
	if err != nil {
		return err
	}
	data, err := json.Marshal(map[string]any{"Replace": map[string]string{orig: gen}})
	if err != nil {
		return err
	}
	fmt.Printf("Packed %d assets and %d connector descriptors (%d bytes compressed)\n", len(idx.Assets), len(seen), buf.Len())
	return os.WriteFile(filepath.Join(out, "overlay.json"), data, 0644)
}

func readManifest(path string) (json.RawMessage, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	file, err := zr.Open("mcp-gateway-plugin.json")
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, 4<<20))
}
