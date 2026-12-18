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
	worker := flag.String("worker", "", "optional Go SQL executable")
	native := flag.String("candidate-types", "", "build a test index with the specified comma-separated native connector types or all")
	target := flag.String("target", runtime.GOOS+"-"+runtime.GOARCH, "worker platform")
	write := flag.Bool("write-contract", false, "regenerate the checked-in connector contract for review")
	flag.Parse()
	if err := pack(*root, *out, *version, *worker, *target, *write, *native); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func pack(root, out, version, worker, target string, write bool, candidates string) error {
	if version == "" {
		return fmt.Errorf("version is required")
	}
	if err := os.MkdirAll(out, 0755); err != nil {
		return err
	}
	idx := packages.Index{Version: version}
	// Keep replaced Java archives out of the distribution glob. Compute
	// every source contract before deciding which runtime will serve it.
	stage := out
	if candidates != "" {
		var err error
		stage, err = os.MkdirTemp(out, ".candidate-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(stage)
	}
	add := func(dir, id, path string, manifest json.RawMessage, platform string) error {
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
	seen := map[string]bool{}
	for _, path := range files {
		if strings.HasPrefix(filepath.Base(path), "original-") {
			continue
		}
		manifest, err := readManifest(path)
		if err != nil {
			return err
		}
		var m struct {
			ID, Version, Type string
			Types             []struct{ ID string }
		}
		if err = json.Unmarshal(manifest, &m); err != nil {
			return err
		}
		if m.ID == "" || strings.Trim(m.ID, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" || m.Version == "" {
			return fmt.Errorf("invalid module in %q", path)
		}
		if _, ok := idx.Find(m.ID); ok || m.ID == "go-sql" {
			return fmt.Errorf("duplicate or reserved ID %q", m.ID)
		}
		var ids []string
		if m.Type != "" {
			ids = append(ids, m.Type)
		}
		for _, t := range m.Types {
			ids = append(ids, t.ID)
		}
		if len(ids) == 0 {
			return fmt.Errorf("missing types for %s", m.ID)
		}
		for _, id := range ids {
			if _, ok := catalog.FindConnectorType(id); !ok || seen[id] || id == "mcp-server" {
				return fmt.Errorf("unrecognized or duplicate connector %q", id)
			}
			seen[id] = true
		}
		if err = add(stage, m.ID, path, manifest, ""); err != nil {
			return err
		}
	}
	for _, c := range catalog.ListConnectorTypes() {
		if c.Type != "mcp-server" && !seen[c.Type] {
			return fmt.Errorf("no driver packaged for %s", c.Type)
		}
	}
	if err := checkContract(idx, write); err != nil {
		return err
	}
	if candidates != "" {
		if candidates == "all" {
			candidates, err = allCandidates(seen)
			if err != nil {
				return err
			}
		}
		if err := buildCandidates(&idx, stage, target, candidates, add); err != nil {
			return err
		}
		if err := checkContract(idx, false); err != nil {
			return err
		}
	}
	if candidates != "" {
		for _, a := range idx.Assets {
			if err := os.Rename(filepath.Join(stage, a.File), filepath.Join(out, a.File)); err != nil {
				return err
			}
		}
	}
	if worker != "" {
		tools, err := os.ReadFile("workers/sql/tools.json")
		if err != nil {
			return err
		}
		// Keep the prototype out of the release index and distribution glob.
		dir := filepath.Join(out, "pilot")
		if err = os.MkdirAll(dir, 0755); err != nil {
			return err
		}
		if err = add(dir, "go-sql", worker, tools, target); err != nil {
			return err
		}
		last := len(idx.Assets) - 1
		data, err := json.Marshal(idx.Assets[last])
		if err != nil {
			return err
		}
		idx.Assets = idx.Assets[:last]
		if err = os.WriteFile(filepath.Join(dir, "worker.json"), data, 0644); err != nil {
			return err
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
