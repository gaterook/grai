package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/gaterook/grai/internal/packages"
)

// Each library is compiled once per platform and is loaded on first use.
type nativeGroup struct{ module, library string }

func groupFor(kind string) (nativeGroup, error) {
	switch kind {
	case "sqlserver", "oracle":
		return nativeGroup{kind, "sql"}, nil
	case "postgres", "mysql", "sqlite":
		return nativeGroup{"sql", "sql"}, nil
	case "prometheus", "alertmanager":
		return nativeGroup{"monitoring", "monitoring"}, nil
	case "logs", "cloudwatch", "gcp-logging", "azure-monitor", "loki", "elasticsearch", "opensearch":
		// These families already link a common driver registry. Emit the
		// executable once and route each selected type to that archive.
		return nativeGroup{"logs", "logs"}, nil
	case "algolia", "typesense", "meilisearch", "azure-ai-search":
		return nativeGroup{"search", "search"}, nil
	case "ssh", "ssh-logs":
		return nativeGroup{"ssh", "ssh"}, nil
	case "gcp", "bigquery", "firestore", "spanner":
		return nativeGroup{"gcp", "google"}, nil
	case "azure", "cosmosdb":
		return nativeGroup{"azure", "azure"}, nil
	case "aws":
		return nativeGroup{kind, "amazon"}, nil
	case "s3", "dynamodb":
		return nativeGroup{"aws-data", "aws"}, nil
	case "athena", "redshift", "snowflake", "trino", "databricks":
		return nativeGroup{"warehouses", "warehouses"}, nil
	case "http", "cloudflare", "kubernetes", "influxdb", "redis", "neo4j", "cassandra", "mongodb", "duckdb", "clickhouse":
		return nativeGroup{kind, kind}, nil
	case "firebase-rtdb":
		return nativeGroup{kind, "firebase"}, nil
	case "chroma", "qdrant", "milvus", "pinecone", "weaviate":
		return nativeGroup{"vector", "vector"}, nil
	default:
		return nativeGroup{}, fmt.Errorf("no native build target for %q", kind)
	}
}

type addArchive func(string, string, string, json.RawMessage, string) error

func allNativeTypes(kinds map[string]bool) (string, error) {
	var targets []string
	for _, kind := range slices.Sorted(maps.Keys(kinds)) {
		if jdbc(kind) {
			continue
		}
		if _, err := groupFor(kind); err != nil {
			return "", err
		}
		targets = append(targets, kind)
	}
	if len(targets) != 50 || !kinds["h2"] || !kinds["msaccess"] {
		return "", fmt.Errorf("expected 50 native drivers plus H2 and Access, found %d native drivers in %d types", len(targets), len(kinds))
	}
	return strings.Join(targets, ","), nil
}

func buildNative(idx *packages.Index, out, target, selection string, descriptors map[string]json.RawMessage, add addArchive) error {
	selected := map[string]bool{}
	groups := map[string][]string{}
	for _, kind := range strings.Split(selection, ",") {
		g, err := groupFor(kind)
		if err != nil {
			return err
		}
		if selected[kind] {
			return fmt.Errorf("duplicate native target %q", kind)
		}
		selected[kind] = true
		groups[g.module] = append(groups[g.module], kind)
	}
	for _, name := range slices.Sorted(maps.Keys(groups)) {
		kinds := groups[name]
		slices.Sort(kinds)
		g, _ := groupFor(kinds[0])
		var types []json.RawMessage
		for _, id := range kinds {
			if descriptors[id] == nil {
				return fmt.Errorf("missing native descriptor %s", id)
			}
			types = append(types, descriptors[id])
		}
		id := "go-" + name
		if _, ok := idx.Find(id); ok {
			return fmt.Errorf("duplicate worker %q", id)
		}
		m, err := json.Marshal(map[string]any{"id": id, "version": idx.Version, "types": types})
		if err != nil {
			return err
		}
		if err := compileArchive(g, kinds, types, target, func(path string) error { return add(out, id, path, m, target) }); err != nil {
			return err
		}
	}
	return nil
}

// Upstream supplies an x64 DuckDB library for Windows. Use the Windows
// x64 emulation layer for this single worker on Arm. The CLI, index and
// remaining Go workers retain the requested architecture.
func duckDBArch(goos, arch string) string {
	if goos == "windows" && arch == "arm64" {
		return "amd64"
	}
	return arch
}

func compileArchive(g nativeGroup, kinds []string, types []json.RawMessage, target string, save func(string) error) error {
	goos, arch, ok := strings.Cut(target, "-")
	if !ok || goos == "" || arch == "" {
		return fmt.Errorf("invalid target %q", target)
	}
	// Named Go files must be inside this module to import internal/worker.
	dirRoot := "workers"
	cgo := "0"
	if g.library == "duckdb" {
		arch = duckDBArch(goos, arch)
		if goos != runtime.GOOS || (arch != runtime.GOARCH && goos != "windows") {
			return fmt.Errorf("build DuckDB natively on %s", target)
		}
		cgo = "1"
	}
	if _, err := os.Stat(filepath.Join("workers", g.library, "go.mod")); err == nil {
		dirRoot = filepath.Join("workers", g.library)
	}
	dir, err := os.MkdirTemp(dirRoot, ".build-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	binary, err := filepath.Abs(filepath.Join(dir, "grai-worker"))
	if err != nil {
		return err
	}
	if goos == "windows" {
		binary += ".exe"
	}
	var cmd *exec.Cmd
	if g.library == "sql" {
		flags := "-s -w -X main.enabledTypes=" + strings.Join(kinds, ",")
		args := []string{"build", "-trimpath", "-ldflags", flags, "-o", binary}
		if g.module != "sql" {
			args = append(args, "-tags", g.module)
		}
		cmd = exec.Command("go", append(args, ".")...)
		cmd.Dir = "workers/sql"
	} else {
		raw, err := json.Marshal(types)
		if err != nil {
			return err
		}
		entry := filepath.Join(dir, "main.go")
		code := fmt.Sprintf(`package main
import (
 "github.com/gaterook/grai/internal/worker"
 driver "github.com/gaterook/grai/workers/%s"
)
func main(){worker.Serve(%s,driver.Drivers())}
`, g.library, strconv.Quote(string(raw)))
		if err := os.WriteFile(entry, []byte(code), 0600); err != nil {
			return err
		}
		cmd = exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", binary, "main.go")
		cmd.Dir = dir
	}
	cmd.Env = append(os.Environ(), "CGO_ENABLED="+cgo, "GOOS="+goos, "GOARCH="+arch)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("build %s for %s: %w", g.module, target, err)
	}
	// With stdin closed, the worker checks its complete tool and capability
	// registrations and exits without starting a connection.
	if goos == runtime.GOOS && (arch == runtime.GOARCH || g.library == "duckdb") {
		if out, err := exec.Command(binary).CombinedOutput(); err != nil {
			return fmt.Errorf("validate %s registrations: %w: %s", g.module, err, out)
		}
	}
	return save(binary)
}
