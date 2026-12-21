package packages

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"sync"
)

func (idx Index) Driver(kind string) (Asset, bool) {
	for _, a := range idx.Assets {
		if len(a.Manifest) == 0 || !currentPlatform(a) {
			continue
		}
		var m struct {
			Type  string
			Types []struct{ ID string }
		}
		if json.Unmarshal(a.Manifest, &m) != nil {
			continue
		}
		if kind != "" && m.Type == kind {
			return a, true
		}
		for _, t := range m.Types {
			if t.ID == kind {
				return a, true
			}
		}
	}
	return Asset{}, false
}

// Prime downloads the selected archives only. A foreground call can request
// an asset immediately even when a background process is still in its queue.
func (idx Index) Prime(ctx context.Context, home, kind string, log io.Writer) error {
	s := LoadSources(home, idx.Version)
	var assets []Asset
	java := false
	switch kind {
	case "mcp-server":
		return nil
	case "":
		for _, a := range idx.Assets {
			assets = append(assets, a)
			if a.ID == "plugin-host" {
				java = true
			}
		}
	default:
		a, ok := idx.Driver(kind)
		if !ok {
			return fmt.Errorf("no packaged driver for %q", kind)
		}
		assets = append(assets, a)
		if a.Platform == "" {
			host, ok := idx.Find("plugin-host")
			if !ok {
				return errors.New("missing JVM host in release index")
			}
			assets = append(assets, host)
			java = true
		}
	}
	// A full offline cache must also work on Windows machines whose
	// current Java can run H2 and Access but cannot load DuckDB.
	javaModule := kind
	if kind == "" {
		if _, ok := idx.Find("duckdb"); ok {
			javaModule = "duckdb"
		}
	}
	var mu sync.Mutex
	var failures []error
	record := func(id string, err error) {
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", id, err))
			fmt.Fprintf(log, "%s failed: %v\n", id, err)
		} else {
			fmt.Fprintf(log, "%s cached or already available\n", id)
		}
	}
	jobs := make(chan Asset, len(assets)+1)
	if java {
		jobs <- Asset{ID: "java-25"}
	}
	for _, a := range assets {
		jobs <- a
	}
	close(jobs)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for a := range jobs {
				if ctx.Err() != nil {
					return
				}
				if a.ID == "java-25" {
					record(a.ID, provisionJava(ctx, home, s.JavaBase, javaModule, "", false))
					continue
				}
				record(a.ID, s.prefetch(ctx, home, a))
			}
		})
	}
	wg.Wait()
	return errors.Join(append(failures, ctx.Err())...)
}

func (idx Index) Prepare(ctx context.Context, home, kind string) error {
	if kind == "mcp-server" {
		return nil
	}
	a, ok := idx.Driver(strings.ToLower(kind))
	if !ok {
		return fmt.Errorf("unknown packaged connector %q", kind)
	}
	return idx.PrepareAsset(ctx, home, a, "")
}

func (idx Index) PrepareAsset(ctx context.Context, home string, a Asset, explicitJava string) error {
	s := LoadSources(home, idx.Version)
	if _, err := s.activate(ctx, home, a); err != nil {
		return fmt.Errorf("%s: %w", a.ID, err)
	}
	if a.Platform != "" {
		return nil
	}
	host, ok := idx.Find("plugin-host")
	if !ok {
		return errors.New("no JVM host in package index")
	}
	if _, err := s.activate(ctx, home, host); err != nil {
		return fmt.Errorf("plugin-host: %w", err)
	}
	if explicitJava != "" && !(runtime.GOOS == "windows" && a.ID == "duckdb") {
		return nil
	}
	return provisionJava(ctx, home, s.JavaBase, a.ID, explicitJava, true)
}
