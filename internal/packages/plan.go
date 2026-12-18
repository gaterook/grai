package packages

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
)

func (idx Index) Driver(kind string) (Asset, bool) {
	for _, a := range idx.Assets {
		if len(a.Manifest) == 0 || !currentPlatform(a) || slices.Contains(a.ExcludedTypes, kind) {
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
					record(a.ID, PrefetchJava(ctx, home, s.JavaBase))
					continue
				}
				record(a.ID, Prefetch(ctx, home, s.BaseURL, a))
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
	return idx.PrepareAsset(ctx, home, a, false)
}

func (idx Index) PrepareAsset(ctx context.Context, home string, a Asset, haveJava bool) error {
	s := LoadSources(home, idx.Version)
	if _, err := Activate(ctx, home, s.BaseURL, a); err != nil {
		return fmt.Errorf("%s: %w", a.ID, err)
	}
	if a.Platform != "" {
		return nil
	}
	host, ok := idx.Find("plugin-host")
	if !ok {
		return errors.New("no JVM host in package index")
	}
	if _, err := Activate(ctx, home, s.BaseURL, host); err != nil {
		return fmt.Errorf("plugin-host: %w", err)
	}
	if haveJava {
		return nil
	}
	return EnsureJava(ctx, home, s.JavaBase)
}
