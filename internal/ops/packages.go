package ops

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/gaterook/grai/internal/catalog"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/packages"
)

func (d *RuntimeDiscovery) managed() bool { return d != nil && len(d.index.Assets) > 0 }

// Build immutable descriptors before the first download. A separate distribution
// cannot override the selected worker by placing a JAR in the working directory.
func packagedRuntime(home string, index packages.Index) (*RuntimeDiscovery, error) {
	d := &RuntimeDiscovery{ByType: map[string]ModuleInfo{}, index: index}
	host, ok := index.Find("plugin-host")
	if !ok {
		return nil, fmt.Errorf("package index is missing the JVM host")
	}
	d.PluginHostJar = packages.ActivePath(home, host)
	for _, asset := range index.Assets {
		if asset.Platform != "" || asset.ID == "plugin-host" {
			continue
		}
		var manifest ModuleManifest
		if err := json.Unmarshal(asset.Manifest, &manifest); err != nil {
			return nil, err
		}
		if manifest.ID != asset.ID {
			return nil, fmt.Errorf("mismatched packaged module %q", asset.ID)
		}
		for _, info := range moduleDescriptors(manifest, packages.ActivePath(home, asset), asset.RawSHA256) {
			if _, dup := d.ByType[info.ConnectorType]; dup {
				return nil, fmt.Errorf("duplicate packaged type %s", info.ConnectorType)
			}
			d.ByType[info.ConnectorType] = info
		}
		if packages.Active(home, asset) {
			d.JarCount++
		}
	}
	return d, nil
}

type PackageStatus struct {
	State    string `json:"state"`
	Received int64  `json:"received"`
	Total    int64  `json:"total"`
}

func (e *Engine) ConnectorPackage(kind string) (PackageStatus, error) {
	if card, ok := catalog.FindCard(kind); ok {
		kind = card.Type
		if kind != "mcp-server" && !e.runtime.managed() {
			return PackageStatus{State: "local"}, nil
		}
	}
	if kind == "mcp-server" {
		return PackageStatus{State: "builtin"}, nil
	}
	mod, ok := e.runtime.ByType[kind]
	if !ok {
		return PackageStatus{}, fmt.Errorf("%w: unknown connector type", ErrInvalidInput)
	}
	if !e.runtime.managed() {
		return PackageStatus{State: "local"}, nil
	}
	a, ok := e.runtime.index.Find(mod.ModuleID)
	if !ok {
		return PackageStatus{}, fmt.Errorf("%w: no matching package", ErrNotFound)
	}
	received, total := packages.Progress(e.homeDir, a)
	state := "missing"
	switch {
	case packages.Active(e.homeDir, a):
		state = "active"
	case packages.Cached(e.homeDir, a):
		state = "cached"
	case received > 0:
		state = "downloading"
	}
	return PackageStatus{State: state, Received: received, Total: total}, nil
}

func (e *Engine) PrefetchConnector(ctx context.Context, kind string) error {
	if !e.runtime.managed() {
		return nil
	}
	if card, ok := catalog.FindCard(kind); ok {
		kind = card.Type
	}
	if strings.TrimSpace(kind) == "" {
		return fmt.Errorf("%w: connector type required", ErrInvalidInput)
	}
	return e.runtime.index.Prime(ctx, e.homeDir, kind, io.Discard)
}

// Automatic checks only touch workers that a person has already started.
func (e *Engine) inactivePackage(kind string) bool {
	if !e.runtime.managed() || kind == "mcp-server" {
		return false
	}
	m, ok := e.runtime.ByType[kind]
	if !ok {
		return true
	}
	for _, id := range e.hosts.RunningHostIDs() {
		if id == m.ModuleID {
			return false
		}
	}
	return true
}

func (e *Engine) configurePackagedHost(spec *gpp.HostSpec, mod ModuleInfo) error {
	if !e.runtime.managed() {
		return nil
	}
	idx := e.runtime.index
	asset, ok := idx.Find(mod.ModuleID)
	if !ok {
		return fmt.Errorf("unrecognized package %q", mod.ModuleID)
	}
	spec.Native = asset.Platform != ""
	if spec.Native {
		spec.TypeToolHashes = make(map[string]map[string]string)
		for id, info := range e.runtime.ByType {
			if info.ModuleID != mod.ModuleID {
				continue
			}
			tools := make(map[string]string)
			for _, td := range info.ToolDefs {
				h, err := gpp.DefinitionHash(td)
				if err != nil {
					return err
				}
				tools[td.Name] = h
			}
			spec.TypeToolHashes[id] = tools
		}
	}
	spec.Prepare = func(ctx context.Context) error {
		return idx.PrepareAsset(ctx, e.homeDir, asset, e.javaPath != "")
	}
	return nil
}
