package ops

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/gaterook/grai/internal/catalog"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/store"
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
		if asset.ID == "plugin-host" {
			continue
		}
		if packages.ActivePath(home, asset) == "" {
			return nil, fmt.Errorf("invalid package for this platform: %s", asset.ID)
		}
		var manifest ModuleManifest
		if err := json.Unmarshal(asset.Manifest, &manifest); err != nil {
			return nil, err
		}
		if manifest.ID != asset.ID {
			return nil, fmt.Errorf("mismatched packaged module %q", asset.ID)
		}
		for _, info := range moduleDescriptors(manifest, packages.ActivePath(home, asset), asset.RawSHA256) {
			if slices.Contains(asset.ExcludedTypes, info.ConnectorType) {
				continue
			}
			if _, dup := d.ByType[info.ConnectorType]; dup {
				return nil, fmt.Errorf("duplicate packaged type %s", info.ConnectorType)
			}
			d.ByType[info.ConnectorType] = info
		}
		if asset.Platform == "" && packages.Active(home, asset) {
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
	spec.Prepare = func(ctx context.Context, startup *gpp.HostSpec) error {
		startup.TypeToolHashes = make(map[string]map[string]string)
		expected := e.runtime.ByType
		if len(asset.ExcludedTypes) > 0 {
			// Verify every definition served by this JAR, including the types
			// routed elsewhere. No unverified declarations can disappear at load.
			expected = map[string]ModuleInfo{}
			for _, info := range moduleDescriptors(*mod.Manifest, mod.JARPath, mod.SHA256) {
				expected[info.ConnectorType] = info
			}
		}
		for id, info := range expected {
			if info.ModuleID != mod.ModuleID {
				continue
			}
			tools := make(map[string]string)
			for _, td := range info.ToolDefs {
				h, err := gpp.PublishedDefinitionHash(td)
				if err != nil {
					return err
				}
				if _, dup := tools[td.Name]; dup || td.Name == "" {
					return fmt.Errorf("invalid or duplicate tool %q in %s", td.Name, id)
				}
				tools[td.Name] = h
			}
			startup.TypeToolHashes[id] = tools
		}
		return idx.PrepareAsset(ctx, e.homeDir, asset, e.javaPath != "")
	}
	return nil
}

// A first use can wait for a download. Compare authenticated rows again before
// allowing the worker to see a call or obtain a short-lived secret permit.
func (e *Engine) recheckPackageAccess(ctx context.Context, grant store.ClientGrant, ep store.Endpoint, conn store.Connection, pair store.ToolPair) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	g, err := e.store.GetClientGrant(ctx, grant.ID)
	if err != nil || g.EndpointID != ep.ID || g.ClientName != grant.ClientName || g.Status != "active" || g.RevokedAt != nil {
		return fmt.Errorf("%w: client access changed during connector startup", ErrAccessDenied)
	}
	current, err := e.store.GetEndpoint(ctx, ep.ID)
	if err != nil || current.RowMAC != ep.RowMAC || !store.VerifyEndpoint(e.vault, current) {
		return fmt.Errorf("%w: endpoint changed during connector startup", ErrAccessDenied)
	}
	c, err := e.store.GetConnection(ctx, conn.ID)
	if err != nil || c.RowMAC != conn.RowMAC || !store.VerifyConnection(e.vault, c) {
		return fmt.Errorf("%w: connection changed during connector startup", ErrAccessDenied)
	}
	p, err := e.store.GetToolPair(ctx, ep.ID, conn.ID, pair.ToolName)
	if err != nil || p.RowMAC != pair.RowMAC || !store.VerifyToolPair(e.vault, p) {
		return fmt.Errorf("%w: tool access changed during connector startup", ErrAccessDenied)
	}
	return ctx.Err()
}

// noChange stops a prepared call before creating an approval or dispatching it.
type noChange string

func (n noChange) Error() string { return string(n) }

func (e *Engine) nativeModule(mod *ModuleInfo) bool {
	if mod == nil || !e.runtime.managed() {
		return false
	}
	a, ok := e.runtime.index.Find(mod.ModuleID)
	return ok && a.Platform != ""
}

// The core includes PreparedState in the approval digest. Bind the selected
// worker and the preview payload so an update cannot change either at dispatch.
type nativeAction struct {
	Generation string          `json:"graiNativeGeneration"`
	SHA256     string          `json:"sha256"`
	State      json.RawMessage `json:"state,omitempty"`
	Payload    json.RawMessage `json:"payload,omitempty"`
}

func bindNativeAction(mod ModuleInfo, state, payload json.RawMessage) (json.RawMessage, error) {
	return json.Marshal(nativeAction{mod.Generation, mod.SHA256, state, payload})
}
func unpackNativeAction(mod *ModuleInfo, native bool, data json.RawMessage) (json.RawMessage, json.RawMessage, error) {
	var envelope nativeAction
	bound := json.Unmarshal(data, &envelope) == nil && envelope.Generation != ""
	if !bound && !native {
		return data, nil, nil
	}
	if !native || !bound || mod == nil || mod.Generation != envelope.Generation || mod.SHA256 != envelope.SHA256 {
		return nil, nil, fmt.Errorf("%w: connector changed after approval", ErrAccessDenied)
	}
	return envelope.State, envelope.Payload, nil
}
