package ops

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/packages"
)

// ModuleManifest mirrors mcp-gateway-plugin.json embedded inside each JVM connector module JAR.
type ModuleManifest struct {
	ManifestVersion int                      `json:"manifestVersion"`
	ID              string                   `json:"id"`
	Version         string                   `json:"version"`
	Name            string                   `json:"name"`
	Description     string                   `json:"description"`
	Provider        string                   `json:"provider"`
	ModuleClass     string                   `json:"moduleClass,omitempty"`
	Resources       ModuleResources          `json:"resources,omitempty"`
	Types           []ModuleTypeManifest     `json:"types,omitempty"`
	Type            string                   `json:"type,omitempty"`
	ConfigSchema    map[string]any           `json:"configSchema,omitempty"`
	PolicySchema    map[string]any           `json:"policySchema,omitempty"`
	Tools           []gpp.ToolDefinition     `json:"tools,omitempty"`
	Capabilities    []string                 `json:"capabilities,omitempty"`
}

// ModuleResources captures JVM sizing hints declared in a module manifest.
type ModuleResources struct {
	MaxHeapMB      int `json:"maxHeapMb"`
	MaxMetaspaceMB int `json:"maxMetaspaceMb"`
	MaxInFlight    int `json:"maxInFlight"`
}

// ModuleTypeManifest describes one connector type inside a multi-type module JAR.
type ModuleTypeManifest struct {
	ID           string               `json:"id"`
	Name         string               `json:"name"`
	Description  string               `json:"description"`
	Group        string               `json:"group,omitempty"`
	Icon         string               `json:"icon,omitempty"`
	Capabilities []string             `json:"capabilities,omitempty"`
	ConfigSchema map[string]any       `json:"configSchema,omitempty"`
	PolicySchema map[string]any       `json:"policySchema,omitempty"`
	Tools        []gpp.ToolDefinition `json:"tools,omitempty"`
}

// ModuleInfo indexes one discovered connector type and its backing JVM module JAR.
type ModuleInfo struct {
	ModuleID        string               `json:"moduleId"`
	Version         string               `json:"version"`
	Generation      string               `json:"generation"`
	ConnectorType   string               `json:"connectorType"`
	Name            string               `json:"name"`
	Description     string               `json:"description"`
	Group           string               `json:"group,omitempty"`
	JARPath         string               `json:"jarPath"`
	SHA256          string               `json:"sha256"`
	Capabilities    []string             `json:"capabilities,omitempty"`
	ConfigSchema    map[string]any       `json:"configSchema,omitempty"`
	PolicySchema    map[string]any       `json:"policySchema,omitempty"`
	SecretPointers  []string             `json:"secretPointers,omitempty"`
	ToolDefs        []gpp.ToolDefinition `json:"tools,omitempty"`
	Resources       ModuleResources      `json:"resources,omitempty"`
	Manifest        *ModuleManifest      `json:"-"`
}

// HostSpec builds the gpp.HostSpec to start/load this module's JAR.
func (m ModuleInfo) HostSpec(graiHome string) gpp.HostSpec {
	return gpp.HostSpec{
		ID:             m.ModuleID,
		Version:        m.Version,
		JarPath:        m.JARPath,
		SHA256:         m.SHA256,
		DataDir:        filepath.Join(graiHome, "plugin-data", m.ModuleID),
		MaxHeapMB:      m.Resources.MaxHeapMB,
		MaxMetaspaceMB: m.Resources.MaxMetaspaceMB,
		MaxInFlight:    m.Resources.MaxInFlight,
		SandboxMode:    gpp.SandboxTrustedFirstParty,
	}
}

// RuntimeDiscovery holds located JVM plugin-host.jar and indexed connector modules.
type RuntimeDiscovery struct {
	index         packages.Index
	PluginHostJar string
	ModuleDirs    []string
	ByType        map[string]ModuleInfo
	JarCount      int
	Warnings      []string
}

// DiscoverRuntime locates plugin-host.jar and connector module JARs across:
//  1. GRAI_RUNTIME_DIR env var
//  2. <graiHome>/runtime/
//  3. Next to current executable (<exeDir>/runtime/, <exeDir>/../runtime/)
//  4. Dev repo tree (<cwd>/jvm/plugin-host/target/plugin-host.jar & <cwd>/jvm/modules/*/target/*.jar, walking up parents)
func DiscoverRuntime(graiHome, explicitRuntimeDir string) *RuntimeDiscovery {
	d := &RuntimeDiscovery{
		ByType: make(map[string]ModuleInfo),
	}

	var hostCandidates []string
	var jarPaths []string
	seenDirs := make(map[string]struct{})
	seenJars := make(map[string]struct{})

	addRuntimeDir := func(dir string) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			return
		}
		abs, err := filepath.Abs(dir)
		if err != nil {
			return
		}
		if _, dup := seenDirs[abs]; dup {
			return
		}
		seenDirs[abs] = struct{}{}

		hostCandidates = append(hostCandidates, filepath.Join(abs, "plugin-host.jar"))
		for _, modDir := range []string{filepath.Join(abs, "modules"), abs} {
			entries, err := os.ReadDir(modDir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				name := e.Name()
				if !strings.HasSuffix(strings.ToLower(name), ".jar") {
					continue
				}
				if strings.HasPrefix(name, "original-") || name == "plugin-host.jar" {
					continue
				}
				full := filepath.Join(modDir, name)
				if _, dup := seenJars[full]; !dup {
					seenJars[full] = struct{}{}
					jarPaths = append(jarPaths, full)
				}
			}
		}
	}

	if explicitRuntimeDir != "" {
		addRuntimeDir(explicitRuntimeDir)
	}
	if envDir := strings.TrimSpace(os.Getenv("GRAI_RUNTIME_DIR")); envDir != "" {
		addRuntimeDir(envDir)
	}
	if graiHome != "" {
		addRuntimeDir(filepath.Join(graiHome, "runtime"))
	}
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		addRuntimeDir(filepath.Join(exeDir, "runtime"))
		addRuntimeDir(filepath.Join(exeDir, "..", "runtime"))
		addRuntimeDir(filepath.Join(exeDir, "..", "..", "runtime"))
	}

	// Dev repo tree discovery (walk up from cwd looking for jvm/plugin-host/target/plugin-host.jar).
	if cwd, err := os.Getwd(); err == nil {
		cur := cwd
		for depth := 0; depth < 8; depth++ {
			devHost := filepath.Join(cur, "jvm", "plugin-host", "target", "plugin-host.jar")
			if fi, err := os.Stat(devHost); err == nil && !fi.IsDir() {
				hostCandidates = append(hostCandidates, devHost)
				d.ModuleDirs = append(d.ModuleDirs, filepath.Join(cur, "jvm", "modules"))
				modGlob, _ := filepath.Glob(filepath.Join(cur, "jvm", "modules", "*", "target", "*.jar"))
				sort.Strings(modGlob)
				for _, p := range modGlob {
					base := filepath.Base(p)
					if strings.HasPrefix(base, "original-") {
						continue
					}
					if _, dup := seenJars[p]; !dup {
						seenJars[p] = struct{}{}
						jarPaths = append(jarPaths, p)
					}
				}
				break
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}

	for _, c := range hostCandidates {
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
			d.PluginHostJar = c
			break
		}
	}

	// ReadDir and Glob are sorted within each source. A global sort would
	// let an unrelated checkout take priority over an explicit runtime.
	for _, jar := range jarPaths {
		infos, err := inspectModuleJar(jar)
		if err != nil {
			d.Warnings = append(d.Warnings, fmt.Sprintf("skip jar %s: %v", filepath.Base(jar), err))
			continue
		}
		if len(infos) == 0 {
			continue
		}
		d.JarCount++
		for _, info := range infos {
			// Earlier discovery priority wins if duplicate connector type is found across locations.
			if _, exists := d.ByType[info.ConnectorType]; !exists {
				d.ByType[info.ConnectorType] = info
			}
		}
	}
	return d
}

func inspectModuleJar(jarPath string) ([]ModuleInfo, error) {
	zr, err := zip.OpenReader(jarPath)
	if err != nil {
		return nil, err
	}
	defer zr.Close()

	var manifestBytes []byte
	for _, f := range zr.File {
		if f.Name == "mcp-gateway-plugin.json" {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			manifestBytes, err = io.ReadAll(io.LimitReader(rc, 4*1024*1024))
			_ = rc.Close()
			if err != nil {
				return nil, err
			}
			break
		}
	}
	if len(manifestBytes) == 0 {
		return nil, nil
	}

	var manifest ModuleManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return nil, fmt.Errorf("parse mcp-gateway-plugin.json: %w", err)
	}
	sha, err := fileSHA256Hex(jarPath)
	if err != nil {
		return nil, err
	}

	return moduleDescriptors(manifest, jarPath, sha), nil
}

func moduleDescriptors(manifest ModuleManifest, jarPath, sha string) []ModuleInfo {
	gen := manifest.ID
	if manifest.Version != "" {
		gen = manifest.ID + "@" + manifest.Version
	}

	var out []ModuleInfo
	if len(manifest.Types) > 0 {
		for _, t := range manifest.Types {
			tid := strings.ToLower(strings.TrimSpace(t.ID))
			if tid == "" {
				continue
			}
			out = append(out, ModuleInfo{
				ModuleID:       manifest.ID,
				Version:        manifest.Version,
				Generation:     gen,
				ConnectorType:  tid,
				Name:           t.Name,
				Description:    t.Description,
				Group:          t.Group,
				JARPath:        jarPath,
				SHA256:         sha,
				Capabilities:   append([]string(nil), t.Capabilities...),
				ConfigSchema:   t.ConfigSchema,
				PolicySchema:   t.PolicySchema,
				SecretPointers: ExtractSecretPointers(t.ConfigSchema),
				ToolDefs:       append([]gpp.ToolDefinition(nil), t.Tools...),
				Resources:      manifest.Resources,
				Manifest:       &manifest,
			})
		}
	} else if strings.TrimSpace(manifest.Type) != "" {
		tid := strings.ToLower(strings.TrimSpace(manifest.Type))
		out = append(out, ModuleInfo{
			ModuleID:       manifest.ID,
			Version:        manifest.Version,
			Generation:     gen,
			ConnectorType:  tid,
			Name:           manifest.Name,
			Description:    manifest.Description,
			JARPath:        jarPath,
			SHA256:         sha,
			Capabilities:   append([]string(nil), manifest.Capabilities...),
			ConfigSchema:   manifest.ConfigSchema,
			PolicySchema:   manifest.PolicySchema,
			SecretPointers: ExtractSecretPointers(manifest.ConfigSchema),
			ToolDefs:       append([]gpp.ToolDefinition(nil), manifest.Tools...),
			Resources:      manifest.Resources,
			Manifest:       &manifest,
		})
	}
	return out
}

func fileSHA256Hex(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ExtractSecretPointers walks a connector JSON Schema (including local $ref, items,
// and allOf/oneOf/anyOf/then/else branches) and returns sorted unique RFC 6901 JSON
// pointers for leaf fields marked as secret/password/writeOnly.
func ExtractSecretPointers(schema map[string]any) []string {
	if len(schema) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	visitedRefs := make(map[string]bool)

	var walk func(node map[string]any, prefix string, depth int)
	walk = func(node map[string]any, prefix string, depth int) {
		if node == nil || depth > 24 {
			return
		}
		if ref, ok := node["$ref"].(string); ok && strings.HasPrefix(ref, "#/") && !visitedRefs[ref] {
			if target := resolveLocalSchemaRef(schema, ref); target != nil {
				visitedRefs[ref] = true
				walk(target, prefix, depth+1)
				delete(visitedRefs, ref)
			}
		}
		if props, ok := node["properties"].(map[string]any); ok {
			for k, raw := range props {
				prop, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				ptr := prefix + "/" + escapeJSONPointer(k)
				if isSchemaPropSecret(prop) {
					seen[ptr] = struct{}{}
				}
				walk(prop, ptr, depth+1)
			}
		}
		if items, ok := node["items"].(map[string]any); ok {
			itemPtr := prefix + "/*"
			if isSchemaPropSecret(items) {
				seen[itemPtr] = struct{}{}
			}
			walk(items, itemPtr, depth+1)
		}
		for _, comb := range []string{"allOf", "anyOf", "oneOf"} {
			if list, ok := node[comb].([]any); ok {
				for _, item := range list {
					if m, ok := item.(map[string]any); ok {
						walk(m, prefix, depth+1)
						if thenNode, ok := m["then"].(map[string]any); ok {
							walk(thenNode, prefix, depth+1)
						}
						if elseNode, ok := m["else"].(map[string]any); ok {
							walk(elseNode, prefix, depth+1)
						}
					}
				}
			}
		}
	}
	walk(schema, "", 0)
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func resolveLocalSchemaRef(root map[string]any, ref string) map[string]any {
	if !strings.HasPrefix(ref, "#/") || root == nil {
		return nil
	}
	var cur any = root
	for _, rawPart := range strings.Split(ref[2:], "/") {
		part := strings.ReplaceAll(strings.ReplaceAll(rawPart, "~1", "/"), "~0", "~")
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		next, exists := m[part]
		if !exists {
			return nil
		}
		cur = next
	}
	res, _ := cur.(map[string]any)
	return res
}

func isSchemaPropSecret(prop map[string]any) bool {
	if len(prop) == 0 {
		return false
	}
	// Never treat container object schemas (e.g. {"type":"object","x-gateway-secret":"login","properties":{...}})
	// as a single leaf secret pointer; descend into their children instead.
	if gs, ok := prop["x-gateway-secret"].(string); ok && strings.EqualFold(gs, "login") {
		return false
	}
	if t, ok := prop["type"].(string); ok && strings.EqualFold(t, "object") {
		if _, hasProps := prop["properties"].(map[string]any); hasProps {
			return false
		}
		if _, hasRef := prop["$ref"].(string); hasRef {
			return false
		}
		if _, hasAllOf := prop["allOf"]; hasAllOf {
			return false
		}
	}
	if b, ok := prop["writeOnly"].(bool); ok && b {
		return true
	}
	if b, ok := prop["x-secret"].(bool); ok && b {
		return true
	}
	if v, ok := prop["x-gateway-secret"]; ok && v != nil && v != false {
		return true
	}
	if v, ok := prop["x-gateway-credential"]; ok && v != nil && v != false {
		return true
	}
	if f, ok := prop["format"].(string); ok && strings.EqualFold(f, "password") {
		return true
	}
	return false
}

func escapeJSONPointer(seg string) string {
	seg = strings.ReplaceAll(seg, "~", "~0")
	seg = strings.ReplaceAll(seg, "/", "~1")
	return seg
}

// MCPServerConfigSchema returns the JSON Schema for the native Go "mcp-server" connector.
func MCPServerConfigSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"connection": map[string]any{
				"type":     "object",
				"title":    "MCP Server",
				"required": []any{"transport"},
				"properties": map[string]any{
					"transport": map[string]any{
						"type":    "string",
						"title":   "Transport",
						"enum":    []any{"stdio", "streamable-http"},
						"default": "streamable-http",
					},
					"url": map[string]any{
						"type":        "string",
						"title":       "Server URL",
						"description": "Streamable HTTP MCP endpoint URL (https://...)",
					},
					"command": map[string]any{
						"type":        "string",
						"title":       "Command (stdio)",
						"description": "Local executable to spawn for stdio transport",
					},
					"args": map[string]any{
						"type":  "array",
						"title": "Arguments",
						"items": map[string]any{"type": "string"},
					},
					"toolPrefix": map[string]any{
						"type":        "string",
						"title":       "Tool prefix",
						"description": "Optional prefix for exposed tools (e.g. github_)",
					},
					"profileId": map[string]any{
						"type":  "string",
						"title": "Verified profile ID",
					},
				},
			},
			"auth": map[string]any{
				"type":  "object",
				"title": "Authentication",
				"properties": map[string]any{
					"token": map[string]any{
						"type":     "string",
						"title":    "Bearer token / API key",
						"format":   "password",
						"x-secret": true,
					},
					"authHeader": map[string]any{
						"type":     "string",
						"title":    "Custom Authorization header value",
						"format":   "password",
						"x-secret": true,
					},
				},
			},
		},
	}
}
