// Package catalog embeds GRAI's full connector catalog:
//   - all 53 connector types (49 from GateRook delivery.json + 4 gaterook-plugins
//     modules: clickhouse, duckdb, h2, msaccess),
//   - all 71 compatible service cards (124 catalog cards total), and
//   - verified external MCP server profiles (verified_profiles.json).
package catalog

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
)

//go:embed verified_profiles.json
var verifiedProfilesJSON []byte

// ConnectorType describes one of the 53 built-in/module connector types.
type ConnectorType struct {
	Type        string `json:"type"`
	Module      string `json:"module"`
	Delivery    string `json:"delivery"` // "bundled" | "bridge" | "module"
	Kind        string `json:"kind"`     // "built-in" | "mcp-server" | "plugin"
	Name        string `json:"name"`
	Icon        string `json:"icon"`
	Group       string `json:"group"`
	Description string `json:"description"`
	Search      string `json:"search,omitempty"`
}

// CompatibleService describes one of the 71 protocol-compatible managed/variant services
// (e.g. Supabase -> postgres, Valkey -> redis, Amazon EKS -> kubernetes).
type CompatibleService struct {
	ID          string         `json:"id"`
	Type        string         `json:"type"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Group       string         `json:"group,omitempty"`
	Mark        string         `json:"mark,omitempty"`
	Search      string         `json:"search,omitempty"`
	Preset      map[string]any `json:"preset,omitempty"`
}

// Card is a unified picker card representing either a base ConnectorType or a CompatibleService.
type Card struct {
	Key            string         `json:"key"`     // "<type>" or "<type>:<variant>"
	Type           string         `json:"type"`    // base connector type
	Variant        string         `json:"variant,omitempty"`
	Module         string         `json:"module"`
	Delivery       string         `json:"delivery"`
	Kind           string         `json:"kind"`
	Name           string         `json:"name"`
	Icon           string         `json:"icon"`
	Mark           string         `json:"mark,omitempty"`
	IconURL        string         `json:"iconUrl,omitempty"`
	Group          string         `json:"group"`
	Description    string         `json:"description"`
	Search         string         `json:"search,omitempty"`
	CompatibleWith string         `json:"compatibleWith,omitempty"`
	Preset         map[string]any `json:"preset,omitempty"`
}

// VerifiedProfile describes a verified external MCP server profile from verified-profiles.json.
type VerifiedProfile struct {
	ID            string           `json:"id"`
	Name          string           `json:"name"`
	Publisher     string           `json:"publisher"`
	Category      string           `json:"category"`
	Description   string           `json:"description"`
	Documentation string           `json:"documentation,omitempty"`
	RegistryName  string           `json:"registryName,omitempty"`
	Checked       string           `json:"checked,omitempty"`
	URL           string           `json:"url,omitempty"`
	Command       []string         `json:"command,omitempty"`
	Headers       []ProfileHeader  `json:"headers,omitempty"`
	Placeholders  []ProfileParam   `json:"placeholders,omitempty"`
	Pins          []ProfilePin     `json:"pins,omitempty"`
	SignIn        string           `json:"signIn,omitempty"`
	Notes         []string         `json:"notes,omitempty"`
	Tools         []ProfileTool    `json:"tools,omitempty"`
	Match         ProfileMatchRule `json:"match"`
}

type ProfileHeader struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

type ProfileParam struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type ProfilePin struct {
	Parameter string `json:"parameter,omitempty"`
	Header    string `json:"header,omitempty"`
	SetTo     string `json:"setTo,omitempty"`
	Purpose   string `json:"purpose,omitempty"`
	Missing   string `json:"missing,omitempty"`
}

type ProfileTool struct {
	Tool   string `json:"tool"`
	Start  string `json:"start"`
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
}

type ProfileMatchRule struct {
	Hosts        []string `json:"hosts,omitempty"`
	HostSuffix   string   `json:"hostSuffix,omitempty"`
	Paths        []string `json:"paths,omitempty"`
	ExcludePaths []string `json:"excludePaths,omitempty"`
	NPM          string   `json:"npm,omitempty"`
	Bin          string   `json:"bin,omitempty"`
	Args         []string `json:"args,omitempty"`
}

type verifiedProfilesFile struct {
	Schema   int               `json:"schema"`
	Profiles []VerifiedProfile `json:"profiles"`
}

var (
	initOnce         sync.Once
	cachedCards      []Card
	cardsByKey       map[string]Card
	typesByID        map[string]ConnectorType
	profilesList     []VerifiedProfile
	profilesByID     map[string]VerifiedProfile
	initProfilesErr  error
)

func ensureInit() {
	initOnce.Do(func() {
		typesByID = make(map[string]ConnectorType, len(connectorTypes))
		for _, ct := range connectorTypes {
			typesByID[ct.Type] = ct
		}

		cachedCards = make([]Card, 0, len(connectorTypes)+len(compatibleServices))
		cardsByKey = make(map[string]Card, len(connectorTypes)+len(compatibleServices))

		for _, ct := range connectorTypes {
			c := Card{
				Key:         ct.Type,
				Type:        ct.Type,
				Module:      ct.Module,
				Delivery:    ct.Delivery,
				Kind:        ct.Kind,
				Name:        ct.Name,
				Icon:        ct.Icon,
				Group:       ct.Group,
				Description: ct.Description,
				Search:      ct.Search,
			}
			cachedCards = append(cachedCards, c)
			cardsByKey[c.Key] = c
		}

		for _, cs := range compatibleServices {
			base := typesByID[cs.Type]
			group := cs.Group
			if group == "" {
				group = base.Group
			}
			key := cs.Type + ":" + cs.ID
			c := Card{
				Key:            key,
				Type:           cs.Type,
				Variant:        cs.ID,
				Module:         base.Module,
				Delivery:       base.Delivery,
				Kind:           base.Kind,
				Name:           cs.Name,
				Icon:           base.Icon,
				Mark:           cs.Mark,
				Group:          group,
				Description:    cs.Description,
				Search:         cs.Search,
				CompatibleWith: base.Name,
				Preset:         cloneMap(cs.Preset),
			}
			cachedCards = append(cachedCards, c)
			cardsByKey[key] = c
		}

		var file verifiedProfilesFile
		if err := json.Unmarshal(verifiedProfilesJSON, &file); err != nil {
			initProfilesErr = fmt.Errorf("catalog: parse verified_profiles.json: %w", err)
			return
		}
		profilesList = file.Profiles
		profilesByID = make(map[string]VerifiedProfile, len(profilesList))
		for _, p := range profilesList {
			profilesByID[p.ID] = p
		}
	})
}

// ListConnectorTypes returns a copy of all 53 connector types.
func ListConnectorTypes() []ConnectorType {
	ensureInit()
	out := make([]ConnectorType, len(connectorTypes))
	copy(out, connectorTypes)
	return out
}

// FindConnectorType looks up one of the 53 base connector types by id.
func FindConnectorType(typeID string) (ConnectorType, bool) {
	ensureInit()
	ct, ok := typesByID[strings.ToLower(strings.TrimSpace(typeID))]
	return ct, ok
}

// ListCompatibleServices returns a copy of all 71 compatible service definitions.
func ListCompatibleServices() []CompatibleService {
	ensureInit()
	out := make([]CompatibleService, len(compatibleServices))
	for i, cs := range compatibleServices {
		cs.Preset = cloneMap(cs.Preset)
		out[i] = cs
	}
	return out
}

// ListAllCards returns all 124 catalog cards (53 base types + 71 compatible services).
func ListAllCards() []Card {
	ensureInit()
	out := make([]Card, len(cachedCards))
	for i, c := range cachedCards {
		c.Preset = cloneMap(c.Preset)
		out[i] = c
	}
	return out
}

// FindCard finds a card by exact key ("postgres" or "postgres:supabase") or by
// case-insensitive name/variant match.
func FindCard(query string) (Card, bool) {
	ensureInit()
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return Card{}, false
	}
	if c, ok := cardsByKey[q]; ok {
		c.Preset = cloneMap(c.Preset)
		return c, true
	}
	for _, c := range cachedCards {
		if strings.EqualFold(c.Name, q) || (c.Variant != "" && strings.EqualFold(c.Variant, q)) {
			c.Preset = cloneMap(c.Preset)
			return c, true
		}
	}
	return Card{}, false
}

// SearchCards filters all 124 cards by substring match across key, type, variant,
// name, group, description, compatibleWith, and search keywords.
func SearchCards(query string) []Card {
	ensureInit()
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return ListAllCards()
	}
	terms := strings.Fields(q)
	var out []Card
	for _, c := range cachedCards {
		haystack := strings.ToLower(strings.Join([]string{
			c.Key, c.Type, c.Variant, c.Name, c.Group, c.Description, c.Search, c.CompatibleWith,
		}, " "))
		matched := true
		for _, term := range terms {
			if !strings.Contains(haystack, term) {
				matched = false
				break
			}
		}
		if matched {
			c.Preset = cloneMap(c.Preset)
			out = append(out, c)
		}
	}
	return out
}

// ListVerifiedProfiles returns all embedded verified external MCP server profiles.
func ListVerifiedProfiles() []VerifiedProfile {
	ensureInit()
	if initProfilesErr != nil {
		panic(initProfilesErr)
	}
	out := make([]VerifiedProfile, len(profilesList))
	copy(out, profilesList)
	return out
}

// VerifiedProfile returns a verified external MCP server profile by id.
func LookupVerifiedProfile(id string) (VerifiedProfile, bool) {
	ensureInit()
	if initProfilesErr != nil {
		panic(initProfilesErr)
	}
	p, ok := profilesByID[strings.ToLower(strings.TrimSpace(id))]
	return p, ok
}

// MatchVerifiedProfileByHost finds a verified external MCP server profile matching a host.
func MatchVerifiedProfileByHost(host string) (VerifiedProfile, bool) {
	ensureInit()
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return VerifiedProfile{}, false
	}
	for _, p := range profilesList {
		for _, mh := range p.Match.Hosts {
			if strings.EqualFold(mh, h) {
				return p, true
			}
		}
		if p.Match.HostSuffix != "" && strings.HasSuffix(h, "."+strings.ToLower(p.Match.HostSuffix)) {
			return p, true
		}
	}
	return VerifiedProfile{}, false
}

func cloneMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}
