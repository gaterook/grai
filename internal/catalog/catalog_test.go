package catalog

import "testing"

func TestCatalogCountsAndIntegrity(t *testing.T) {
	types := ListConnectorTypes()
	if len(types) != 53 {
		t.Fatalf("connector types count = %d, want 53", len(types))
	}

	seenTypes := make(map[string]bool, len(types))
	for _, ct := range types {
		if seenTypes[ct.Type] {
			t.Fatalf("duplicate connector type %q", ct.Type)
		}
		seenTypes[ct.Type] = true
		if ct.Name == "" || ct.Group == "" || ct.Description == "" || ct.Module == "" {
			t.Fatalf("incomplete connector type metadata: %+v", ct)
		}
	}

	// Verify the 4 gaterook-plugins modules are present.
	for _, pluginType := range []string{"clickhouse", "duckdb", "h2", "msaccess"} {
		ct, ok := FindConnectorType(pluginType)
		if !ok {
			t.Fatalf("missing gaterook-plugins type %q", pluginType)
		}
		if ct.Delivery != "module" {
			t.Fatalf("expected module delivery for %q, got %q", pluginType, ct.Delivery)
		}
	}

	compat := ListCompatibleServices()
	if len(compat) != 71 {
		t.Fatalf("compatible services count = %d, want 71", len(compat))
	}
	for _, cs := range compat {
		if !seenTypes[cs.Type] {
			t.Fatalf("compatible service %q references unknown base type %q", cs.ID, cs.Type)
		}
	}

	cards := ListAllCards()
	if len(cards) != 124 {
		t.Fatalf("total cards count = %d, want 124", len(cards))
	}

	seenKeys := make(map[string]bool, len(cards))
	for _, c := range cards {
		if seenKeys[c.Key] {
			t.Fatalf("duplicate card key %q", c.Key)
		}
		seenKeys[c.Key] = true
	}
}

func TestFindAndSearchCards(t *testing.T) {
	c, ok := FindCard("postgres:supabase")
	if !ok || c.Name != "Supabase" || c.CompatibleWith != "PostgreSQL" {
		t.Fatalf("FindCard(postgres:supabase) = %+v, ok=%v", c, ok)
	}
	c2, ok := FindCard("clickhouse")
	if !ok || c2.Name != "ClickHouse" {
		t.Fatalf("FindCard(clickhouse) = %+v, ok=%v", c2, ok)
	}
	results := SearchCards("valkey")
	if len(results) < 2 { // Valkey + Memorystore for Redis and Valkey
		t.Fatalf("SearchCards(valkey) returned %d cards, expected >= 2", len(results))
	}
}

func TestVerifiedProfiles(t *testing.T) {
	profiles := ListVerifiedProfiles()
	if len(profiles) != 9 {
		t.Fatalf("verified profiles count = %d, want 9", len(profiles))
	}
	p, ok := LookupVerifiedProfile("supabase")
	if !ok || p.Publisher != "Supabase" || len(p.Pins) == 0 {
		t.Fatalf("LookupVerifiedProfile(supabase) = %+v, ok=%v", p, ok)
	}
	byHost, ok := MatchVerifiedProfileByHost("apps.mcp.digitalocean.com")
	if !ok || byHost.ID != "digitalocean" {
		t.Fatalf("MatchVerifiedProfileByHost(apps.mcp.digitalocean.com) = %+v, ok=%v", byHost, ok)
	}
}
