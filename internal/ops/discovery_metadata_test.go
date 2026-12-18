package ops

import (
	"encoding/json"
	"errors"
	"github.com/gaterook/grai/internal/store"
	"strings"
	"testing"
)

func TestDiscoveryMetadata(t *testing.T) {
	e := newTestEngine(t)
	ctx := t.Context()
	c := store.Connection{ID: "cn_probe", Name: "probe", Type: "kubernetes", Env: "dev", Enabled: true, MetadataJSON: json.RawMessage(`{"health":{"state":"unknown"}}`)}
	if err := e.store.CreateConnection(ctx, &c); err != nil {
		t.Fatal(err)
	}
	update := json.RawMessage(`{"token":"ignored","serverVersion":"v1.33","discovery":{"resources":[{"g":"demo.test","v":"v1","k":"Example","p":"examples","n":true,"sn":["eg"],"credential":"ignored"}]}}`)
	metadata := discoveryMetadata(c, update)
	if metadata == nil || strings.Contains(string(metadata), "ignored") || !strings.Contains(string(metadata), "health") {
		t.Fatalf("%s", metadata)
	}
	if err := e.store.UpdateDiscovery(ctx, c, metadata); err != nil {
		t.Fatal(err)
	}
	current, err := e.store.GetConnection(ctx, c.ID)
	if err != nil || !store.VerifyConnection(e.vault, current) || current.ConfigVersion != c.ConfigVersion+1 {
		t.Fatal("invalid signed connection", err)
	}
	if discoveryMetadata(current, update) != nil {
		t.Fatal("unchanged probe should not invalidate approvals")
	}
	_, cfg, _, err := e.buildPairView(ctx, store.Endpoint{}, current, store.ToolPair{})
	if err != nil || !strings.Contains(string(cfg.Metadata), "demo.test") {
		t.Fatalf("discovery not forwarded %v", err)
	}
	if err := e.store.UpdateDiscovery(ctx, c, json.RawMessage(`{"serverVersion":"v1.22"}`)); !errors.Is(err, store.ErrConflict) {
		t.Fatal("accepted stale discovery", err)
	}
	current.ConfigJSON = json.RawMessage(`{"server":"different"}`)
	if err := e.store.UpdateDiscovery(ctx, current, metadata); !errors.Is(err, store.ErrConflict) {
		t.Fatal("accepted invalid MAC", err)
	}
}
func TestDiscoveryFieldIsolation(t *testing.T) {
	for kind, key := range map[string]string{"gcp": "projects", "azure": "tenant", "azure-monitor": "tenant", "aws": "account", "cloudflare": "zones", "postgres": "builtinFunctions", "ssh": "user"} {
		c := store.Connection{Type: kind, MetadataJSON: json.RawMessage(`{}`)}
		update := json.RawMessage(`{"user":"example","projects":{"test":"123"},"tenant":"tenant","account":"123456789012","zones":[{"name":"example.test","id":"zone","password":"secret"}],"builtinFunctions":["abs"],"auth":"secret"}`)
		var kept map[string]any
		if err := json.Unmarshal(discoveryMetadata(c, update), &kept); err != nil || len(kept) != 1 || kept[key] == nil {
			t.Fatalf("%s: %v %v", kind, kept, err)
		}
		b, _ := json.Marshal(kept)
		if strings.Contains(string(b), "secret") {
			t.Fatal(kind)
		}
	}
}
