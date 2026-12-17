package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/store"
)

func discoverySession(t *testing.T) *Session {
	t.Helper()
	eng, err := ops.Open(ops.Config{HomeDir: t.TempDir(), DisableSandbox: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close(context.Background()) })
	return &Session{engine: eng, clientName: "catalog-test", endpointSlug: "default"}
}

func discoveryConnection(t *testing.T, s *Session, name string, defs []gpp.ToolDefinition) {
	t.Helper()
	conn := store.Connection{ID: "id-" + name, Name: name, Type: "fixture", Env: "dev", Enabled: true}
	if err := s.engine.Store().CreateConnection(t.Context(), &conn); err != nil {
		t.Fatal(err)
	}
	s.engine.Runtime().ByType["fixture"] = ops.ModuleInfo{ToolDefs: defs}
	for _, d := range defs {
		p := store.ToolPair{EndpointID: store.DefaultEndpointID, ConnectionID: conn.ID, ToolName: d.Name, Mode: "READ_ONLY"}
		if err := s.engine.Store().UpsertToolPair(t.Context(), &p); err != nil {
			t.Fatal(err)
		}
	}
}

func discoveryRPC(t *testing.T, s *Session, name string, params any) map[string]any {
	t.Helper()
	method := "tools/call"
	if name == "tools/list" {
		method = name
	} else {
		params = map[string]any{"name": name, "arguments": params}
	}
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	res, rpcErr := s.handleRequest(t.Context(), method, raw)
	if rpcErr != nil {
		t.Fatal(rpcErr)
	}
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if err := json.Unmarshal(b, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func discoveryListing(t *testing.T, s *Session) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	for _, item := range discoveryRPC(t, s, "tools/list", nil)["tools"].([]any) {
		def := item.(map[string]any)
		name := def["name"].(string)
		if out[name] != nil {
			t.Fatalf("duplicate tool %q", name)
		}
		out[name] = def
	}
	return out
}

func fixtureDefinitions(n int) []gpp.ToolDefinition {
	defs := make([]gpp.ToolDefinition, n)
	for i := range defs {
		defs[i] = gpp.ToolDefinition{Name: fmt.Sprintf("read_%02d", i), Title: "Search logs", Nature: gpp.NatureRead, Description: "Read log entries",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"connection":{"type":"string"},"traceId":{"type":"string"}},"required":["connection"]}`)}
	}
	return defs
}

func TestDiscoveryToolCountAndChanges(t *testing.T) {
	s := discoverySession(t)
	defs := fixtureDefinitions(41)
	discoveryConnection(t, s, "logs", defs)
	discoveryConnection(t, s, "mirror", defs)
	list := discoveryListing(t, s)
	if list["read_00"] != nil || list["find_tools"] == nil || !strings.Contains(list["find_tools"]["description"].(string), "41 on logs") {
		t.Fatal("expected compact list with hidden tool counts")
	}
	for _, name := range []string{"logs", "mirror"} {
		if _, err := s.engine.TightenToolMode(t.Context(), "default", name, "read_40", "OFF", "test", "hide tool"); err != nil {
			t.Fatal(err)
		}
	}
	list = discoveryListing(t, s)
	if list["read_00"] == nil || list["read_39"] == nil || list["read_40"] != nil {
		t.Fatal("expected all 40 unique enabled tools")
	}
	if _, err := s.engine.DisableConnection(t.Context(), "logs", "test", "disable"); err != nil {
		t.Fatal(err)
	}
	list = discoveryListing(t, s)
	raw, _ := json.Marshal(list["read_00"])
	if strings.Contains(string(raw), "logs (") || !strings.Contains(string(raw), "mirror") {
		t.Fatalf("wrong connections: %s", raw)
	}
}

func TestDiscoveryBoundedSearchAndExactLookup(t *testing.T) {
	s := discoverySession(t)
	defs := fixtureDefinitions(12)
	for i := range defs {
		defs[i].Description = strings.Repeat("é", 5000) + " distinctive-tail"
	}
	discoveryConnection(t, s, "events", defs)
	if discoveryListing(t, s)["read_00"] != nil {
		t.Fatal("large UTF-8 catalog leaked through tools/list")
	}
	res := discoveryRPC(t, s, "find_tools", map[string]any{"connection": "events"})
	sc := res["structuredContent"].(map[string]any)
	if sc["count"] != float64(8) || sc["total"] != float64(12) || sc["nextOffset"] != float64(8) {
		t.Fatalf("count %v, total %v, next %v", sc["count"], sc["total"], sc["nextOffset"])
	}
	for i, row := range sc["tools"].([]any) {
		hit := row.(map[string]any)
		if (hit["inputSchema"] != nil) != (i < 3) || utf8.RuneCountInString(hit["description"].(string)) > 600 || hit["listed"] != false {
			t.Fatalf("bad preview at %d", i)
		}
	}
	for _, r := range []map[string]any{res, discoveryRPC(t, s, "describe_connection", map[string]any{"connection": "events"})} {
		b, _ := json.Marshal(r)
		if len(b) > 100*1024 || strings.Contains(string(b), "distinctive-tail") {
			t.Fatalf("unbounded discovery (%d bytes)", len(b))
		}
	}
	exact := discoveryRPC(t, s, "find_tools", map[string]any{"connection": "events", "names": []string{"read_11", "no_such", "approval_card_action"}})["structuredContent"].(map[string]any)
	hit := exact["tools"].([]any)[0].(map[string]any)
	if hit["toolName"] != "read_11" || hit["description"] != defs[11].Description || hit["inputSchema"] == nil || len(exact["unknown"].([]any)) != 2 {
		t.Fatal("exact lookup lost schema or unknown names")
	}
	page := discoveryRPC(t, s, "find_tools", map[string]any{"connection": "events", "offset": 8})["structuredContent"].(map[string]any)
	if page["count"] != float64(4) || page["nextOffset"] != nil {
		t.Fatal("cannot browse the rest of the catalog")
	}
	for _, bad := range []string{`{"names":[]}`, `{"query":"read","names":["read_00"]}`, `{"names":["x","x"]}`, `{"limit":21}`, `{"offset":-1}`, `{"query":22}`} {
		if discoveryRPC(t, s, "find_tools", json.RawMessage(bad))["isError"] != true {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestDiscoveryByteBoundary(t *testing.T) {
	s := discoverySession(t)
	defs := fixtureDefinitions(1)
	defs[0].Title = "Résumé"
	// Pad the input schema, not the description, to exercise UTF-8 accounting
	// and the difference between schema bytes and its escaped JSON rendering.
	const start = `{"type":"object","properties":{"connection":{"type":"string"}},"description":"`
	const end = `"}`
	size := len(defs[0].Name + defs[0].Title + defs[0].Description + " Connections: db (fixture, dev, READ_ONLY)." + start + end)
	padding := 102400 - size
	payload := strings.Repeat("é", padding/2) + strings.Repeat("a", padding%2)
	defs[0].InputSchema = json.RawMessage(start + payload + end)
	discoveryConnection(t, s, "db", defs)
	if discoveryListing(t, s)["read_00"] == nil {
		t.Fatal("102400 bytes must still be listed")
	}
	defs[0].InputSchema = json.RawMessage(start + payload + "b" + end)
	if discoveryListing(t, s)["read_00"] != nil {
		t.Fatal("102401 bytes must switch to search")
	}
	search := discoveryRPC(t, s, "find_tools", map[string]any{"query": "logs"})
	raw, _ := json.Marshal(search)
	if len(raw) > 102400 || strings.Contains(string(raw), "inputSchema") {
		t.Fatalf("large schema escaped into a search preview (%d bytes)", len(raw))
	}
	exact := discoveryRPC(t, s, "find_tools", map[string]any{"names": []string{"read_00"}})
	full := exact["structuredContent"].(map[string]any)["tools"].([]any)[0].(map[string]any)
	if full["inputSchema"].(map[string]any)["description"] != payload+"b" {
		t.Fatal("explicit lookup did not restore the complete definition")
	}
	t.Logf("102401-byte definition, %d-byte keyword response including text and structured content", len(raw))
}

func TestDiscoveryPopularityAndGrant(t *testing.T) {
	s := discoverySession(t)
	defs := fixtureDefinitions(41)
	discoveryConnection(t, s, "data", defs)
	discoveryListing(t, s)
	for i := range 12 {
		if err := s.engine.Store().AppendToolCall(t.Context(), &audit.ToolCallRow{
			CallID: fmt.Sprint(i), Phase: "completed", Decision: "allowed", EndpointSlug: "default",
			ConnectionName: "data", ToolName: defs[i].Name,
		}); err != nil {
			t.Fatal(err)
		}
	}
	find := func() map[string]any {
		return discoveryRPC(t, s, "find_tools", map[string]any{"names": []string{"read_00"}})
	}
	hit := func() map[string]any {
		return find()["structuredContent"].(map[string]any)["tools"].([]any)[0].(map[string]any)
	}
	if hit()["listed"] != false {
		t.Fatal("new usage changed the client's last advertised list")
	}
	list := discoveryListing(t, s)
	if list["read_09"] == nil || list["read_10"] != nil || hit()["listed"] != true {
		t.Fatal("expected only ten popular tools after refresh")
	}
	if err := s.engine.RevokeClientGrant(t.Context(), s.clientName, "test", "revoke"); err != nil {
		t.Fatal(err)
	}
	if discoveryListing(t, s)["read_00"] != nil || find()["isError"] != true {
		t.Fatal("revoked client still sees connector definitions")
	}
}

func TestDiscoveryNoAmbiguousDirectSchemas(t *testing.T) {
	for _, schema := range []string{
		`{"type":"object","properties":{"connection":{"type":"integer"}}}`,
		`{"type":"object","properties":{},"maxProperties":0}`,
		`{"type":"object","properties":{},"oneOf":[{},{}]}`,
	} {
		tool := ops.ToolSummary{ConnectorType: "mcp-server", ToolName: "lookup", InputSchema: json.RawMessage(schema)}
		if _, ok := directDefinition([]ops.ToolSummary{tool}); ok {
			t.Errorf("unsafe routing schema: %s", schema)
		}
	}
}
