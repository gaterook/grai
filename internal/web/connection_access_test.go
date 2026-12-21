package web

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/ops"
)

func TestMapSwitchChangesOnlyTheSelectedConnection(t *testing.T) {
	eng, srv, base := newSignInTestServer(t)
	ctx := t.Context()
	// A source-only build may not have compiled the connector modules yet.
	// Only discovery needs a definition. A disabled call must never start SQLite.
	if _, ok := eng.Runtime().ByType["sqlite"]; !ok {
		eng.Runtime().ByType["sqlite"] = ops.ModuleInfo{ToolDefs: []gpp.ToolDefinition{{
			Name: "sql_query", Nature: gpp.NatureRead, DefaultMode: gpp.ModeReadOnly, InputSchema: json.RawMessage(`{}`),
		}}}
	}
	add := func(name string) ops.ConnectionSummary {
		t.Helper()
		path := filepath.Join(t.TempDir(), "demo.sqlite")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		d, err := eng.CreateDraft(ctx, ops.CreateDraftRequest{
			Name: name, Type: "sqlite", Env: "dev", ByPerson: true,
			Config: map[string]any{"connection": map[string]any{"file": path}},
		})
		if err != nil {
			t.Fatal(err)
		}
		result, err := eng.CommitDraft(ctx, ops.CommitDraftRequest{DraftID: d.ID, DirectHuman: true, Actor: "test"})
		if err != nil || result.Connection == nil || result.Connection.ToolCount == 0 {
			t.Fatalf("commit %s: %+v %v", name, result, err)
		}
		return *result.Connection
	}
	first := add("map-db")
	// A connection name can look exactly like a different connection's ID.
	second := add(first.ID)
	endpoint, err := eng.EndpointSettings(ctx)
	if err != nil || !endpoint.Enabled {
		t.Fatalf("default endpoint: %+v %v", endpoint, err)
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	url := base + "/api/connections"
	type row struct {
		ID            string `json:"id"`
		Name          string `json:"name"`
		Enabled       *bool  `json:"enabled"`
		ConfigVersion int64  `json:"configVersion"`
	}
	post := func(token, action string, want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url+"/"+first.ID+"/"+action, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(csrfHeaderName, token)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw := readBody(t, res)
		if res.StatusCode != want {
			t.Fatalf("%s got %d, want %d: %s", action, res.StatusCode, want, raw)
		}
		if want == http.StatusOK {
			var got row
			if err := json.Unmarshal([]byte(raw), &got); err != nil || got.ID != first.ID || got.Name != first.Name ||
				got.Enabled == nil || *got.Enabled != (action == "enable") {
				t.Fatalf("%s changed the wrong connection or returned the wrong state: %s", action, raw)
			}
		}
	}
	post("", "disable", http.StatusUnauthorized)
	token := signIn(t, srv, client, "/console")
	post("", "disable", http.StatusForbidden)
	check := func(enabled bool) {
		t.Helper()
		var list struct{ Items []row }
		raw := readBody(t, getAPI(t, client, url, token))
		if err := json.Unmarshal([]byte(raw), &list); err != nil || len(list.Items) != 2 {
			t.Fatalf("GET connections: %s", raw)
		}
		byID := map[string]row{}
		for _, r := range list.Items {
			byID[r.ID] = r
		}
		a, b := byID[first.ID], byID[second.ID]
		if a.Enabled == nil || *a.Enabled != enabled || b.Enabled == nil || !*b.Enabled || b.ConfigVersion != second.ConfigVersion {
			t.Fatalf("expected first enabled=%t and second unchanged: %s", enabled, raw)
		}
		if got, err := eng.EndpointSettings(ctx); err != nil || got != endpoint {
			t.Fatalf("changed default endpoint: %+v %v", got, err)
		}
		tools, err := eng.ModelTools(ctx, "codex", "", ops.ToolFilter{})
		visible := map[string]bool{}
		for _, tool := range tools {
			visible[tool.ConnectionID] = true
		}
		if err != nil || visible[first.ID] != enabled || !visible[second.ID] {
			t.Fatalf("unexpected visible connections: %v %v", visible, err)
		}
	}
	check(true)
	post(token, "disable", http.StatusOK)
	check(false)
	result, err := eng.CallTool(ctx, ops.ToolCallRequest{
		ClientName: "codex", Connection: first.Name, ToolName: "sql_query", Arguments: json.RawMessage(`{}`),
	})
	if err != nil || result.Status != "denied" || result.RuleID != "core.connection-disabled" {
		t.Fatalf("disabled connection accepted a call: %+v %v", result, err)
	}
	post("", "enable", http.StatusForbidden)
	check(false)
	post(token, "enable", http.StatusOK)
	check(true)
}
