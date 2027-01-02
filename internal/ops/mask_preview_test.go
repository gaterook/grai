package ops

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/store"
)

func maskConnection(t *testing.T, e *Engine, env string) *ConnectionSummary {
	t.Helper()
	d, err := e.CreateDraft(t.Context(), CreateDraftRequest{Name: "fake-" + env, Type: "prometheus", Env: env, Config: map[string]any{"mode": "mask"}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.CommitDraft(t.Context(), CommitDraftRequest{DraftID: d.ID, DirectHuman: true, Actor: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return res.Connection
}

// A connector filters by what mask/preview returns, so a call's answer and its filter
// have to follow one policy: the connection's environment and what the person added for
// the tool. Otherwise an AI app could test guesses for values that the answer hides.
func TestConnectorFiltersSeeOnlyWhatTheAnswerShows(t *testing.T) {
	e := newFakeWorkerEngine(t)
	ctx := t.Context()
	ep, err := e.store.GetEndpointBySlug(ctx, store.DefaultEndpointSlug)
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range []string{"dev", "stage", "prod"} {
		conn := maskConnection(t, e, env)
		search := func(query string) ([]string, int) {
			t.Helper()
			args, _ := json.Marshal(map[string]any{"connection": conn.Name, "query": query})
			r, err := e.CallTool(ctx, ToolCallRequest{ClientName: "test", Connection: conn.Name, ToolName: "fake_read", Arguments: args})
			if err != nil || r.Status != "ok" || r.Result == nil {
				t.Fatalf("%s: %+v %v", env, r, err)
			}
			var out struct{ Records []string }
			if err := json.Unmarshal(r.Result.StructuredContent, &out); err != nil {
				t.Fatal(err)
			}
			return out.Records, r.MaskedCount
		}
		count := func(query string, want int) {
			t.Helper()
			if got, _ := search(query); len(got) != want {
				t.Errorf("%s: %q found %q, want %d", env, query, got, want)
			}
		}
		shown := 1
		if env == "prod" {
			shown = 0
		}
		count("anna@shop.example", shown)
		count("Anna Berg", 1)
		count("done", 1)
		count(fakeSecret, 0)
		// What the preview hid is still reported as masked.
		if all, masked := search(""); len(all) != 3 || masked != 2-shown || strings.Contains(strings.Join(all, ""), fakeSecret) {
			t.Errorf("%s: %d masked values in %q", env, masked, all)
		}

		// A field that the person added to the tool's policy.
		tp, err := e.store.GetToolPair(ctx, ep.ID, conn.ID, "fake_read")
		if err != nil {
			t.Fatal(err)
		}
		tp.LimitsJSON = json.RawMessage(`{"fields":["buyer"]}`)
		if err := e.store.UpsertToolPair(ctx, &tp); err != nil {
			t.Fatal(err)
		}
		count("Anna Berg", 0)
		count("anna@shop.example", shown)
		count("done", 1)
	}
}

// Requests without a policy decision use the default policy of the environment, and an
// action is prepared with the policy of its call.
func TestMaskPreviewOutsideOfCallsFollowsTheEnvironment(t *testing.T) {
	e := newFakeWorkerEngine(t)
	ctx := t.Context()
	for _, env := range []string{"dev", "prod"} {
		conn := maskConnection(t, e, env)
		check := func(what, got string, err error) {
			t.Helper()
			if err != nil || !strings.Contains(got, "Anna Berg") || strings.Contains(got, fakeSecret) {
				t.Errorf("%s, %s: %s %v", env, what, got, err)
			}
			if strings.Contains(got, "anna@shop.example") != (env == "dev") {
				t.Errorf("%s, %s shows %s", env, what, got)
			}
		}
		res, err := e.TestConnection(ctx, conn.ID)
		check("the test of a connection", res.Identity, err)
		health, err := e.CheckConnectionHealth(ctx, conn.ID)
		check("the health check", health.Message, err)
		req := HelperRequest{Type: "prometheus", Env: env, Config: map[string]any{"mode": "mask"}, StartConnector: true, Path: "/"}
		sugg, err := e.SuggestConnection(ctx, req)
		if err == nil {
			check("suggestions", strings.Join(sugg.Notes, ""), nil)
		} else {
			t.Error(err)
		}
		if dbs, err := e.DiscoverDatabases(ctx, req); err != nil || len(dbs.Databases) != 1 {
			t.Errorf("%s: %+v %v", env, dbs, err)
		} else {
			check("database discovery", dbs.Databases[0], nil)
		}
		if projects, err := e.DiscoverProjects(ctx, req); err != nil || len(projects.Projects) != 1 {
			t.Errorf("%s: %+v %v", env, projects, err)
		} else {
			check("project discovery", projects.Projects[0].ProjectID, nil)
		}
		if files, err := e.BrowseRemoteFiles(ctx, req); err != nil || len(files.Entries) != 1 {
			t.Errorf("%s: %+v %v", env, files, err)
		} else {
			check("file browsing", files.Entries[0].Name, nil)
		}
		r, err := e.CallTool(ctx, ToolCallRequest{ClientName: "test", Connection: conn.Name, ToolName: "fake_write", Arguments: json.RawMessage(`{"connection":"` + conn.Name + `"}`)})
		if err != nil || r.Approval == nil {
			t.Fatalf("%s: %+v %v", env, r, err)
		}
		var preview struct{ Text string }
		err = json.Unmarshal(r.Approval.ActionPreviewJSON, &preview)
		check("a prepared action", preview.Text, err)
	}
}
