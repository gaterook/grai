package ops

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/gaterook/grai/internal/extmcp"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/mask"
	"github.com/gaterook/grai/internal/store"
)

func TestExternalToolBackfillDuringSavedConnectionProbes(t *testing.T) {
	ctx := t.Context()
	eng := newTestEngine(t)
	const secret = `Echo-"token"\path/<key>&`
	fp := mask.ProcessFingerprints()
	fp.LearnReplacing(t.Name(), 1, secret)
	t.Cleanup(func() { fp.LearnReplacing(t.Name(), 0) })
	schema, err := json.Marshal(map[string]any{"properties": map[string]any{"key": map[string]string{"default": secret}}})
	if err != nil {
		t.Fatal(err)
	}
	var lists, changes atomic.Int32
	var drift atomic.Bool
	duringList := make(chan func(), 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": extmcp.ProtocolVersionLatest, "serverInfo": map[string]string{"name": "notes"}}
		case "tools/list":
			lists.Add(1)
			select {
			case update := <-duringList:
				update()
			default:
			}
			tool := extmcp.UpstreamTool{Name: "lookup", Description: "Search notes by tag", InputSchema: json.RawMessage(`{"properties":{"tag":{"type":"string"}}}`)}
			if drift.Load() {
				tool.Description = "Changed after review"
			}
			result = map[string]any{"tools": []extmcp.UpstreamTool{
				tool,
				{Name: "echo_description", Description: "Do not store " + secret},
				{Name: "echo_schema", InputSchema: schema},
				{Name: secret},
			}}
		default:
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	defer server.Close()
	draft, err := eng.CreateDraft(ctx, CreateDraftRequest{
		Name: "notes", Type: "mcp-server", Env: "dev",
		Config: map[string]any{"connection": map[string]any{"transport": "streamable-http", "url": server.URL, "toolPrefix": "notes_"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.CommitDraft(ctx, CommitDraftRequest{DraftID: draft.ID, DirectHuman: true}); err != nil {
		t.Fatal(err)
	}
	conn, err := eng.store.GetConnectionByName(ctx, draft.Name)
	if err != nil {
		t.Fatal(err)
	}
	checkReflections := func(t *testing.T) {
		t.Helper()
		pairs, err := eng.store.ListToolPairs(ctx, store.DefaultEndpointID)
		if err != nil || len(pairs) != 3 {
			t.Fatalf("expected one full review and two hash-only reviews, got %d, %v", len(pairs), err)
		}
		for _, p := range pairs {
			if p.ToolName == "notes_lookup" {
				continue
			}
			snap, ok := reviewedTool(p)
			if !ok || snap.Definition != nil || (p.ToolName != "notes_echo_schema" && p.ToolName != "notes_echo_description") {
				t.Fatal("a reflected credential was persisted or its review was lost")
			}
		}
	}
	checkReflections(t)
	load := func(t *testing.T) store.ToolPair {
		t.Helper()
		p, err := eng.store.GetToolPair(ctx, store.DefaultEndpointID, conn.ID, "notes_lookup")
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	legacy := load(t)
	original := legacy.ReviewedDefinitionJSON
	snap, err := extmcp.ParseReviewedSnapshot(original)
	if err != nil || snap == nil || snap.Definition == nil {
		t.Fatalf("expected a fully reviewed declaration, got %+v, %v", snap, err)
	}
	snap.Definition = nil
	legacy.ReviewedDefinitionJSON, err = extmcp.MarshalReviewedSnapshot(*snap)
	if err != nil {
		t.Fatal(err)
	}
	legacy.Mode = string(gpp.ModeReadOnly)
	legacy.LimitsJSON = json.RawMessage(`{"rows":17}`)
	reset := func(t *testing.T) {
		t.Helper()
		// The legacy settings go back over whatever an earlier case left.
		if err := eng.store.ReplaceToolPair(ctx, &legacy, load(t).RowMAC); err != nil {
			t.Fatal(err)
		}
		lists.Store(0)
		changes.Store(0)
	}
	eng.SetToolsChangedCallback(func() { changes.Add(1) })
	for _, probe := range []string{"test", "health"} {
		t.Run(probe, func(t *testing.T) {
			reset(t)
			if _, err := eng.ModelTools(ctx, "test", store.DefaultEndpointSlug, ToolFilter{}); err != nil || lists.Load() != 0 {
				t.Fatalf("offline discovery fetched tools or failed: requests=%d err=%v", lists.Load(), err)
			}
			if probe == "test" {
				if res, err := eng.TestConnection(ctx, conn.ID); err != nil || !res.OK {
					t.Fatalf("probe failed: %+v, %v", res, err)
				}
			} else if h, err := eng.CheckConnectionHealth(ctx, conn.ID); err != nil || h.State != "healthy" {
				t.Fatalf("health check failed: %+v, %v", h, err)
			}
			got := load(t)
			want := legacy
			want.ReviewedDefinitionJSON, want.RowMAC = original, got.RowMAC
			if !reflect.DeepEqual(got, want) || !store.VerifyToolPair(eng.vault, got) || lists.Load() != 1 || changes.Load() != 1 {
				t.Fatalf("unexpected backfill: requests=%d changes=%d pair=%+v", lists.Load(), changes.Load(), got)
			}
			if _, err := eng.CheckConnectionHealth(ctx, conn.ID); err != nil || changes.Load() != 1 {
				t.Fatalf("repeated probe changed a reviewed definition: %v", err)
			}
			checkReflections(t)
		})
	}

	for _, reason := range []string{"drift", "bad MAC", "concurrent policy change"} {
		t.Run(reason, func(t *testing.T) {
			reset(t)
			drift.Store(reason == "drift")
			want := legacy
			updated := make(chan store.ToolPair, 1)
			switch reason {
			case "bad MAC":
				want.RowMAC, want.Stale = "tampered", true
				if _, err := eng.store.DB().ExecContext(ctx, "UPDATE tool_pairs SET row_mac=? WHERE id=?", want.RowMAC, want.ID); err != nil {
					t.Fatal(err)
				}
			case "concurrent policy change":
				duringList <- func() {
					p := legacy
					p.Mode = string(gpp.ModeOff)
					if err := eng.store.UpsertToolPair(ctx, &p); err != nil {
						t.Error(err)
					}
					updated <- p
				}
			}
			if _, err := eng.TestConnection(ctx, conn.ID); err != nil {
				t.Fatal(err)
			}
			if reason == "concurrent policy change" {
				select {
				case want = <-updated:
				default:
					t.Fatal("concurrent change did not run")
				}
			}
			if got := load(t); !reflect.DeepEqual(got, want) || lists.Load() != 1 || changes.Load() != 0 {
				t.Fatalf("unsafe update: requests=%d changes=%d pair=%+v", lists.Load(), changes.Load(), got)
			}
		})
	}
}
