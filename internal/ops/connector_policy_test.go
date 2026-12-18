package ops

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/policy"
	"github.com/gaterook/grai/internal/store"
)

func TestConnectorHTTPPolicy(t *testing.T) {
	d := &RuntimeDiscovery{}
	for _, v := range []string{"{}x", "null", `{"dev":["https://user:password@internal.test"]}`, `{"prod":["http://internal.test"]}`, `{"test":["https://internal.test"]}`} {
		if _, e := connectorPolicies(d, v, ""); e == nil || strings.Contains(e.Error(), "password") {
			t.Fatal("expected safe rejection")
		}
	}
	src, e := connectorPolicies(d, `{"dev":["https://api.example.test"]}`, "")
	if e != nil {
		t.Fatal(e)
	}
	eng := policy.NewEngine(src)
	pair := policy.PairView{ConnectorType: "http", ConnectionEnv: gpp.EnvDev}
	for _, key := range []string{"allowedBaseUrls", "baseUrls"} {
		pair.Overrides = map[string]any{key: []any{"https://another.example.test"}}
		view := eng.View(pair, nil)
		if strings.Contains(string(view.Section), "example.test") {
			t.Fatal("override widened policy")
		}
	}
	pair.Overrides = nil
	pair.ConnectionEnv = gpp.EnvProd
	if strings.Contains(string(eng.View(pair, nil).Section), "example.test") {
		t.Fatal("dev grant reused in prod")
	}
}
func TestPackagedConnectorsHTTPPolicy(t *testing.T) {
	root := os.Getenv("GRAI_TEST_PACKAGE_DIR")
	a, ok := packages.Release().Driver("http")
	if root == "" || !ok || a.Platform == "" {
		t.Skip("requires packaged Go HTTP worker")
	}
	mirror := httptest.NewServer(http.FileServer(http.Dir(root)))
	defer mirror.Close()
	var gets, posts atomic.Int32
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/public/items" {
			t.Error("out-of-scope request")
			http.Error(w, "denied", 403)
			return
		}
		if r.Method == "GET" {
			gets.Add(1)
		} else if r.Method == "POST" {
			posts.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"answer":"ready"}`))
	}))
	defer service.Close()
	t.Setenv("GRAI_BASE_URL", mirror.URL)
	t.Setenv("GRAI_RUNTIME_DIR", "")
	t.Setenv("GRAI_HTTP_ALLOWED_BASE_URLS", `{"dev":["`+service.URL+`/public"]}`)
	e, err := Open(Config{HomeDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(context.Background())
	ctx := t.Context()
	draft, err := e.CreateDraft(ctx, CreateDraftRequest{Name: "local-api", Type: "http", Env: "dev", Config: map[string]any{"baseUrls": []any{service.URL}, "auth": map[string]any{"type": "none"}, "advanced": map[string]any{"allowPlainHttp": true}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.CommitDraft(ctx, CommitDraftRequest{DraftID: draft.ID, DirectHuman: true, Actor: "test"}); err != nil {
		t.Fatal(err)
	}
	call := func(name, data string) ToolCallResponse {
		v, err := e.CallTool(ctx, ToolCallRequest{ClientName: "test", Connection: "local-api", ToolName: name, Arguments: json.RawMessage(data)})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if denied := call("http_get", `{"connection":"local-api","path":"/private"}`); denied.Status != "denied" || gets.Load() != 0 {
		t.Fatalf("denied request: %+v", denied)
	}
	read := call("http_get", `{"connection":"local-api","path":"/public/items"}`)
	if read.Status != "ok" || gets.Load() != 1 || read.Result == nil || !strings.Contains(string(read.Result.StructuredContent), "ready") {
		t.Fatalf("HTTP GET: %+v", read)
	}
	write := call("http_request", `{"connection":"local-api","path":"/public/items","method":"POST","json":{"title":"demo"}}`)
	if write.Status != "pending" || write.Approval == nil || posts.Load() != 0 {
		t.Fatalf("HTTP prepare: %+v", write)
	}
	approved, err := e.DecideApproval(ctx, DecideApprovalRequest{IDOrHandle: write.Approval.ID, Decision: "approve", DigestPrefix: write.Approval.Digest[:10], Via: "app"})
	if err != nil || approved.Status != store.ApprovalStatusCompleted || posts.Load() != 1 {
		t.Fatalf("HTTP POST: %s %s %v", approved.Status, approved.ErrorText, err)
	}
}

func TestSSHExecRequiresOperatorGrant(t *testing.T) {
	d := &RuntimeDiscovery{}
	if _, err := connectorPolicies(d, "", "all"); err == nil {
		t.Fatal("accepted invalid scope")
	}
	src, err := connectorPolicies(d, `{"dev":["https://example.test"]}`, "dev")
	if err != nil {
		t.Fatal(err)
	}
	p := policy.NewEngine(src)
	pair := policy.PairView{ConnectorType: "ssh", ConnectionEnv: gpp.EnvDev}
	allowed := func() bool {
		var section struct{ AllowExec bool }
		if err := json.Unmarshal(p.View(pair, nil).Section, &section); err != nil {
			t.Fatal(err)
		}
		return section.AllowExec
	}
	if !allowed() {
		t.Fatal("missing dev grant")
	}
	pair.Overrides = map[string]any{"allowExec": false}
	if allowed() {
		t.Fatal("did not respect narrower policy")
	}
	pair.ConnectionEnv = gpp.EnvProd
	pair.Overrides = map[string]any{"allowExec": true}
	if allowed() {
		t.Fatal("endpoint escalated prod access")
	}
}
