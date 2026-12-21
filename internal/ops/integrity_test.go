package ops

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/store"
)

func savedLogin(t *testing.T, e *Engine) store.Connection {
	t.Helper()
	conn := store.Connection{ID: "conn_work", Name: "work", Type: "postgres", Env: "dev", Enabled: true, ConfigJSON: json.RawMessage(`{"credentials":{"user":"config-user"}}`)}
	if err := e.store.CreateConnection(t.Context(), &conn); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.PutSecret(t.Context(), conn.ID, "/credentials/password", []byte("test-password"), "manual", nil); err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestSavedSecretFollowsOnlyTheVerifiedTarget(t *testing.T) {
	e, ctx := newTestEngine(t), t.Context()
	c := savedLogin(t, e)
	p := &connSecretProvider{store: e.store, conn: c}
	ext := e.extMCPSecretResolver(c)
	const field = "/credentials/password"
	if login, err := p.GetLogin(ctx, c.ID, field); err != nil || login.Username != "config-user" || string(login.Password) != "test-password" {
		t.Fatalf("valid config username: %v", err)
	}
	if _, err := e.store.PutSecret(ctx, c.ID, "/credentials/user", []byte("stored-user"), "manual", nil); err != nil {
		t.Fatal(err)
	}
	if login, err := p.GetLogin(ctx, c.ID, field); err != nil || login.Username != "stored-user" {
		t.Fatalf("valid stored username: %v", err)
	}
	if _, err := e.store.DB().Exec("UPDATE secrets SET version=version+1 WHERE field='/credentials/user'"); err != nil {
		t.Fatal(err)
	}
	if login, err := p.GetLogin(ctx, c.ID, field); !errors.Is(err, store.ErrSecretChanged) || login.Password != nil {
		t.Errorf("changed username: %v", err)
	}
	overlay := &overlaySecretProvider{base: p, configJSON: c.ConfigJSON}
	if login, err := overlay.GetLogin(ctx, c.ID, field); !errors.Is(err, store.ErrSecretChanged) || login.Password != nil {
		t.Errorf("changed username for edit: %v", err)
	}

	c.ConfigJSON = json.RawMessage(`{"credentials":{"user":"new-user"}}`)
	if err := e.store.UpdateConnection(ctx, &c); err != nil {
		t.Fatal(err)
	}
	if _, err := p.GetSecret(ctx, c.ID, field); !errors.Is(err, store.ErrConflict) {
		t.Errorf("changed target: %v", err)
	}
	if _, err := p.GetLogin(ctx, c.ID, field); !errors.Is(err, store.ErrConflict) {
		t.Errorf("changed login target: %v", err)
	}
	if _, err := ext.ResolveSecret(ctx, field); !errors.Is(err, store.ErrConflict) {
		t.Errorf("changed MCP target: %v", err)
	}
}

func TestProbesRefuseAnUnverifiedTarget(t *testing.T) {
	e, ctx := newTestEngine(t), t.Context()
	c := savedLogin(t, e)
	if _, err := e.store.DB().Exec("UPDATE connections SET config_json='{}'"); err != nil {
		t.Fatal(err)
	}
	check := func(err error) {
		t.Helper()
		if !errors.Is(err, store.ErrRowChanged) {
			t.Errorf("wanted changed row, got %v", err)
		}
	}
	_, err := e.TestConnection(ctx, c.ID)
	check(err)
	_, err = e.CheckConnectionHealth(ctx, c.ID)
	check(err)
	if h := e.CheckAllConnectionsHealth(ctx)[c.ID]; h.State != "unhealthy" || !strings.Contains(h.Message, "changed outside GRAI") {
		t.Errorf("unexpected health result: %+v", h)
	}
	_, err = e.TestConnectionEdit(ctx, c.ID, TestConnectionEditRequest{})
	check(err)
	_, err = e.ListConnectorResources(ctx, c.ID)
	check(err)
	_, err = e.ReadConnectorResource(ctx, c.ID, "test")
	check(err)
	_, err = e.prepareHelperCall(ctx, HelperRequest{Existing: c.ID}, true)
	check(err)
	if res := e.testSavedMCP(ctx, nil, c.ID, c.ConfigVersion); res.OK || res.Error == nil || res.Error.Code != "INTEGRITY" {
		t.Errorf("MCP fallback: %+v", res)
	}
}
