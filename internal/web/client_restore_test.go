package web

import (
	"errors"
	"net/http"
	"net/http/cookiejar"
	"testing"

	"github.com/gaterook/grai/internal/ops"
)

func TestRestoreGrantInConsole(t *testing.T) {
	eng, srv, base := newSignInTestServer(t)
	ctx := t.Context()
	g, _, err := eng.EnsureClientGrant(ctx, "codex", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.RevokeClientGrant(ctx, g.ID, "loopback-user", "test"); err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	post := func(id, csrf string, want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/clients/"+id+"/restore", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(csrfHeaderName, csrf)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("got %d, want %d: %s", res.StatusCode, want, readBody(t, res))
		}
	}
	post(g.ID, "", http.StatusUnauthorized)
	csrf := signIn(t, srv, client, "/console")
	post(g.ID, "", http.StatusForbidden)
	post(g.ID, "wrong", http.StatusForbidden)
	post("codex", csrf, http.StatusNotFound)
	if err := eng.CheckClientGrant(ctx, "codex", ""); !errors.Is(err, ops.ErrClientRevoked) {
		t.Fatalf("refused restore changed access: %v", err)
	}
	post(g.ID, csrf, http.StatusOK)
	post(g.ID, csrf, http.StatusConflict)
	if err := eng.CheckClientGrant(ctx, "codex", ""); err != nil {
		t.Fatal(err)
	}
	rows, err := eng.Store().ListSetupChanges(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	restores := 0
	for _, row := range rows {
		if row.What == "restore-client-grant" {
			restores++
			if row.ByActor != "loopback-user" || row.Subject != "codex ("+g.ID+")" || row.ChangeFrom != "revoked" || row.ChangeTo != "active" {
				t.Fatalf("wrong audit entry: %+v", row)
			}
		}
	}
	if restores != 1 {
		t.Fatalf("got %d restore entries", restores)
	}
}
