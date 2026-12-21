package web

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/store"
)

func TestIntegrityReviewRequiresThePersonAndCurrentRecords(t *testing.T) {
	eng, srv, base := newSignInTestServer(t)
	ctx := t.Context()
	grant, _, err := eng.EnsureClientGrant(ctx, "test-app", "")
	if err != nil {
		t.Fatal(err)
	}
	change := func(n int) {
		t.Helper()
		if _, err := eng.Store().DB().ExecContext(ctx, "UPDATE client_grants SET status='revoked', revoked_at=? WHERE id=?", n, grant.ID); err != nil {
			t.Fatal(err)
		}
	}
	change(1)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	url := base + "/api/integrity"
	get := func(csrf string, want int) store.IntegrityReview {
		t.Helper()
		res := getAPI(t, client, url, csrf)
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("review: got %d, want %d", res.StatusCode, want)
		}
		var review store.IntegrityReview
		if want == http.StatusOK {
			if err := json.NewDecoder(res.Body).Decode(&review); err != nil {
				t.Fatal(err)
			}
		}
		return review
	}
	accept := func(csrf, token string, want int) {
		t.Helper()
		b, _ := json.Marshal(map[string]string{"token": token})
		req, err := http.NewRequestWithContext(ctx, "POST", url+"/accept", strings.NewReader(string(b)))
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
			t.Fatalf("accept: got %d, want %d: %s", res.StatusCode, want, readBody(t, res))
		}
	}
	get("", 401)
	accept("", "", 401)
	csrf := signIn(t, srv, client, "/console")
	get("", 403)
	first := get(csrf, 200)
	if first.Token == "" || first.Status.OK || len(first.Rows) != 1 || first.Rows[0].ID != grant.ID || first.Rows[0].Accept != store.AcceptSign {
		t.Fatalf("unexpected review: %+v", first)
	}
	accept("", first.Token, 403)
	accept(csrf, "", 400)
	change(2)
	accept(csrf, first.Token, 409)
	second := get(csrf, 200)
	if second.Status.OK || second.Token == first.Token {
		t.Fatal("accepted a stale review or reused its token")
	}
	accept(csrf, second.Token, 200)
	if after := get(csrf, 200); !after.Status.OK || len(after.Rows) != 0 {
		t.Fatalf("review after accepting: %+v", after)
	}
	rows, err := eng.Store().ListSetupChanges(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.What == "integrity-accepted" && r.ByActor == "loopback-user" {
			return
		}
	}
	t.Fatal("no acceptance in the setup log")
}
