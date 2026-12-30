package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/ops"
)

// Only a browser that GRAI signed in changes the setting, and Activity says so.
func TestAutomaticUpdatesNeedTheSignedInPage(t *testing.T) {
	eng, srv, base := newSignInTestServer(t)
	client := newJarClient(t)
	post := func(csrf, body string, want int) string {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, base+"/api/updates/automatic", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(csrfHeaderName, csrf)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw := readBody(t, res)
		if res.StatusCode != want {
			t.Fatalf("%s returned %d, want %d: %s", body, res.StatusCode, want, raw)
		}
		return raw
	}
	on := func() bool {
		t.Helper()
		setting, err := eng.AutomaticUpdates(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return setting.On
	}
	if !on() {
		t.Fatal("not on by default")
	}
	post("", `{"on":false}`, http.StatusUnauthorized)
	csrf := signIn(t, srv, client, "/console")
	post("", `{"on":false}`, http.StatusForbidden)
	for _, body := range []string{"", "{}", "[]", `{"on":"no"}`} {
		post(csrf, body, http.StatusBadRequest)
	}
	if !on() {
		t.Fatal("a refused request changed the setting")
	}
	var got ops.AutomaticUpdates
	if err := json.Unmarshal([]byte(post(csrf, `{"on":false}`, http.StatusOK)), &got); err != nil || got.On || on() {
		t.Fatalf("%+v %v", got, err)
	}
	post(csrf, `{"on":false}`, http.StatusOK) // no change, no entry
	post(csrf, `{"on":true}`, http.StatusOK)
	rows, err := eng.Store().ListSetupChanges(t.Context(), 10)
	if err != nil {
		t.Fatal(err)
	}
	var changes []string
	for _, row := range rows {
		if row.What == "automatic-updates" {
			changes = append(changes, row.ChangeFrom+" "+row.ChangeTo+" "+row.ByActor)
		}
	}
	if len(changes) != 2 || changes[0] != "on off loopback-user" || changes[1] != "off on loopback-user" {
		t.Fatalf("Activity: %q", changes)
	}
}

func TestPageTellsAboutUse(t *testing.T) {
	_, srv, base := newSignInTestServer(t)
	client := newJarClient(t)
	open, entered := true, 0
	srv.SetGate(func() (func(), bool) {
		if !open {
			return nil, false
		}
		entered++
		return func() {}, true
	})
	// Somebody who is not signed in does not keep GRAI from updating.
	getAPI(t, client, base+"/api/status", "").Body.Close()
	getAPI(t, client, base+"/console", "").Body.Close()
	if entered != 0 || srv.Busy() != "" {
		t.Fatalf("%d requests, %q", entered, srv.Busy())
	}
	link, err := srv.oneTimeSignInURL(t.Context(), "/console")
	if err != nil {
		t.Fatal(err)
	}
	if srv.Busy() != "a browser is signing in" {
		t.Fatalf("%q", srv.Busy())
	}
	csrf, _ := openSignInPage(t, client, link)
	if srv.Busy() != "" {
		t.Fatalf("a used link still counts: %q", srv.Busy())
	}
	getAPI(t, client, base+"/console", "").Body.Close()
	getAPI(t, client, base+"/api/status", csrf).Body.Close()
	if entered != 2 {
		t.Fatalf("%d requests counted, want the page and its data", entered)
	}
	open = false
	for _, path := range []string{"/console", "/api/status"} {
		res := getAPI(t, client, base+path, csrf)
		if body := readBody(t, res); res.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "restarting to update itself") {
			t.Fatalf("%s: %d %s", path, res.StatusCode, body)
		}
	}

	srv.mu.Lock()
	srv.cancelPicker = func() {}
	srv.mu.Unlock()
	if srv.Busy() != "a file dialog is open" {
		t.Fatalf("%q", srv.Busy())
	}
	srv.mu.Lock()
	srv.cancelPicker = nil
	srv.downloads.jobs["postgres"] = "downloading"
	srv.mu.Unlock()
	if srv.Busy() != "a connector is being downloaded" {
		t.Fatalf("%q", srv.Busy())
	}
}
