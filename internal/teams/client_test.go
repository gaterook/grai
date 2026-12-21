package teams

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

func TestSharingServiceDefaults(t *testing.T) {
	for _, tc := range []struct{ configured, want string }{
		{"", hostedServer},
		{"  ", hostedServer},
		{"https://org.example.org/", "https://org.example.org"},
		{"http://127.0.0.1:8090", "http://127.0.0.1:8090"},
		{"http://example.org", ""},
		{"https://org.example.org/untrusted", ""},
	} {
		t.Setenv("GRAI_TEAMS_SERVER", tc.configured)
		if got, err := serverAddress(""); got != tc.want || (err == nil) != (tc.want != "") {
			t.Fatalf("configured %q, got %q, %v", tc.configured, got, err)
		}
	}
}

func TestCompanyOriginsAndRedirects(t *testing.T) {
	for _, raw := range []string{"http://example.org", "https://user:password@example.org", "https://example.org/private", "https://example.org?code=8", "https://example.org#fragment", "file:///a", "http://127.0.0.1.example.org",
		"https://example.org/grai", hostedServer + "?", hostedServer + "#", hostedServer + "//", hostedServer + "/v1", hostedServer + "/.."} {
		if _, err := serverAddress(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	for _, raw := range []string{"https://teams.gaterook.com/grai", hostedServer + "/"} {
		if server, err := serverAddress(raw); err != nil || server != hostedServer {
			t.Fatal(server, err)
		}
	}
	if server, err := serverAddress("https://example.org:9001/"); err != nil || server != "https://example.org:9001" {
		t.Fatal(server, err)
	}
	var forwarded atomic.Bool
	sink := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { forwarded.Store(true) }))
	defer sink.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, sink.URL, 307)
	}))
	defer redirect.Close()
	if SendCode(t.Context(), SignIn{Server: redirect.URL, Email: "a@example.org"}) == nil || forwarded.Load() {
		t.Fatal("followed redirect")
	}
}

func TestOnlyThePinnedDevicesCanOpenTheCall(t *testing.T) {
	account := func() *Account {
		public, private, err := box.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return &Account{Device: hex.EncodeToString(public[:]), Private: *private}
	}
	a, b, other := account(), account(), account()
	m := Message{Direction: "call", ID: "0123456789abcdef0123456789abcdef", Share: "selected", Payload: json.RawMessage(`{"tool":"echo"}`)}
	x, err := a.seal(b.Device, m)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := b.Open(a.Device, "call", x); err != nil || string(got.Payload) != string(m.Payload) {
		t.Fatal("original message failed")
	}
	if _, err := other.Open(a.Device, "call", x); err == nil {
		t.Fatal("another device received the call")
	}
	if _, err := b.Open(other.Device, "call", x); err == nil {
		t.Fatal("unapproved sender accepted")
	}
	if _, err := a.Open(b.Device, "result", x); err == nil {
		t.Fatal("request reflected as reply")
	}
	y := x
	y.Share = "changed"
	if _, err := b.Open(a.Device, "call", y); err == nil {
		t.Fatal("mismatched share accepted")
	}
	x.Data[len(x.Data)-1] ^= 1
	if _, err := b.Open(a.Device, "call", x); err == nil {
		t.Fatal("modified payload accepted")
	}
}
