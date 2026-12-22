package hub

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/teams"
)

func TestICERequiresActiveDevices(t *testing.T) {
	c := newCompany(t)
	c.turnSecret = []byte(strings.Repeat("test", 8))
	id := c.act(t, c.host, c.offer(), 200)
	req := map[string]string{"share": id}
	c.request(t, "/v1/ice", "", req, 401)
	c.request(t, "/v1/ice", c.host.Token, req, 403)
	c.act(t, c.recipient, teams.Action{Kind: "request", Share: id}, 200)
	c.request(t, "/v1/ice", c.recipient.Token, req, 403)
	c.act(t, c.host, teams.Action{Kind: "approve", Share: id}, 200)
	c.request(t, "/v1/ice", c.host.Token, map[string]string{"share": id, "device": c.recipient.Device}, 400)
	c.nowTime = c.nowTime.Add(time.Minute)
	for _, user := range []testIdentity{c.admin, c.other, c.login(t, c.host.Email), c.login(t, c.recipient.Email)} {
		c.request(t, "/v1/ice", user.Token, req, 403)
	}
	c.act(t, c.host, teams.Action{Kind: "pause", Share: id}, 200)
	c.request(t, "/v1/ice", c.recipient.Token, req, 403)
	c.act(t, c.host, teams.Action{Kind: "resume", Share: id}, 200)
	c.request(t, "/v1/ice", c.recipient.Token, req, 200)
	c.act(t, c.admin, teams.Action{Kind: "revoke", Share: id}, 200)
	c.request(t, "/v1/ice", c.host.Token, req, 403)
}

func TestICEProvidesTemporaryCoturnLogins(t *testing.T) {
	c := newCompany(t)
	id := c.grant(t)
	req := map[string]string{"share": id}
	body := c.request(t, "/v1/ice", c.host.Token, req, 200)
	if string(bytes.TrimSpace(body)) != `{"servers":[]}` {
		t.Fatal("unexpected ICE servers without TURN configuration")
	}
	secret := strings.Repeat("test", 8)
	for _, invalid := range []string{"short", secret + "\n"} {
		if _, err := NewWithTURN(c.db, c.mailer, invalid); err == nil || strings.Contains(err.Error(), invalid) {
			t.Fatal("expected a redacted error for an invalid TURN secret")
		}
	}
	server, err := NewWithTURN(c.db, c.mailer, secret)
	if err != nil {
		t.Fatal(err)
	}
	server.now = c.now
	c.Server = server
	check := func(wantExpiry time.Time) {
		t.Helper()
		body := c.request(t, "/v1/ice", c.host.Token, req, 200)
		if !bytes.Equal(body, c.request(t, "/v1/ice", c.recipient.Token, req, 200)) {
			t.Fatal("the two participants must share a TURN quota")
		}
		var cfg teams.ICEConfig
		if bytes.Contains(body, []byte(secret)) || json.Unmarshal(body, &cfg) != nil || len(cfg.Servers) != 2 {
			t.Fatal("invalid or unsafe ICE response")
		}
		stun, turn := cfg.Servers[0], cfg.Servers[1]
		if !slices.Equal(stun.URLs, []string{"stun:turn.gaterook.com:3478"}) || stun.Username != "" || stun.Credential != "" ||
			!slices.Equal(turn.URLs, []string{"turn:turn.gaterook.com:3478?transport=udp", "turn:turn.gaterook.com:3478?transport=tcp"}) {
			t.Fatal("unexpected GateRook ICE servers")
		}
		want := strconv.FormatInt(wantExpiry.Unix(), 10) + ":" + id
		mac := hmac.New(sha1.New, []byte(secret))
		mac.Write([]byte(want))
		if turn.Username != want || turn.Credential != base64.StdEncoding.EncodeToString(mac.Sum(nil)) {
			t.Fatal("invalid coturn login or lifetime")
		}
	}
	check(c.nowTime.Truncate(5 * time.Minute).Add(10 * time.Minute))
	if _, err := c.db.Exec("UPDATE shares SET expires=? WHERE id=?", c.nowTime.Add(time.Minute).Unix(), id); err != nil {
		t.Fatal(err)
	}
	check(c.nowTime.Add(time.Minute))
	if _, err := c.db.Exec("UPDATE hub_sessions SET expires=? WHERE device=?", c.nowTime.Add(30*time.Second).Unix(), c.host.Device); err != nil {
		t.Fatal(err)
	}
	check(c.nowTime.Add(30 * time.Second))
	c.nowTime = c.nowTime.Add(30 * time.Second)
	c.request(t, "/v1/ice", c.recipient.Token, req, 403)
}
