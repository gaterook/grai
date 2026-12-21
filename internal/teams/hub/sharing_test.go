package hub

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/teams"
)

func (f *hubFixture) act(t *testing.T, user testIdentity, action teams.Action, want int) string {
	t.Helper()
	body := f.request(t, "/v1/action", user.Token, action, want)
	var result struct{ ID string }
	if want == 200 && (json.Unmarshal(body, &result) != nil || result.ID == "") {
		t.Fatalf("missing id after %s", action.Kind)
	}
	return result.ID
}

func (f *hubFixture) statusOf(t *testing.T, user testIdentity) teams.Status {
	t.Helper()
	raw := f.request(t, "/v1/status", user.Token, nil, 200)
	var status teams.Status
	if json.Unmarshal(raw, &status) != nil || status.Email != user.Email || status.Device != user.Device {
		t.Fatal("bad account status")
	}
	return status
}

type testCompany struct {
	*hubFixture
	id                            string
	admin, host, recipient, other testIdentity
}

func newCompany(t *testing.T) *testCompany {
	t.Helper()
	f := newHubFixture(t)
	c := &testCompany{hubFixture: f,
		admin: f.login(t, "admin@example.com"), host: f.login(t, "host@example.com"),
		recipient: f.login(t, "recipient@example.com"), other: f.login(t, "other@example.com"),
	}
	c.id = c.act(t, c.admin, teams.Action{Kind: "create-company", Name: "Test company"}, 200)
	c.add(t, c.host, "host")
	c.add(t, c.recipient, "client")
	return c
}

func (c *testCompany) add(t *testing.T, user testIdentity, role string) {
	t.Helper()
	c.act(t, c.admin, teams.Action{Kind: "invite", Company: c.id, Email: user.Email, Role: role}, 200)
	c.act(t, user, teams.Action{Kind: "join", Company: c.id}, 200)
}

func (c *testCompany) offer() teams.Action {
	return teams.Action{
		Kind: "offer", Company: c.id, Title: "Test endpoint", Recipient: c.recipient.Email,
		Endpoint: "grai-dev", ExpiresAt: time.Now().Add(time.Hour),
		Tools: []teams.Tool{{Connection: "analytics", Tool: "query", Mode: "READ_ONLY", ReadOnlyAllowed: true, Ceiling: "READ_ONLY"}},
	}
}

func (c *testCompany) grant(t *testing.T) string {
	t.Helper()
	id := c.act(t, c.host, c.offer(), 200)
	c.act(t, c.recipient, teams.Action{Kind: "request", Share: id}, 200)
	c.act(t, c.host, teams.Action{Kind: "approve", Share: id}, 200)
	return id
}

func (c *testCompany) assertState(t *testing.T, id, expected string) {
	t.Helper()
	shares := c.statusOf(t, c.host).Shares
	if len(shares) != 1 || shares[0].ID != id || shares[0].State != expected {
		t.Fatalf("expected one %s share, got %+v", expected, shares)
	}
	host, peer, allowed := c.active(id)
	if allowed != (expected == "active") || allowed && (host != c.host.Device || peer != c.recipient.Device) {
		t.Fatalf("unexpected relay access in state %s", expected)
	}
}

func TestCompanyMembership(t *testing.T) {
	c := newCompany(t)
	if got := c.statusOf(t, c.other); len(got.Companies)+len(got.Invitations)+len(got.Shares) != 0 {
		t.Fatal("outsider saw company data")
	}
	join := teams.Action{Kind: "join", Company: c.id}
	invite := teams.Action{Kind: "invite", Company: c.id, Email: c.other.Email, Role: "admin"}
	c.act(t, c.other, join, 403)
	c.act(t, c.host, invite, 403)
	c.act(t, c.recipient, invite, 403)
	c.act(t, c.admin, invite, 200)
	got := c.statusOf(t, c.other)
	if len(got.Invitations) != 1 || len(got.Invitations[0].Members) != 0 || len(got.Companies) != 0 {
		t.Fatal("pending invitation exposed company membership")
	}
	if len(c.statusOf(t, c.admin).Companies[0].Members) != 4 || len(c.statusOf(t, c.recipient).Companies[0].Members) != 3 {
		t.Fatal("pending members should only appear for admins")
	}
	c.act(t, c.other, c.offer(), 403)
	c.act(t, c.other, teams.Action{Kind: "remove", Company: c.id, Email: c.recipient.Email}, 403)
	// A pending admin cannot replace the last confirmed administrator.
	leave := teams.Action{Kind: "leave", Company: c.id}
	c.act(t, c.admin, leave, 403)
	c.act(t, c.admin, teams.Action{Kind: "role", Company: c.id, Email: c.admin.Email, Role: "client"}, 403)
	c.act(t, c.other, teams.Action{Kind: "decline", Company: c.id}, 200)
	c.act(t, c.other, join, 403)
	c.add(t, c.other, "admin")
	c.act(t, c.admin, leave, 200)
	if len(c.statusOf(t, c.admin).Companies) != 0 {
		t.Fatal("former administrator retained membership")
	}
}

func TestShareDecisionsAreBoundToPeopleAndDevices(t *testing.T) {
	c := newCompany(t)
	c.add(t, c.other, "client")
	id := c.act(t, c.host, c.offer(), 200)
	c.assertState(t, id, "offered")
	if len(c.statusOf(t, c.other).Shares) != 0 || len(c.statusOf(t, c.admin).Shares) != 1 {
		t.Fatal("wrong visibility of a private offer")
	}
	if len(c.statusOf(t, c.admin).Shares[0].Tools) != 0 {
		t.Fatal("an unrelated admin received the tool catalog")
	}
	request := teams.Action{Kind: "request", Share: id}
	approve := teams.Action{Kind: "approve", Share: id}
	c.act(t, c.host, approve, 403)
	c.act(t, c.other, request, 403)
	c.act(t, c.recipient, request, 200)
	c.assertState(t, id, "requested")
	c.nowTime = c.nowTime.Add(time.Minute)
	anotherHost := c.login(t, c.host.Email)
	anotherRecipient := c.login(t, c.recipient.Email)
	for _, user := range []testIdentity{c.admin, c.other, c.recipient, anotherHost, anotherRecipient} {
		c.act(t, user, approve, 403)
	}
	c.act(t, c.host, approve, 200)
	c.assertState(t, id, "active")
	for _, user := range []testIdentity{anotherHost, anotherRecipient, c.other} {
		if len(c.statusOf(t, user).Shares) != 0 {
			t.Fatal("a different device inherited the share")
		}
		c.act(t, user, teams.Action{Kind: "revoke", Share: id}, 403)
	}
	c.act(t, c.host, teams.Action{Kind: "pause", Share: id}, 200)
	c.assertState(t, id, "paused")
	resume := teams.Action{Kind: "resume", Share: id}
	c.act(t, c.recipient, resume, 403)
	c.act(t, c.host, resume, 200)
	c.assertState(t, id, "active")
	c.act(t, c.admin, teams.Action{Kind: "revoke", Share: id}, 200)
	c.assertState(t, id, "revoked")
	c.act(t, c.host, resume, 403)
	c.act(t, c.recipient, request, 403)
}

func TestOfferPolicy(t *testing.T) {
	c := newCompany(t)
	offer := c.offer()
	offer.Recipient = c.host.Email
	c.act(t, c.recipient, offer, 403) // client cannot host
	offer.Recipient = c.other.Email
	c.act(t, c.host, offer, 403) // not a member
	for _, modify := range []func(*teams.Action){
		func(a *teams.Action) { a.Endpoint = "unknown" },
		func(a *teams.Action) { a.Tools = nil },
		func(a *teams.Action) { a.Tools = append(a.Tools, a.Tools[0]) },
		func(a *teams.Action) { a.Tools[0].Ceiling = "BYPASS" },
		func(a *teams.Action) { a.Tools[0].ReadOnlyAllowed = false },
		func(a *teams.Action) {
			a.Endpoint = "grai-prod"
			a.Tools[0].Mode = "BYPASS"
			a.Tools[0].Ceiling = "BYPASS"
		},
		func(a *teams.Action) { a.ExpiresAt = time.Now().Add(-time.Hour) },
		func(a *teams.Action) { a.ExpiresAt = time.Now().Add(91 * 24 * time.Hour) },
	} {
		offer = c.offer()
		modify(&offer)
		c.act(t, c.host, offer, 403)
	}
	if len(c.statusOf(t, c.host).Shares) != 0 {
		t.Fatal("invalid offers were persisted")
	}
}

func TestGrantEnds(t *testing.T) {
	for _, reason := range []string{"remove", "demote", "logout", "session expiry", "share expiry"} {
		t.Run(reason, func(t *testing.T) {
			c := newCompany(t)
			id := c.grant(t)
			c.assertState(t, id, "active")
			expected := "revoked"
			switch reason {
			case "remove":
				c.act(t, c.admin, teams.Action{Kind: "remove", Company: c.id, Email: c.recipient.Email}, 200)
				c.add(t, c.recipient, "client")
			case "demote":
				role := teams.Action{Kind: "role", Company: c.id, Email: c.host.Email, Role: "client"}
				c.act(t, c.admin, role, 200)
				role.Role = "host"
				c.act(t, c.admin, role, 200)
			case "logout":
				c.request(t, "/v1/logout", c.recipient.Token, nil, 200)
				c.nowTime = c.nowTime.Add(time.Minute)
				next := c.login(t, c.recipient.Email)
				status := c.statusOf(t, next)
				if len(status.Companies) != 1 || len(status.Shares) != 0 {
					t.Fatal("new device must retain membership without inheriting grants")
				}
			case "session expiry":
				if _, err := c.db.Exec("UPDATE hub_sessions SET expires=0 WHERE device=?", c.recipient.Device); err != nil {
					t.Fatal(err)
				}
				if _, _, allowed := c.active(id); allowed {
					t.Fatal("expired session allowed a call before cleanup")
				}
				c.expire(t.Context())
			case "share expiry":
				if _, err := c.db.Exec("UPDATE shares SET expires=0 WHERE id=?", id); err != nil {
					t.Fatal(err)
				}
				expected = "expired"
			}
			c.assertState(t, id, expected)
			c.act(t, c.host, teams.Action{Kind: "resume", Share: id}, 403)
		})
	}
}
