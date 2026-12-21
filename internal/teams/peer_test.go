package teams

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/turn/v5"
	"github.com/pion/webrtc/v4"
	"golang.org/x/crypto/nacl/box"
)

func makePeerAccount(t *testing.T) *Account {
	t.Helper()
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &Account{Device: hex.EncodeToString(pub[:]), Private: *priv, Server: "http://127.0.0.1"}
}

func localTURN(t *testing.T) webrtc.ICEServer {
	t.Helper()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	const user, password, realm = "peer", "test-password", "grai.test"
	server, err := turn.NewServer(turn.ServerConfig{
		Realm: realm,
		AuthHandler: func(req *turn.RequestAttributes) (string, []byte, bool) {
			return req.Username, turn.GenerateAuthKey(user, realm, password), req.Username == user
		},
		PacketConnConfigs: []turn.PacketConnConfig{{PacketConn: udp, RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{
			RelayAddress: net.ParseIP("127.0.0.1"), Address: "127.0.0.1",
		}}},
	})
	if err != nil {
		_ = udp.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return webrtc.ICEServer{URLs: []string{"turn:" + udp.LocalAddr().String() + "?transport=udp"}, Username: user, Credential: password}
}

func TestPeerRoutes(t *testing.T) {
	for _, route := range []string{"direct", "turn"} {
		t.Run(route, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			cfg := webrtc.Configuration{ICEServers: []webrtc.ICEServer{localTURN(t)}}
			if route == "turn" {
				cfg.ICETransportPolicy = webrtc.ICETransportPolicyRelay
			}
			a, b := makePeerAccount(t), makePeerAccount(t)
			client, err := a.connectPeer(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer client.cancel()
			host, err := b.connectPeer(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer host.cancel()
			const id = "123456789abcdef0123456789abcdef0"
			signal := func(sender, receiver *peerLink, who, other *Account, kind webrtc.SDPType) {
				t.Helper()
				x, err := sender.signal(who, other.Device, id, "conn", kind == webrtc.SDPTypeAnswer)
				if err != nil {
					t.Fatal(err)
				}
				msg, err := other.Open(who.Device, kind.String(), x)
				if err != nil {
					t.Fatal(err)
				}
				if err = receiver.remote(msg, kind); err != nil {
					t.Fatal(err)
				}
			}
			signal(client, host, a, b, webrtc.SDPTypeOffer)
			signal(host, client, b, a, webrtc.SDPTypeAnswer)
			chA, err := client.channel()
			if err != nil {
				t.Fatal(err)
			}
			defer chA.Close()
			chB, err := host.channel()
			if err != nil {
				t.Fatal(err)
			}
			defer chB.Close()
			pair, err := client.pc.SCTP().Transport().ICETransport().GetSelectedCandidatePair()
			if err != nil || pair == nil {
				t.Fatalf("no path: %v", err)
			}
			relayed := pair.Local.Typ == webrtc.ICECandidateTypeRelay || pair.Remote.Typ == webrtc.ICECandidateTypeRelay
			if relayed != (route == "turn") {
				t.Fatalf("%s: %v", route, pair)
			}
			if client.route() != route || host.route() != route {
				t.Fatalf("wrong observed route for %s on one or both devices", route)
			}
			data := bytes.Repeat([]byte("private-result"), 10000)
			done := make(chan error, 1)
			go func() { done <- writeEnvelope(chB, data) }()
			got, err := readEnvelope(chA)
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("read %d bytes: %v", len(got), err)
			}
			if err = <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPeerRejectsArbitraryTURNEndpoints(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"servers":[{"urls":["turn:turn.gaterook.com.attacker.test:3478?transport=tcp"]}]}`))
	}))
	defer ts.Close()
	a := Account{Server: ts.URL}
	if _, err := a.peerConfig(t.Context(), "conn"); err == nil {
		t.Fatal("accepted arbitrary ICE server")
	}
}

// Legacy paths are selected only before a tool is sent. A failed offer or
// invalid answer never causes another request containing the tool payload.
func TestPeerCompatibility(t *testing.T) {
	for _, scenario := range []string{"old hub", "old host", "busy", "invalid answer", "denied"} {
		t.Run(scenario, func(t *testing.T) {
			caller, host := makePeerAccount(t), makePeerAccount(t)
			var signals, legacy atomic.Int32
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/ice":
					switch scenario {
					case "old hub":
						w.WriteHeader(http.StatusNotFound)
					case "denied":
						w.WriteHeader(http.StatusForbidden)
					default:
						_, _ = w.Write([]byte(`{"servers":[]}`))
					}
				case "/v1/call":
					var x Envelope
					if err := json.NewDecoder(r.Body).Decode(&x); err != nil {
						t.Error(err)
						return
					}
					if x.Signal {
						signals.Add(1)
						if _, err := host.Open(caller.Device, "offer", x); err != nil {
							t.Error(err)
						}
						switch scenario {
						case "old host":
							w.WriteHeader(http.StatusConflict)
						case "busy":
							w.WriteHeader(http.StatusServiceUnavailable)
						default:
							_ = json.NewEncoder(w).Encode(x)
						}
						return
					}
					legacy.Add(1)
					m, err := host.Open(caller.Device, "call", x)
					if err != nil {
						t.Error(err)
						return
					}
					m.Direction = "result"
					reply, err := host.seal(caller.Device, m)
					if err != nil {
						t.Error(err)
						return
					}
					_ = json.NewEncoder(w).Encode(reply)
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
				}
			}))
			defer ts.Close()
			caller.Server = ts.URL
			raw, err := caller.Call(t.Context(), "grant", host.Device, json.RawMessage(`{"tool":"echo"}`))
			if scenario == "old hub" || scenario == "old host" {
				if caller.LastRoute("grant") != "http" {
					t.Fatal("missing legacy route")
				}
				if err != nil || string(raw) != `{"tool":"echo"}` || legacy.Load() != 1 {
					t.Fatalf("legacy call: %s, %v, attempts %d", raw, err, legacy.Load())
				}
			} else if err == nil || legacy.Load() != 0 || caller.LastRoute("grant") != "" {
				t.Fatalf("unexpected retry: %s, %v, attempts %d", raw, err, legacy.Load())
			}
			if (signals.Load() == 0) != (scenario == "old hub" || scenario == "denied") || signals.Load() > 1 {
				t.Fatalf("unexpected offers: %d", signals.Load())
			}
		})
	}
}

func TestRouteIsLocalToTheAccountSession(t *testing.T) {
	host, client := makePeerAccount(t), makePeerAccount(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		share := Share{ID: "grant", Route: "turn"}
		switch r.URL.Path {
		case "/v1/status":
			_ = json.NewEncoder(w).Encode(Status{Device: host.Device, Shares: []Share{share}})
		case "/v1/check":
			_ = json.NewEncoder(w).Encode(share)
		case "/v1/reply":
			_, _ = w.Write([]byte("{}"))
		default:
			t.Error("unexpected path", r.URL.Path)
		}
	}))
	defer ts.Close()
	host.Server = ts.URL
	if status, err := host.Status(t.Context()); err != nil || len(status.Shares) != 1 || status.Shares[0].Route != "" {
		t.Fatal("trusted a directory route in status", err)
	}
	if x, err := host.CheckCall(t.Context(), "call", "grant"); err != nil || x.Route != "" {
		t.Fatal("trusted a directory route during authorization", err)
	}
	if err := host.Reply(t.Context(), client.Device, Message{ID: "call", Share: "grant"}, json.RawMessage("{}")); err != nil {
		t.Fatal(err)
	}
	if host.LastRoute("grant") != "http" || host.LastRoute("other") != "" || client.LastRoute("grant") != "" {
		t.Fatal("route must belong only to the observed grant and device")
	}
	raw, err := json.Marshal(host)
	var restored Account
	if err != nil || json.Unmarshal(raw, &restored) != nil || restored.LastRoute("grant") != "" {
		t.Fatal("route must not survive a restart")
	}
}
