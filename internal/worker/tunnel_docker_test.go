package worker

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"golang.org/x/crypto/ssh"
)

var bridgeID = strings.Repeat("d", 64)

func tunnelFixture(t *testing.T) (tunnelNetwork, tunnelContainer, gpp.EgressGrant) {
	t.Helper()
	var n tunnelNetwork
	n.ID, n.Driver, n.Scope, n.Name = bridgeID, "bridge", "local", "shop_db"
	n.IPAM.Config = append(n.IPAM.Config, struct{ Subnet string }{"172.18.0.0/16"})
	c := tunnelContainer{ID: strings.Repeat("c", 64), State: "running", Names: []string{"/shop-db-1"}, Labels: map[string]string{"com.docker.compose.service": "db"}}
	c.NetworkSettings.Networks = map[string]tunnelEndpoint{"shop_db": {NetworkID: n.ID, IPAddress: "172.18.0.8"}}
	return n, c, gpp.EgressGrant{Hosts: []string{"db", "127.0.0.1"}, TCP: []string{"db:5432"}, AllowPrivate: []string{"172.18.0.0/16", "127.0.0.0/8"}}
}

func TestDockerTunnelBoundary(t *testing.T) {
	n, c, g := tunnelFixture(t)
	for _, name := range []string{"db", "shop-db-1", "cccccccccccc"} {
		addr, e := n.address(name, []tunnelContainer{c}, g)
		if e != nil || addr != "172.18.0.8" {
			t.Fatal(name, addr, e)
		}
	}
	if _, e := n.address("db", []tunnelContainer{c, c}, g); e != dockerName {
		t.Fatal("ambiguous service")
	}
	c.Labels["com.docker.compose.oneoff"] = "True"
	if _, e := n.address("db", []tunnelContainer{c}, g); e != dockerName {
		t.Fatal("one-off service")
	}
	delete(c.Labels, "com.docker.compose.oneoff")
	if _, e := n.address("db", []tunnelContainer{c}, gpp.EgressGrant{}); e != dockerAddress {
		t.Fatal("ungranted private subnet")
	}
	for _, invalid := range []string{"127.0.0.1", "169.254.169.254", "172.19.0.3", "8.8.8.8", "::1", "db", "100.100.100.200"} {
		c.NetworkSettings.Networks["shop_db"] = tunnelEndpoint{IPAddress: invalid}
		if _, e := n.address("db", []tunnelContainer{c}, g); e != dockerAddress {
			t.Fatal(invalid)
		}
	}
	for _, mode := range []string{"cli", "api", "sudo"} {
		d := DockerTunnel{Mode: mode, Network: "shop_db", APIAddress: "[::1]:2375"}
		for _, bad := range []string{"localhost", "db.localhost", "127.0.0.1", "db?x", "db;echo", "::1"} {
			g.Hosts = append(g.Hosts, bad)
			if _, e := d.Resolve(t.Context(), nil, bad, g); e != dockerName {
				t.Fatalf("%s %v", bad, e)
			}
		}
		if _, e := d.Resolve(t.Context(), nil, "another", g); e != forbidden {
			t.Fatal("ungranted name")
		}
	}
	g.CorePorts = []int{4567}
	for _, bad := range []DockerTunnel{
		{"cli", "foo; echo", ""}, {"sudo", "../db", ""}, {"api", "shop_db", "localhost:0"},
		{"api", "shop_db", "127.0.0.1:4567"}, {"api", "shop_db", "10.0.0.1:2375"}, {"api", "shop_db", "127.0.0.1:99999"},
		{"api", "shop_db", "localhost:22/path"}, {"exec", "shop_db", ""},
	} {
		if bad.valid(g) {
			t.Fatal("unexpected Docker access", bad)
		}
	}
}

// The fixture answers exactly two Docker GETs on a real SSH transport, then
// accepts only a direct-tcpip channel to the selected bridge address and port.
func TestDockerTunnelOverSSH(t *testing.T) {
	for _, mode := range []string{"cli", "sudo", "api", "untrusted"} {
		t.Run(mode, func(t *testing.T) {
			n, c, g := tunnelFixture(t)
			server, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer server.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			_, private, e := ed25519.GenerateKey(rand.Reader)
			if e != nil {
				t.Fatal(e)
			}
			key, e := ssh.NewSignerFromKey(private)
			if e != nil {
				t.Fatal(e)
			}
			cfg := &ssh.ServerConfig{PasswordCallback: func(md ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
				if md.User() != "fixture" || string(p) != "secret" {
					return nil, sshLogin
				}
				return nil, nil
			}}
			cfg.AddHostKey(key)
			done := make(chan struct{})
			go func() {
				defer close(done)
				sock, e := server.Accept()
				if e != nil {
					return
				}
				defer sock.Close()
				deadline, _ := ctx.Deadline()
				sock.SetDeadline(deadline)
				conn, channels, reqs, e := ssh.NewServerConn(sock, cfg)
				if e != nil {
					if mode != "untrusted" {
						t.Error(e)
					}
					return
				}
				defer conn.Close()
				go ssh.DiscardRequests(reqs)
				step := 0
				for next := range channels {
					if next.ChannelType() == "direct-tcpip" {
						var dest struct {
							Host       string
							Port       uint32
							Origin     string
							OriginPort uint32
						}
						if ssh.Unmarshal(next.ExtraData(), &dest) != nil {
							t.Error("bad destination")
							return
						}
						if step == 2 {
							if dest.Host != "172.18.0.8" || dest.Port != 5432 {
								t.Errorf("wrong target %+v", dest)
								return
							}
							ch, _, e := next.Accept()
							if e != nil {
								t.Error(e)
								return
							}
							ch.Write([]byte("ok"))
							ch.Close()
							step++
							continue
						}
						if mode != "api" || dest.Host != "127.0.0.1" || dest.Port != 2375 {
							t.Error("unexpected API address")
							return
						}
					} else if next.ChannelType() != "session" || mode == "api" {
						t.Error(next.ChannelType())
						return
					}
					ch, reqs, e := next.Accept()
					if e != nil {
						t.Error(e)
						return
					}
					if mode != "api" {
						req := <-reqs
						var payload struct{ Command string }
						want := "docker system dial-stdio"
						if mode == "sudo" {
							want = "sudo -n " + want
						}
						if req == nil || req.Type != "exec" || ssh.Unmarshal(req.Payload, &payload) != nil || payload.Command != want {
							t.Error("unexpected SSH command")
							return
						}
						req.Reply(true, nil)
					}
					req, e := http.ReadRequest(bufio.NewReader(ch))
					if e != nil || req.Method != "GET" || req.Host != "localhost" || req.ContentLength != 0 {
						t.Error("unexpected Docker request", e)
						return
					}
					var data []byte
					switch step {
					case 0:
						if req.URL.Path != "/networks/shop_db" {
							t.Error(req.URL)
							return
						}
						data, _ = json.Marshal(n)
					case 1:
						if req.URL.Path != "/containers/json" || req.URL.Query().Get("filters") != "{\"network\":[\""+bridgeID+"\"]}" {
							t.Error(req.URL)
							return
						}
						data, _ = json.Marshal([]tunnelContainer{c})
					default:
						t.Error("extra Docker request")
						return
					}
					fmt.Fprintf(ch, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(data))
					ch.Write(data)
					ch.Close()
					step++
				}
				if step != 3 {
					t.Error("incomplete channel exchange", step)
				}
			}()
			host, port, _ := net.SplitHostPort(server.Addr().String())
			pn, _ := strconv.Atoi(port)
			g.TCP = append(g.TCP, server.Addr().String())
			cfgTunnel := Tunnel{Host: host, Port: pn, Username: "fixture", Credentials: SSHCredentials{Method: "password"}, Docker: DockerTunnel{Mode: mode, Network: "shop_db", APIAddress: "127.0.0.1:2375"}}
			if mode != "untrusted" {
				cfgTunnel.HostKeys.Pinned = []string{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key.PublicKey())))}
			} else {
				cfgTunnel.Docker.Mode = "cli"
			}
			session := Session{Secret: func(_ context.Context, ptr string) (string, error) {
				if ptr != "/sshTunnel/credentials/password" || mode == "untrusted" {
					t.Error("unexpected secret retrieval")
					return "", sshTrust
				}
				return "secret", nil
			}}
			var confirm gpp.TestConfirmation
			session.confirmTunnel = func(v gpp.TestConfirmation) { confirm = v }
			dialCtx, finishDial := context.WithCancel(ctx)
			conn, e := cfgTunnel.Dial(dialCtx, session, net.JoinHostPort("db", "5432"), g)
			finishDial()
			if mode == "untrusted" {
				if conn != nil || e != sshTrust || confirm.Kind != "host-key" || !strings.Contains(string(confirm.ConfigPatch), "pinned") {
					t.Fatal("untrusted SSH host", e)
				}
			} else {
				if e != nil {
					t.Fatal(e)
				}
				if confirm.Kind != "" {
					t.Fatal("trusted host prompted again")
				}
				b := make([]byte, 2)
				_, e = io.ReadFull(conn, b)
				conn.Close()
				if e != nil || string(b) != "ok" {
					t.Fatal("forward", e)
				}
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}
