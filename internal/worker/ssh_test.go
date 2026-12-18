package worker

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"github.com/gaterook/grai/internal/gpp"
	"golang.org/x/crypto/ssh"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSSHHostTrust(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2222}
	h := SSHHost{Host: "fixture.invalid", Port: 2222}
	var confirm gpp.TestConfirmation
	if h.verify(key, addr, &confirm, true) == nil || confirm.Kind != "host-key" || !strings.Contains(string(confirm.ConfigPatch), "jump") {
		t.Fatal("untrusted key")
	}
	h.HostKeys.KnownHosts = "[fixture.invalid]:2222 " + line
	if err := h.verify(key, addr, nil, false); err != nil {
		t.Fatal(err)
	}
	h.Port = 22
	if h.verify(key, addr, nil, false) == nil {
		t.Fatal("wrong SSH port")
	}
	h.HostKeys.Pinned = []string{line}
	if err := h.verify(key, addr, nil, false); err != nil {
		t.Fatal(err)
	}
	h.HostKeys.KnownHosts = "@revoked fixture.invalid " + line
	if h.verify(key, addr, nil, false) == nil {
		t.Fatal("revoked key")
	}
}

func TestLegacySSHIsPerConnection(t *testing.T) {
	for _, legacy := range []bool{false, true, false} {
		var cfg ssh.ClientConfig
		ConfigureTunnelAlgorithms(&cfg, legacy)
		for _, a := range []struct {
			list  []string
			value string
		}{
			{cfg.KeyExchanges, ssh.InsecureKeyExchangeDH14SHA1},
			{cfg.Ciphers, ssh.InsecureCipherAES128CBC},
			{cfg.MACs, ssh.HMACSHA1},
			{cfg.HostKeyAlgorithms, ssh.KeyAlgoRSA},
		} {
			if slices.Contains(a.list, a.value) != legacy || a.list[0] == a.value {
				t.Errorf("legacy=%t %s %v", legacy, a.value, a.list)
			}
		}
		pinned := ssh.ClientConfig{HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}}
		ConfigureTunnelAlgorithms(&pinned, legacy)
		if !slices.Equal(pinned.HostKeyAlgorithms, []string{ssh.KeyAlgoED25519}) {
			t.Fatal("added unpinned host type")
		}
	}
}

func TestSSHCompatibilityHandshake(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	host := SSHHost{Host: "127.0.0.1", Username: "test", Credentials: SSHCredentials{Method: "password"}, HostKeys: SSHHostKeys{Pinned: []string{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))}}}
	for _, legacy := range []bool{false, true} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		host.Port = listener.Addr().(*net.TCPAddr).Port
		host.LegacyAlgorithms = legacy
		done := make(chan error, 1)
		go func() {
			c, err := listener.Accept()
			if err != nil {
				done <- err
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			cfg := ssh.ServerConfig{Config: ssh.Config{Ciphers: []string{ssh.InsecureCipherAES128CBC}, MACs: []string{ssh.HMACSHA1}}, PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
				if string(pw) != "fixture" {
					return nil, sshLogin
				}
				return nil, nil
			}}
			cfg.AddHostKey(signer)
			conn, _, _, err := ssh.NewServerConn(c, &cfg)
			if err == nil {
				conn.Close()
			}
			done <- err
		}()
		c, err := net.Dial("tcp", host.Address())
		if err != nil {
			t.Fatal(err)
		}
		reads := 0
		s := Session{Secret: func(context.Context, string) (string, error) { reads++; return "fixture", nil }}
		client, err := host.SSHClient(t.Context(), s, c, "/credentials", false, false, nil)
		if client != nil {
			client.Close()
		}
		serverErr := <-done
		if (err == nil) != legacy || (serverErr == nil) != legacy || (reads > 0) != legacy {
			t.Fatalf("legacy=%t config: client=%v server=%v reads=%d", legacy, err, serverErr, reads)
		}
	}
}
