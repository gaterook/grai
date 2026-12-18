package worker

import (
	"crypto/ed25519"
	"crypto/rand"
	"github.com/gaterook/grai/internal/gpp"
	"golang.org/x/crypto/ssh"
	"net"
	"strings"
	"testing"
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
