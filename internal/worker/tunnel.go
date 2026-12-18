package worker

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"golang.org/x/crypto/ssh"
)

// Tunnel carries the SSH settings from the connection schema. Secret values
// stay in the core until authentication.
type Tunnel struct {
	Host, Username string
	Port           int
	Credentials    struct{ Method, Certificate string }
	HostKeys       struct {
		Pinned     []string
		KnownHosts string
	}
	Docker struct{ Mode string }
}

func (t Tunnel) hostKey(_ string, _ net.Addr, key ssh.PublicKey) error {
	if strings.TrimSpace(t.HostKeys.KnownHosts) != "" {
		return forbidden
	}
	for _, line := range t.HostKeys.Pinned {
		trusted, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(line))
		if err == nil && len(rest) == 0 && bytes.Equal(key.Marshal(), trusted.Marshal()) {
			return nil
		}
	}
	return PublicError("SSH host key is not trusted.")
}
func (t Tunnel) auth(ctx context.Context, s Session) (ssh.AuthMethod, error) {
	secret := func(field string) (string, error) { return s.Secret(ctx, "/sshTunnel/credentials/"+field) }
	switch t.Credentials.Method {
	case "password":
		return ssh.PasswordCallback(func() (string, error) { return secret("password") }), nil
	case "privateKey":
		return ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
			raw, err := secret("privateKey")
			if err != nil {
				return nil, err
			}
			key, err := ssh.ParsePrivateKey([]byte(raw))
			if _, locked := err.(*ssh.PassphraseMissingError); locked {
				pass, err2 := secret("passphrase")
				if err2 != nil {
					return nil, err2
				}
				key, err = ssh.ParsePrivateKeyWithPassphrase([]byte(raw), []byte(pass))
			}
			if err != nil {
				return nil, forbidden
			}
			if cert := t.Credentials.Certificate; cert != "" {
				pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(cert))
				c, ok := pub.(*ssh.Certificate)
				if err != nil || !ok {
					return nil, forbidden
				}
				key, err = ssh.NewCertSigner(c, key)
				if err != nil {
					return nil, forbidden
				}
			}
			return []ssh.Signer{key}, nil
		}), nil
	}
	return nil, forbidden
}

type forwarded struct {
	net.Conn
	client *ssh.Client
	stop   func() bool
}

func (c *forwarded) Close() error {
	c.stop()
	defer c.client.Close()
	return c.Conn.Close()
}

func (t Tunnel) Dial(ctx context.Context, s Session, target string, g gpp.EgressGrant) (net.Conn, error) {
	host, _, err := checkEndpoint(target, g)
	if err != nil || t.Username == "" || t.Docker.Mode != "" && t.Docker.Mode != "off" {
		return nil, forbidden
	}
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil && !permitted(ip, g) {
		return nil, forbidden
	}
	if t.Port == 0 {
		t.Port = 22
	}
	auth, err := t.auth(ctx, s)
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	raw, err := Dial(ctx, addr, g)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	c, chans, requests, err := ssh.NewClientConn(raw, addr, &ssh.ClientConfig{User: t.Username, Auth: []ssh.AuthMethod{auth}, HostKeyCallback: t.hostKey})
	if err != nil {
		stop()
		raw.Close()
		return nil, forbidden
	}
	client := ssh.NewClient(c, chans, requests)
	conn, err := client.DialContext(ctx, "tcp", target)
	if err != nil {
		stop()
		client.Close()
		return nil, err
	}
	return &forwarded{conn, client, stop}, nil
}
