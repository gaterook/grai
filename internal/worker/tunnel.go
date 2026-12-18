package worker

import (
	"context"
	"net"
	"net/netip"
	"strconv"

	"github.com/gaterook/grai/internal/gpp"
	"golang.org/x/crypto/ssh"
)

// Tunnel carries the SSH settings from the connection schema. Secret values
// stay in the core until authentication.
type Tunnel struct {
	Host, Username string
	Port           int
	Credentials    SSHCredentials
	HostKeys       SSHHostKeys
	Docker         struct{ Mode string }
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
	addr := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	raw, err := Dial(ctx, addr, g)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	h := SSHHost{Host: t.Host, Port: t.Port, Username: t.Username, Credentials: t.Credentials, HostKeys: t.HostKeys}
	client, err := h.SSHClient(ctx, s, raw, "/sshTunnel/credentials", true, false, nil)
	if err != nil {
		stop()
		return nil, err
	}
	conn, err := client.DialContext(ctx, "tcp", target)
	if err != nil {
		stop()
		client.Close()
		return nil, err
	}
	return &forwarded{conn, client, stop}, nil
}
