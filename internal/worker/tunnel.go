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
	Host, Username   string
	Port             int
	Credentials      SSHCredentials
	HostKeys         SSHHostKeys
	Docker           DockerTunnel
	LegacyAlgorithms bool
}

type forwarded struct {
	net.Conn
	client *ssh.Client
}

func (c *forwarded) Close() error {
	defer c.client.Close()
	return c.Conn.Close()
}

func (t Tunnel) Dial(ctx context.Context, s Session, target string, g gpp.EgressGrant) (net.Conn, error) {
	host, port, err := checkEndpoint(target, g)
	if err != nil || t.Username == "" {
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
	// A database driver can cancel its dial context immediately after
	// receiving a connection. As in net.Dialer, cancel only establishment.
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	h := SSHHost{Host: t.Host, Port: t.Port, Username: t.Username, Credentials: t.Credentials, HostKeys: t.HostKeys, LegacyAlgorithms: t.LegacyAlgorithms}
	var confirm gpp.TestConfirmation
	client, err := h.SSHClient(ctx, s, raw, "/sshTunnel/credentials", true, false, &confirm)
	if err != nil {
		if confirm.Kind == "host-key" && s.confirmTunnel != nil {
			s.confirmTunnel(confirm)
		}
		return nil, err
	}
	host, err = t.Docker.Resolve(ctx, client, host, g)
	if err != nil {
		client.Close()
		return nil, err
	}
	conn, err := client.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		client.Close()
		return nil, err
	}
	return &forwarded{conn, client}, nil
}
