package worker

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"golang.org/x/crypto/ssh"
)

// DockerTunnel resolves an authorized host on the SSH server. Each lookup
// uses a fresh address from a local bridge. No container environment, logs
// or command are requested, and no configuration field enters a shell.
type DockerTunnel struct{ Mode, Network, APIAddress string }

const (
	dockerSettings = PublicError("Choose a Docker bridge network and a valid Docker access mode for the SSH tunnel.")
	dockerLookup   = PublicError("Could not read Docker networks or containers through the SSH tunnel.")
	dockerName     = PublicError("Choose a container name, Compose service or short ID belonging to one running container on the selected Docker bridge.")
	dockerAddress  = PublicError("The container address is outside the selected Docker network or connection grant.")
)

var (
	dockerIdentifier = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$")
	dockerID         = regexp.MustCompile("^[a-f0-9]{64}$")
	dockerAPI        = regexp.MustCompile("^(localhost|127[.]0[.]0[.]1|\\[::1\\]):[0-9]{1,5}$")
)

type tunnelNetwork struct {
	ID, Name, Driver, Scope string
	IPAM                    struct{ Config []struct{ Subnet string } }
}
type tunnelEndpoint struct{ IPAddress, GlobalIPv6Address, NetworkID string }
type tunnelContainer struct {
	ID, State       string
	Names           []string
	Labels          map[string]string
	NetworkSettings struct{ Networks map[string]tunnelEndpoint }
}

func (d DockerTunnel) valid(g gpp.EgressGrant) bool {
	if !dockerIdentifier.MatchString(d.Network) {
		return false
	}
	switch d.Mode {
	case "cli", "sudo":
		return true
	case "api":
		if !dockerAPI.MatchString(d.APIAddress) {
			return false
		}
		_, p, e := net.SplitHostPort(d.APIAddress)
		n, err := strconv.Atoi(p)
		return e == nil && err == nil && n > 0 && n <= 65535 && !slices.Contains(g.CorePorts, n)
	}
	return false
}

// Resolve returns the bridge address of a previously authorized host. The
// caller keeps the granted target port and verifies TLS against the original
// hostname. The API proxy itself is confined to the SSH server's loopback.
func (d DockerTunnel) Resolve(ctx context.Context, client *ssh.Client, host string, g gpp.EgressGrant) (string, error) {
	if d.Mode == "" || d.Mode == "off" {
		return host, nil
	}
	if !d.valid(g) {
		return "", dockerSettings
	}
	if !slices.ContainsFunc(g.Hosts, func(v string) bool { return strings.EqualFold(v, host) }) {
		return "", forbidden
	}
	name := strings.TrimSuffix(strings.ToLower(host), ".")
	if _, e := netip.ParseAddr(name); e == nil || name == "localhost" || strings.HasSuffix(name, ".localhost") || !dockerIdentifier.MatchString(name) {
		return "", dockerName
	}
	var network tunnelNetwork
	if err := d.get(ctx, client, "/networks/"+d.Network, &network); err != nil {
		return "", err
	}
	if !dockerIdentifier.MatchString(network.Name) || network.Driver != "bridge" || network.Scope != "" && network.Scope != "local" ||
		network.ID != "" && !dockerID.MatchString(network.ID) ||
		network.Name != d.Network && (len(d.Network) < 12 || !strings.HasPrefix(network.ID, d.Network)) {
		return "", dockerSettings
	}
	id := network.ID
	if id == "" {
		id = network.Name
	}
	filters, _ := json.Marshal(map[string][]string{"network": {id}})
	var running []tunnelContainer
	if err := d.get(ctx, client, "/containers/json?filters="+url.QueryEscape(string(filters)), &running); err != nil {
		return "", err
	}
	return network.address(name, running, g)
}

func (n tunnelNetwork) address(name string, running []tunnelContainer, g gpp.EgressGrant) (string, error) {
	var match *tunnelEndpoint
	for _, c := range running {
		endpoint, ok := c.NetworkSettings.Networks[n.Name]
		if !ok || c.State != "running" {
			continue
		}
		if !(len(c.Names) > 0 && strings.EqualFold(name, strings.TrimPrefix(c.Names[0], "/")) ||
			!strings.EqualFold(c.Labels["com.docker.compose.oneoff"], "true") && strings.EqualFold(name, c.Labels["com.docker.compose.service"]) ||
			len(name) == 12 && dockerID.MatchString(c.ID) && strings.HasPrefix(c.ID, name)) {
			continue
		}
		if match != nil {
			return "", dockerName
		}
		if endpoint.NetworkID != "" && n.ID != "" && endpoint.NetworkID != n.ID {
			return "", dockerAddress
		}
		match = &endpoint
	}
	if match == nil {
		return "", dockerName
	}
	addr := match.IPAddress
	if addr == "" {
		addr = match.GlobalIPv6Address
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil || ip.Unmap().IsLoopback() || !permitted(ip, g) {
		return "", dockerAddress
	}
	hasSubnet := false
	for _, c := range n.IPAM.Config {
		if c.Subnet == "" {
			continue
		}
		hasSubnet = true
		prefix, e := netip.ParsePrefix(c.Subnet)
		if e == nil && prefix.Contains(ip) {
			return ip.String(), nil
		}
	}
	if !hasSubnet && ip.Unmap().IsPrivate() {
		return ip.String(), nil
	}
	return "", dockerAddress
}

// Only the two read-only API requests above are supported. Use a single
// channel per request with no redirects, local sockets or HTTP proxy.
func (d DockerTunnel) get(ctx context.Context, client *ssh.Client, path string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { client.Close() })
	defer stop()
	var r io.Reader
	var w io.Writer
	switch d.Mode {
	case "api":
		c, e := client.DialContext(ctx, "tcp", d.APIAddress)
		if e != nil {
			return dockerLookup
		}
		defer c.Close()
		r, w = c, c
	case "cli", "sudo":
		cmd := "docker system dial-stdio"
		if d.Mode == "sudo" {
			cmd = "sudo -n docker system dial-stdio"
		}
		s, e := client.NewSession()
		if e != nil {
			return dockerLookup
		}
		defer s.Close()
		if w, e = s.StdinPipe(); e != nil {
			return dockerLookup
		}
		if r, e = s.StdoutPipe(); e != nil {
			return dockerLookup
		}
		if e = s.Start(cmd); e != nil {
			return dockerLookup
		}
	default:
		return dockerSettings
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost"+path, nil)
	if e != nil {
		return dockerLookup
	}
	req.Close = true
	if req.Write(w) != nil {
		return dockerLookup
	}
	const maxBody = 4 << 20
	source := &io.LimitedReader{R: r, N: 64 << 10}
	res, e := http.ReadResponse(bufio.NewReader(source), req)
	if e != nil {
		return dockerLookup
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.ContentLength > maxBody || res.Header.Get("Content-Encoding") != "" {
		return dockerLookup
	}
	source.N = maxBody + 1 + (64 << 10)
	data, e := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	if e != nil || len(data) > maxBody || json.Unmarshal(data, out) != nil {
		return dockerLookup
	}
	return nil
}
