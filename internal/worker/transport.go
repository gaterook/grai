package worker

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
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
)

var pineconeData = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,127}\.svc\.[a-z0-9][a-z0-9.-]{0,127}\.pinecone\.io$`)

var awsService = regexp.MustCompile("^(?:[a-z0-9][a-z0-9-]{0,62}[.])+(?:amazonaws[.]com(?:[.]cn)?|api[.]aws|api[.]amazonwebservices[.]com[.]cn)$")
var awsRuntime = regexp.MustCompile("^runtime[.]sagemaker[.][a-z0-9-]+[.]amazonaws[.]com(?:[.]cn)?$")
var stsGrant = regexp.MustCompile("^sts[.][a-z0-9-]+[.]amazonaws[.]com(?:[.]cn)?:443$")
var googleService = regexp.MustCompile(`^([a-z0-9][a-z0-9-]{0,62}\.)+googleapis\.com$`)
var googleWorkload = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}\.(?:[a-z0-9-]+\.)?(?:run\.app|cloudfunctions\.net)$`)

var bucketLabel = regexp.MustCompile("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")

// Permit virtual buckets only below the configured S3 endpoint. Pinecone
// data hosts are restricted to the service namespace and public addresses.
func httpGrant(c gpp.ConnectionConfig, grant gpp.EgressGrant, address string) gpp.EgressGrant {
	if c.Type == "aws" {
		host, port, e := net.SplitHostPort(address)
		if e != nil || !slices.ContainsFunc(grant.TCP, stsGrant.MatchString) || !(port == "443" && awsService.MatchString(host) || port == "8443" && awsRuntime.MatchString(host)) {
			return gpp.EgressGrant{}
		}
		return gpp.EgressGrant{Hosts: []string{host}, TCP: []string{address}, CorePorts: grant.CorePorts}
	}
	if c.Type == "azure" {
		host, port, err := net.SplitHostPort(address)
		if err != nil || port != "443" {
			return gpp.EgressGrant{}
		}
		if slices.Contains(grant.TCP, address) {
			return grant
		}
		var cfg struct{ Cloud string }
		if json.Unmarshal(c.Config, &cfg) != nil || !azureDataHost(cfg.Cloud, host, grant) {
			return gpp.EgressGrant{}
		}
		return gpp.EgressGrant{Hosts: []string{host}, TCP: []string{address}, CorePorts: grant.CorePorts}
	}
	if c.Type == "gcp" {
		host, port, err := net.SplitHostPort(address)
		if err != nil || port != "443" || !slices.Contains(grant.TCP, "www.googleapis.com:443") {
			return gpp.EgressGrant{}
		}
		if googleService.MatchString(host) || googleWorkload.MatchString(host) {
			return gpp.EgressGrant{Hosts: []string{host}, TCP: []string{address}, CorePorts: grant.CorePorts}
		}
	}
	if c.Type == "s3" {
		var cfg struct {
			Endpoint, Region string
			PathStyle        bool
		}
		if json.Unmarshal(c.Config, &cfg) != nil {
			return gpp.EgressGrant{}
		}
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return gpp.EgressGrant{}
		}
		base, def := "", "443"
		if cfg.Endpoint != "" {
			u, err := url.Parse(cfg.Endpoint)
			if err != nil || u.User != nil || u.Hostname() == "" {
				return gpp.EgressGrant{}
			}
			base = u.Hostname()
			if u.Scheme == "http" {
				def = "80"
			}
			if u.Port() != "" {
				def = u.Port()
			}
		} else {
			if cfg.Region == "" {
				cfg.Region = "us-east-1"
			}
			base = "s3." + cfg.Region + ".amazonaws.com"
			if strings.HasPrefix(cfg.Region, "cn-") {
				base += ".cn"
			}
		}
		if port != def {
			return gpp.EgressGrant{}
		}
		if _, _, e := checkEndpoint(net.JoinHostPort(base, def), grant); e != nil {
			return gpp.EgressGrant{}
		}
		if strings.EqualFold(host, base) {
			return grant
		}
		bucket, ok := strings.CutSuffix(strings.ToLower(host), "."+strings.ToLower(base))
		if !ok || cfg.PathStyle || !bucketLabel.MatchString(bucket) || strings.Contains(bucket, "..") {
			return gpp.EgressGrant{}
		}
		return gpp.EgressGrant{Hosts: []string{host}, TCP: []string{address}, CorePorts: grant.CorePorts, AllowPrivate: grant.AllowPrivate}
	}
	if c.Type != "pinecone" {
		return grant
	}
	host, port, err := net.SplitHostPort(address)
	host = strings.ToLower(host)
	if err != nil || port != "443" || !slices.Contains(grant.TCP, "api.pinecone.io:443") ||
		host != "api.pinecone.io" && !pineconeData.MatchString(host) {
		return gpp.EgressGrant{}
	}
	return gpp.EgressGrant{Hosts: []string{host}, TCP: []string{address}, CorePorts: grant.CorePorts}
}

const forbidden = PublicError("Destination is outside the connection grant.")

func permitted(ip netip.Addr, grant gpp.EgressGrant) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" || (!ip.IsGlobalUnicast() && !ip.IsLoopback()) || ip.IsLinkLocalUnicast() || ip == netip.MustParseAddr("100.100.100.200") || ip == netip.MustParseAddr("fd00:ec2::254") {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
		for _, s := range grant.AllowPrivate {
			if p, err := netip.ParsePrefix(s); err == nil && p.Contains(ip) {
				return true
			}
		}
		return false
	}
	return true
}

func checkEndpoint(address string, g gpp.EgressGrant) (string, string, error) {
	host, port, err := net.SplitHostPort(address)
	n, e := strconv.Atoi(port)
	if err != nil || e != nil || n <= 0 || n > 65535 || slices.Contains(g.CorePorts, n) || !slices.ContainsFunc(g.Hosts, func(h string) bool { return strings.EqualFold(host, h) }) {
		return "", "", forbidden
	}
	if !slices.ContainsFunc(g.TCP, func(entry string) bool { return strings.EqualFold(entry, address) }) && (n != 80 && n != 443 || slices.ContainsFunc(g.TCP, func(entry string) bool { h, _, _ := net.SplitHostPort(entry); return strings.EqualFold(host, h) })) {
		return "", "", forbidden
	}
	return host, port, nil
}

// Dial only an IP checked against this call's grant. The HTTP transport keeps
// the original hostname for SNI and certificate validation.
func Dial(ctx context.Context, address string, g gpp.EgressGrant) (net.Conn, error) {
	return dial(ctx, address, g, false)
}
func dial(ctx context.Context, address string, g gpp.EgressGrant, privateOnly bool) (net.Conn, error) {
	host, port, err := checkEndpoint(address, g)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, forbidden
	}
	for _, ip := range ips {
		if !permitted(ip, g) || privateOnly && !ip.Unmap().IsPrivate() && !ip.Unmap().IsLoopback() {
			return nil, forbidden
		}
	}
	var dialer net.Dialer
	for _, ip := range ips {
		var c net.Conn
		c, err = dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.Unmap().String(), port))
		if err == nil {
			return c, nil
		}
	}
	return nil, err
}

func transport(ctx context.Context, c gpp.ConnectionConfig, g gpp.EgressGrant, s Session) func(*http.Request) (*http.Response, error) {
	var config struct {
		CACertificate string
		Advanced      struct{ CACertificate string }
		SSHTunnel     Tunnel
	}
	configErr := json.Unmarshal(c.Config, &config)
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	ca := strings.TrimSpace(config.CACertificate)
	if ca == "" {
		ca = strings.TrimSpace(config.Advanced.CACertificate)
	}
	if ca != "" {
		tlsConfig.RootCAs = x509.NewCertPool()
		if !tlsConfig.RootCAs.AppendCertsFromPEM([]byte(ca)) {
			configErr = PublicError("Invalid CA certificate.")
		}
	}
	connectTimeout := time.Duration(0)
	if c.Type == "http" {
		var cfg struct {
			BaseURLs []string
			Advanced struct{ ConnectTimeoutSeconds int }
			TLS      struct {
				CACertificates, MinVersion string
				Pins                       []string
			}
		}
		cfg.Advanced.ConnectTimeoutSeconds = 5
		if json.Unmarshal(c.Config, &cfg) != nil || config.SSHTunnel.Host != "" || ca != "" || cfg.Advanced.ConnectTimeoutSeconds < 1 || cfg.Advanced.ConnectTimeoutSeconds > 30 {
			configErr = forbidden
		}
		connectTimeout = time.Duration(cfg.Advanced.ConnectTimeoutSeconds) * time.Second
		if cfg.TLS.MinVersion == "TLSv1.3" {
			tlsConfig.MinVersion = tls.VersionTLS13
		}
		if cfg.TLS.CACertificates != "" {
			roots, err := x509.SystemCertPool()
			if err != nil || !roots.AppendCertsFromPEM([]byte(cfg.TLS.CACertificates)) {
				configErr = forbidden
			} else {
				tlsConfig.RootCAs = roots
			}
		}
		if len(cfg.TLS.Pins) > 0 {
			for _, pin := range cfg.TLS.Pins {
				data, e := base64.StdEncoding.DecodeString(strings.TrimPrefix(pin, "sha256/"))
				if !strings.HasPrefix(pin, "sha256/") || e != nil || len(data) != 32 {
					configErr = forbidden
				}
			}
			tlsConfig.VerifyConnection = func(cs tls.ConnectionState) error {
				// TLS verifies names and trust first. The configured resource pins are
				// additional constraints and do not apply to a separate OAuth issuer.
				if cs.ServerName != "" && !slices.ContainsFunc(cfg.BaseURLs, func(b string) bool {
					u, e := url.Parse(b)
					return e == nil && strings.EqualFold(u.Hostname(), cs.ServerName)
				}) {
					return nil
				}
				for _, chain := range cs.VerifiedChains {
					for _, cert := range chain {
						sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
						if slices.Contains(cfg.TLS.Pins, "sha256/"+base64.StdEncoding.EncodeToString(sum[:])) {
							return nil
						}
					}
				}
				return forbidden
			}
		}
	}
	// Keep transparent gzip. Every reader caps the inflated bytes, and
	// workers/internal/jsonbudget bounds what a body may decode into.
	// DisableCompression would multiply the transfer of large answers and still
	// not stop an uncompressed answer of the same size.
	t := &http.Transport{
		TLSClientConfig: tlsConfig, DisableKeepAlives: true, TLSHandshakeTimeout: 10 * time.Second,
		MaxResponseHeaderBytes: 1 << 20,
		DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
			if c.Type == "http" {
				dctx, cancel := context.WithTimeout(ctx, connectTimeout)
				defer cancel()
				return Dial(dctx, address, g)
			}
			if config.SSHTunnel.Host != "" {
				return config.SSHTunnel.Dial(ctx, s, address, g)
			}
			if c.Type == "clickhouse" {
				var options struct{ Options struct{ TLS *bool } }
				if json.Unmarshal(c.Config, &options) != nil {
					return nil, forbidden
				}
				if options.Options.TLS != nil && !*options.Options.TLS {
					return dial(ctx, address, g, true)
				}
			}
			return Dial(ctx, address, httpGrant(c, g, address))
		},
	}
	// Use RoundTrip directly. No redirects, proxy environment or replay of an
	// ambiguous write. Each transport belongs to one call, including its secrets.
	return func(r *http.Request) (*http.Response, error) {
		if configErr != nil || r == nil || r.URL == nil || r.URL.User != nil || r.Host != "" && r.Host != r.URL.Host || r.URL.Scheme != "http" && r.URL.Scheme != "https" {
			return nil, forbidden
		}
		if c.Type == "aws" && (r.URL.Scheme != "https" || ca != "" || config.SSHTunnel.Host != "" || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ")) {
			return nil, forbidden
		}
		if c.Type == "gcp" {
			if r.URL.Scheme != "https" || config.SSHTunnel.Host != "" || ca != "" {
				return nil, forbidden
			}
			if googleWorkload.MatchString(strings.ToLower(r.URL.Hostname())) && (r.Header.Get("Authorization") != "" || r.Header.Get("X-Goog-Api-Key") != "" || r.Header.Get("Cookie") != "") {
				return nil, forbidden
			}
		}
		if c.Type == "firebase-rtdb" && (config.SSHTunnel.Host != "" || ca != "") {
			return nil, forbidden
		}
		if (c.Type == "cloudflare" || c.Type == "azure" || c.Type == "algolia" || c.Type == "azure-ai-search" || c.Type == "pinecone") && (r.URL.Scheme != "https" || config.SSHTunnel.Host != "" || ca != "") {
			return nil, forbidden
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if value, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Basic "); ok && s.Taint != nil {
			if err := s.Taint(value); err != nil {
				return nil, err
			}
		}
		if c.Type == "http" && r.URL.Scheme == "http" {
			if c.Env == gpp.EnvProd {
				return nil, forbidden
			}
			plain := t.Clone()
			plain.DialContext = func(_ context.Context, _, address string) (net.Conn, error) {
				dctx, cancel := context.WithTimeout(ctx, connectTimeout)
				defer cancel()
				return dial(dctx, address, g, true)
			}
			return plain.RoundTrip(r)
		}
		return t.RoundTrip(r)
	}
}

// Keep cloud authentication isolated from the database's custom root CA,
// tunnel, and private address grants.
func awsTransport(ctx context.Context, g gpp.EgressGrant, s Session) func(*http.Request) (*http.Response, error) {
	sts := regexp.MustCompile(`^sts\.[a-z0-9-]+\.amazonaws\.com(\.cn)?$`)
	g.AllowPrivate = nil
	do := transport(ctx, gpp.ConnectionConfig{Config: json.RawMessage("{}")}, g, s)
	return func(r *http.Request) (*http.Response, error) {
		if r == nil || r.URL == nil || r.URL.Scheme != "https" || !sts.MatchString(r.URL.Hostname()) ||
			(r.URL.Port() != "" && r.URL.Port() != "443") || !slices.Contains(g.TCP, r.URL.Hostname()+":443") {
			return nil, forbidden
		}
		return do(r)
	}
}

func databaseDial(c gpp.ConnectionConfig, g gpp.EgressGrant, s Session) func(context.Context, string) (net.Conn, error) {
	var config struct {
		SSHTunnel  Tunnel
		Connection struct{ URI string }
	}
	err := json.Unmarshal(c.Config, &config)
	return func(ctx context.Context, address string) (net.Conn, error) {
		if err != nil {
			return nil, forbidden
		}
		grant := g
		if c.Type == "mongodb" && strings.HasPrefix(config.Connection.URI, "mongodb+srv://") {
			u, e := url.Parse(config.Connection.URI)
			if e != nil || !slices.Contains(g.Hosts, u.Hostname()) {
				return nil, forbidden
			}
			_, records, e := net.DefaultResolver.LookupSRV(ctx, "mongodb", "tcp", u.Hostname())
			if e != nil || !allowedSeed(u.Hostname(), address, records) {
				return nil, forbidden
			}
			host, _, _ := net.SplitHostPort(address)
			grant.Hosts = []string{host}
			grant.TCP = []string{address}
		}
		if config.SSHTunnel.Host != "" {
			if c.Type == "mongodb" && strings.HasPrefix(config.Connection.URI, "mongodb+srv://") {
				return nil, forbidden
			}
			return config.SSHTunnel.Dial(ctx, s, address, grant)
		}
		return Dial(ctx, address, grant)
	}
}

func allowedSeed(seed, address string, records []*net.SRV) bool {
	h, p, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	domain := strings.ToLower(strings.TrimSuffix(seed, "."))
	if strings.Count(domain, ".") >= 2 {
		_, domain, _ = strings.Cut(domain, ".")
	}
	for _, srv := range records {
		name := strings.ToLower(strings.TrimSuffix(srv.Target, "."))
		if strings.HasSuffix(name, "."+domain) && strings.EqualFold(name, h) && strconv.Itoa(int(srv.Port)) == p {
			return true
		}
	}
	return false
}

var azureLabel = regexp.MustCompile("^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$")

func azureDataHost(cloud, host string, g gpp.EgressGrant) bool {
	login, storage, vault, config := "login.microsoftonline.com", "windows.net", "azure.net", "io"
	switch cloud {
	case "AzureCloud", "":
	case "AzureUSGovernment":
		login, storage, vault, config = "login.microsoftonline.us", "usgovcloudapi.net", "usgovcloudapi.net", "azure.us"
	case "AzureChinaCloud":
		login, storage, vault, config = "login.chinacloudapi.cn", "chinacloudapi.cn", "azure.cn", "azure.cn"
	default:
		return false
	}
	label, domain, ok := strings.Cut(host, ".")
	if !ok || !slices.Contains(g.TCP, login+":443") || !azureLabel.MatchString(label) {
		return false
	}
	switch domain {
	case "blob.core." + storage, "queue.core." + storage, "file.core." + storage, "table.core." + storage, "servicebus." + storage, "vault." + vault, "azconfig." + config:
		return true
	}
	return false
}
