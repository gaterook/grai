package cassandra

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	gocql "github.com/apache/cassandra-gocql-driver/v2"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

type object = map[string]any

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
func str(v any) string          { s, _ := v.(string); return s }
func obj(v any) object          { m, _ := v.(object); return m }
func arr(v any) []any           { a, _ := v.([]any); return a }
func integer(v any, fallback int) int {
	n, err := strconv.Atoi(fmt.Sprint(v))
	if err != nil {
		return fallback
	}
	return n
}
func decode(data []byte) object {
	var result object
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if d.Decode(&result) != nil || d.Decode(&struct{}{}) != io.EOF {
		return nil
	}
	return result
}

type settings struct {
	ContactPoints, Keyspaces                []string
	LocalDataCenter, Keyspace, Consistency  string
	Credentials                             struct{ User string }
	TLS                                     any
	TLSVerify, TLSServerName, CACertificate string
	Advanced                                struct {
		AllowFiltering                                           bool
		StatementTimeoutMs, ConnectTimeoutMs, ConnectionsPerNode int
	}
	roots *x509.CertPool
}

var keyspace = regexp.MustCompile(`^[A-Za-z0-9_]{1,48}$`)
var glob = regexp.MustCompile(`^[A-Za-z0-9_*?]{1,48}$`)
var hostname = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

func parseSettings(cfg gpp.ConnectionConfig, draft bool) (settings, error) {
	var s settings
	invalid := worker.PublicError("Check Cassandra contact points, local data center and keyspace settings.")
	if json.Unmarshal(cfg.Config, &s) != nil || len(s.ContactPoints) == 0 || len(s.ContactPoints) > 20 {
		return s, invalid
	}
	for i, addr := range s.ContactPoints {
		addr = strings.TrimSpace(addr)
		if !strings.Contains(addr, ":") || strings.HasSuffix(addr, "]") {
			addr += ":9042"
		}
		host, port, err := net.SplitHostPort(addr)
		n, e := strconv.Atoi(port)
		if err != nil || e != nil || n < 1 || n > 65535 || !hostname.MatchString(host) && net.ParseIP(host) == nil {
			return s, invalid
		}
		s.ContactPoints[i] = net.JoinHostPort(host, strconv.Itoa(n))
	}
	if !draft && strings.TrimSpace(s.LocalDataCenter) == "" || len(s.LocalDataCenter) > 128 || invalidText.MatchString(s.LocalDataCenter) || s.Keyspace != "" && !keyspace.MatchString(s.Keyspace) {
		return s, invalid
	}
	for _, k := range s.Keyspaces {
		if !glob.MatchString(k) {
			return s, invalid
		}
	}
	if s.TLS == nil {
		s.TLS = true
	}
	if s.TLS != true && s.TLS != false && s.TLS != "auto" || s.TLSVerify != "" && s.TLSVerify != "full" && s.TLSVerify != "ca" || s.TLSServerName != "" && !hostname.MatchString(s.TLSServerName) {
		return s, invalid
	}
	if s.CACertificate != "" {
		s.roots = x509.NewCertPool()
		if !s.roots.AppendCertsFromPEM([]byte(s.CACertificate)) {
			return s, invalid
		}
	}
	if s.TLS != false && s.TLSVerify == "ca" && s.roots == nil {
		return s, invalid
	}
	s.Consistency = strings.ToUpper(s.Consistency)
	if s.Consistency == "" {
		s.Consistency = "LOCAL_ONE"
	}
	if s.Consistency != "LOCAL_ONE" && s.Consistency != "LOCAL_QUORUM" {
		return s, invalid
	}
	if s.Advanced.ConnectTimeoutMs == 0 {
		s.Advanced.ConnectTimeoutMs = 5000
	}
	s.Advanced.AllowFiltering = s.Advanced.AllowFiltering && cfg.Env == gpp.EnvDev
	return s, nil
}
func system(ks string) bool {
	return ks == "system" || strings.HasPrefix(ks, "system_") || strings.HasPrefix(ks, "dse_") || ks == "solr_admin" || ks == "OpsCenter"
}
func (s settings) scope(n name, write bool) string {
	ks := n.ks
	if ks == "" {
		ks = s.Keyspace
	}
	if ks == "" {
		return "no-keyspace"
	}
	if ks == "system_auth" || ks == "dse_security" || ks == "system" && (n.table == "roles" || strings.HasPrefix(n.table, "role_")) {
		return "auth-tables"
	}
	if write && system(ks) {
		return "system-keyspace"
	}
	if len(s.Keyspaces) == 0 && !system(ks) {
		return ""
	}
	for _, pattern := range s.Keyspaces {
		if system(ks) && (pattern[0] == '*' || pattern[0] == '?') {
			continue
		}
		if ok, _ := path.Match(pattern, ks); ok {
			return ""
		}
	}
	return "keyspace-not-allowed"
}

type seed struct {
	settings
	w       worker.Session
	ctx     context.Context
	address string
	secure  bool
	// watch guards the connections of one open.
	watch *watch
}

var unavailable = worker.PublicError("Cassandra did not answer in the configured data center. Check contact points, credentials and TLS.")

func (s seed) connect(ctx context.Context, secure bool) (net.Conn, error) {
	if s.w.Dial == nil {
		return nil, unavailable
	}
	conn, err := s.w.Dial(ctx, s.address)
	if err != nil {
		return nil, err
	}
	if !secure {
		return conn, nil
	}
	name, _, _ := net.SplitHostPort(s.address)
	if s.TLSServerName != "" {
		name = s.TLSServerName
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: name, RootCAs: s.roots}
	if s.TLSVerify == "ca" && s.roots != nil {
		// CA-only mode uses the connection's own trust roots, never platform roots.
		cfg.InsecureSkipVerify = true
		cfg.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return unavailable
			}
			opts := x509.VerifyOptions{Roots: s.roots, Intermediates: x509.NewCertPool()}
			for _, cert := range state.PeerCertificates[1:] {
				opts.Intermediates.AddCert(cert)
			}
			_, err := state.PeerCertificates[0].Verify(opts)
			return err
		}
	}
	t := tls.Client(conn, cfg)
	if err := t.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return t, nil
}
func (s *seed) detect(timeout time.Duration) error {
	if s.TLS != "auto" {
		s.secure = s.TLS == true
		return nil
	}
	ctx, cancel := context.WithTimeout(s.ctx, timeout)
	defer cancel()
	conn, err := s.connect(ctx, true)
	if err == nil {
		s.secure = true
		return conn.Close()
	}
	var header tls.RecordHeaderError
	if s.roots != nil || !(errors.As(err, &header) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || strings.Contains(err.Error(), "connection reset by peer")) {
		return unavailable
	}
	// A failed handshake alone is insufficient evidence for sending credentials
	// without TLS. Require a native CQL response to an anonymous OPTIONS probe.
	conn, err = s.connect(ctx, false)
	if err != nil {
		return unavailable
	}
	defer conn.Close()
	end, _ := ctx.Deadline()
	conn.SetDeadline(end)
	if _, err := conn.Write([]byte{4, 0, 0, 0, 5, 0, 0, 0, 0}); err != nil {
		return unavailable
	}
	var frame [9]byte
	if _, err := io.ReadFull(conn, frame[:]); err != nil || frame[0] < 0x81 || frame[0] > 0x85 || frame[4] != 6 && frame[4] != 0 || binary.BigEndian.Uint32(frame[5:]) > 1<<20 {
		return unavailable
	}
	return nil
}

// The driver requires a TCP address from RemoteAddr even on an SSH channel.
type tunneledConn struct{ net.Conn }

func (t tunneledConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9042}
}
func (s seed) DialHost(ctx context.Context, _ *gocql.HostInfo) (*gocql.DialedHost, error) {
	// After a refusal, gocql gets no more connections: reconnecting would
	// only meet the server that sent it.
	if err := s.watch.dial(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	conn, err := s.connect(ctx, s.secure)
	if err != nil {
		return nil, unavailable
	}
	if _, ok := conn.RemoteAddr().(*net.TCPAddr); !ok {
		conn = tunneledConn{conn}
	}
	return &gocql.DialedHost{Conn: newGuard(conn, s.watch), DisableCoalesce: true}, nil
}

type client struct {
	settings
	w       worker.Session
	cfg     gpp.ConnectionConfig
	ctx     context.Context
	limits  gpp.Limits
	session *gocql.Session
	secure  bool
	watch   *watch
}

// refused returns the first refusal of the guard in place of err, which is
// then most likely its consequence.
func (c *client) refused(err error) error {
	if r := c.watch.refusal(); r != nil {
		return r
	}
	return err
}

func open(ctx context.Context, w worker.Session, cfg gpp.ConnectionConfig, s settings, limits gpp.Limits, draft bool) (*client, error) {
	var secret string
	if s.Credentials.User != "" || slices.Contains(cfg.SecretFields, "/credentials/password") || slices.Contains(cfg.SecretFields, "/credentials/user") {
		var err error
		switch {
		case w.Login != nil:
			s.Credentials.User, secret, err = w.Login(ctx, s.Credentials.User)
		case w.Secret != nil && !slices.Contains(cfg.SecretFields, "/credentials/user"):
			secret, err = w.Secret(ctx, "/credentials/password")
		default:
			return nil, unavailable
		}
		if err != nil || secret == "" || strings.TrimSpace(s.Credentials.User) == "" {
			return nil, worker.PublicError("The Cassandra login is unavailable.")
		}
	}
	var refused error
	for _, address := range s.ContactPoints {
		if ctx.Err() != nil {
			break
		}
		// HostDialer owns the actual destination. A synthetic single seed prevents
		// driver DNS lookups and peer discovery from bypassing the egress grant.
		point := seed{settings: s, w: w, ctx: ctx, address: address}
		cfgDB := gocql.NewCluster("127.0.0.1:9042")
		cfgDB.Logger = gocql.NewLogger(gocql.LogLevelNone)
		cfgDB.ConnectTimeout = time.Duration(max(500, min(30000, s.Advanced.ConnectTimeoutMs))) * time.Millisecond
		if err := point.detect(cfgDB.ConnectTimeout); err != nil {
			continue
		}
		cfgDB.ProtoVersion = 4
		// The control connection reads system.local and system.peers once,
		// and the guard's host filter keeps every pool to the control host.
		cfgDB.DisableInitialHostLookup = false
		// Servers then describe the columns of every page of rows, which the
		// guard checks.
		cfgDB.DisableSkipMetadata = true
		cfgDB.Events.DisableNodeStatusEvents = true
		cfgDB.Events.DisableSchemaEvents = true
		cfgDB.Events.DisableTopologyEvents = true
		cfgDB.Metadata.CacheMode = gocql.Disabled
		cfgDB.MaxWaitSchemaAgreement = 5 * time.Second
		cfgDB.ReconnectInterval = 0
		cfgDB.NumConns = max(1, min(8, s.Advanced.ConnectionsPerNode))
		cfgDB.RetryPolicy = &gocql.SimpleRetryPolicy{NumRetries: 0}
		// This driver counts the initial connection as an attempt. Queries have zero retries.
		cfgDB.ReconnectionPolicy = &gocql.ConstantReconnectionPolicy{MaxRetries: 1}
		cfgDB.Timeout = limits.StatementTimeout()
		if cfgDB.Timeout <= 0 {
			cfgDB.Timeout = 30 * time.Second
		}
		if s.Advanced.StatementTimeoutMs > 0 {
			cfgDB.Timeout = min(cfgDB.Timeout, time.Duration(max(100, min(600000, s.Advanced.StatementTimeoutMs)))*time.Millisecond)
		}
		point.watch = newWatch(cfgDB.Timeout, cfgDB.NumConns)
		cfgDB.HostDialer = point
		cfgDB.HostFilter = point.watch
		if s.scope(name{}, false) == "" && !draft {
			cfgDB.Keyspace = s.Keyspace
		}
		if secret != "" {
			cfgDB.Authenticator = gocql.PasswordAuthenticator{Username: s.Credentials.User, Password: secret}
		}
		session, err := cfgDB.CreateSession()
		if err != nil {
			refused = cmp.Or(refused, point.watch.refusal())
			continue
		}
		var dc string
		if err := session.Query("SELECT data_center FROM system.local").ScanContext(ctx, &dc); err != nil || !draft && dc != s.LocalDataCenter {
			session.Close()
			refused = cmp.Or(refused, point.watch.refusal())
			continue
		}
		s.LocalDataCenter = dc
		return &client{settings: s, w: w, cfg: cfg, ctx: ctx, limits: limits, session: session, secure: point.secure, watch: point.watch}, nil
	}
	// A contact point whose server the guard refused says why, unless
	// another answered.
	return nil, cmp.Or(refused, error(unavailable))
}
