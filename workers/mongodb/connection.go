// Package mongodb implements the MongoDB GPP connector with the official Go driver.
package mongodb

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
)

type selectedDatabases []string

// Omitting the database selection delegates to the namespace allowlist. An
// explicit null selection must never widen the saved connection's scope.
func (d *selectedDatabases) UnmarshalJSON(data []byte) error {
	var values []string
	if err := json.Unmarshal(data, &values); err != nil || values == nil {
		return errConfig
	}
	*d = values
	return nil
}

type settings struct {
	Connection struct {
		URI, Mode, Host               string
		Port                          int
		TLS                           any
		CACertificate, ReadPreference string
		AllowInvalidHostnames         bool
		Databases                     selectedDatabases
	}
	Credentials struct{ User, AuthSource, Mechanism string }
	Advanced    struct {
		NamespaceAllowlist                 []string
		MaxTimeMs                          int64
		PoolSize, ServerSelectionTimeoutMs int
	}
	uri, hosts, db string
	tlsConfig      *tls.Config
	auto           bool
	pref           *readpref.ReadPref
	// wire is what the wire guards of the call's connections share, from
	// open on.
	wire *wireState
}

var errConfig = worker.PublicError("Check the MongoDB host or URI, credentials, TLS options and namespace settings.")
var errDial = worker.PublicError("MongoDB could not connect or authenticate. Check the configured seeds, TLS certificates, and credentials.")
var errResolve = worker.PublicError("GRAI could not look up the SRV record of the MongoDB URI. Check DNS and network access.")
var dbPattern = regexp.MustCompile(`^[^$\s/\\."\x00]{1,64}$`)
var hostPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)

func parseConfig(cfg gpp.ConnectionConfig) (settings, error) {
	var s settings
	c, a, v := &s.Connection, &s.Credentials, &s.Advanced
	c.Port = 27017
	v.PoolSize = 2
	v.ServerSelectionTimeoutMs = 5000
	if json.Unmarshal(cfg.Config, &s) != nil {
		return s, errConfig
	}
	prod := cfg.Env == gpp.EnvProd
	if c.ReadPreference == "" {
		c.ReadPreference = "primary"
		if prod {
			c.ReadPreference = "secondaryPreferred"
		}
	}
	mode, err := readpref.ModeFromString(c.ReadPreference)
	if err != nil {
		return s, errConfig
	}
	s.pref, _ = readpref.New(mode)
	if a.AuthSource == "" {
		a.AuthSource = "admin"
	}
	switch a.Mechanism {
	case "auto":
		a.Mechanism = ""
	case "", "SCRAM-SHA-1", "SCRAM-SHA-256":
	case "none":
		if a.User != "" {
			return s, errConfig
		}
	default:
		return s, errConfig
	}
	secure := prod
	switch x := c.TLS.(type) {
	case nil:
	case bool:
		secure = x
	case string:
		if x != "auto" {
			return s, errConfig
		}
		s.auto = true
		secure = true
	default:
		return s, errConfig
	}
	if c.AllowInvalidHostnames && prod {
		return s, errConfig
	}
	if c.URI != "" && (c.Mode == "" || c.Mode == "uri") && c.Host == "" {
		scheme, path, ok := strings.Cut(c.URI, "://")
		srv := scheme == "mongodb+srv"
		if !ok || !srv && scheme != "mongodb" {
			return s, errConfig
		}
		path, query, _ := strings.Cut(path, "?")
		s.hosts, path, _ = strings.Cut(path, "/")
		s.db, err = url.PathUnescape(path)
		if err != nil || s.db != "" && !dbPattern.MatchString(s.db) || strings.ContainsAny(s.hosts, "@%#\\") || s.hosts == "" {
			return s, errConfig
		}
		if srv && !hostPattern.MatchString(s.hosts) {
			return s, errConfig
		}
		q, err := url.ParseQuery(query)
		if err != nil {
			return s, errConfig
		}
		explicit := ""
		for k, values := range q {
			value := values[0]
			if len(values) != 1 && !strings.EqualFold(k, "readPreferenceTags") {
				return s, errConfig
			}
			switch strings.ToLower(k) {
			case "authsource":
				if value != a.AuthSource {
					return s, errConfig
				}
			case "readpreference":
				if value != c.ReadPreference {
					return s, errConfig
				}
			case "tls", "ssl":
				if explicit != "" || value != "true" && value != "false" || value == "false" && secure && !s.auto {
					return s, errConfig
				}
				explicit = value
			// Never pass through options that can read local files, override
			// verification, inject credentials, or change the network destination.
			case "replicaset", "directconnection", "loadbalanced", "readpreferencetags", "maxstalenessseconds", "readconcernlevel", "retryreads", "retrywrites", "compressors", "zlibcompressionlevel", "zstdcompressionlevel", "appname", "connecttimeoutms", "sockettimeoutms", "serverselectiontimeoutms", "maxpoolsize", "minpoolsize", "maxidletimems", "heartbeatfrequencyms", "localthresholdms", "srvmaxhosts", "w", "wtimeoutms", "journal":
			default:
				return s, errConfig
			}
		}
		if explicit != "" || srv {
			secure = explicit != "false"
			s.auto = false
		}
		s.uri = c.URI
	} else if c.URI == "" && (c.Mode == "" || c.Mode == "host") {
		h := strings.Trim(c.Host, "[]")
		if !hostPattern.MatchString(h) && net.ParseIP(h) == nil || c.Port < 1 || c.Port > 65535 {
			return s, errConfig
		}
		s.hosts = net.JoinHostPort(h, strconv.Itoa(c.Port))
		s.uri = "mongodb://" + s.hosts + "/"
	} else {
		return s, errConfig
	}
	if c.Databases != nil {
		if len(c.Databases) < 1 || len(c.Databases) > 200 {
			return s, errConfig
		}
		for i, d := range c.Databases {
			if !dbPattern.MatchString(d) || slices.Contains(c.Databases[:i], d) {
				return s, errConfig
			}
		}
		s.db = ""
		if len(c.Databases) == 1 {
			s.db = c.Databases[0]
		}
	}
	for _, entry := range v.NamespaceAllowlist {
		d, col, _ := strings.Cut(entry, ".")
		if !dbPattern.MatchString(d) || !validCollection(col) || strings.ContainsAny(col, " \t\n\r") {
			return s, errConfig
		}
	}
	if secure {
		t := &tls.Config{MinVersion: tls.VersionTLS12}
		if c.CACertificate != "" {
			t.RootCAs = x509.NewCertPool()
			if !t.RootCAs.AppendCertsFromPEM([]byte(c.CACertificate)) {
				return s, errConfig
			}
		}
		if c.AllowInvalidHostnames {
			// Hostname is optional on non-production profiles. Chain trust is mandatory.
			t.InsecureSkipVerify = true
			t.VerifyConnection = func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errDial
				}
				pool := x509.NewCertPool()
				for _, cert := range cs.PeerCertificates[1:] {
					pool.AddCert(cert)
				}
				_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: t.RootCAs, Intermediates: pool})
				return err
			}
		}
		s.tlsConfig = t
	}
	return s, nil
}

func (s *settings) credential(ctx context.Context, w worker.Session, cfg gpp.ConnectionConfig) (*options.Credential, error) {
	if s.Credentials.Mechanism == "none" {
		return nil, nil
	}
	username := s.Credentials.User
	var password string
	hasUser := slices.Contains(cfg.SecretFields, "/credentials/user")
	hasPassword := slices.Contains(cfg.SecretFields, "/credentials/password")
	if hasUser || hasPassword {
		var err error
		switch {
		case w.Login != nil:
			username, password, err = w.Login(ctx, username)
		case w.Secret != nil && !hasUser:
			password, err = w.Secret(ctx, "/credentials/password")
		default:
			return nil, errDial
		}
		if err != nil || strings.TrimSpace(username) == "" {
			return nil, errDial
		}
	}
	if strings.TrimSpace(username) == "" {
		return nil, nil
	}
	return &options.Credential{Username: username, Password: password, PasswordSet: true, AuthSource: s.Credentials.AuthSource, AuthMechanism: s.Credentials.Mechanism}, nil
}

func (s *settings) open(ctx context.Context, w worker.Session, cfg gpp.ConnectionConfig) (*mongo.Client, error) {
	if w.Dial == nil {
		return nil, errDial
	}
	credential, err := s.credential(ctx, w, cfg)
	if err != nil {
		return nil, err
	}
	wait := time.Duration(max(1000, min(30000, s.Advanced.ServerSelectionTimeoutMs))) * time.Millisecond
	opts, err := s.options(w, wait)
	if err != nil {
		return nil, err
	}
	s.wire = newWireState()
	if s.auto {
		t, err := s.detect(ctx, w, opts.Hosts, wait)
		if err != nil {
			return nil, s.dialErr()
		}
		s.tlsConfig = t
	}
	// The dialer does the TLS handshake with the configuration the driver
	// used to get, and puts a wire guard above it. The driver sees
	// plaintext, and negotiates no compression: the guard refuses
	// compressed replies. Compressor options in the URI are still accepted.
	opts.SetDialer(dialer{Session: w, tls: s.tlsConfig, wire: s.wire}).SetTLSConfig(nil).SetCompressors(nil)
	if credential != nil {
		opts.SetAuth(*credential)
	}
	client, err := mongo.Connect(opts)
	if err != nil {
		return nil, s.dialErr()
	}
	return client, nil
}

// refusal returns why the wire guard refused a reply in this call, or nil.
func (s *settings) refusal() error { return s.wire.refusal() }

// dialErr reports a connection that failed: the reply the guard refused, if
// it refused one, or errDial.
func (s *settings) dialErr() error {
	if err := s.refusal(); err != nil {
		return err
	}
	return errDial
}

// readErr reports a command that failed: the document GRAI refused, the
// reply the guard refused, or errRead.
func (s *settings) readErr(err error) error {
	if refused(err) {
		return err
	}
	if err := s.refusal(); err != nil {
		return err
	}
	return errRead
}

// options builds the driver options of a connection, TLS, credentials and
// the dialer aside. ApplyURI resolves the SRV and TXT records of a
// mongodb+srv URI.
func (s *settings) options(w worker.Session, wait time.Duration) (*options.ClientOptions, error) {
	opts := options.Client().ApplyURI(s.uri).SetAppName("GateRook").
		SetMaxPoolSize(uint64(max(1, min(10, s.Advanced.PoolSize)))).SetMinPoolSize(0).SetRetryWrites(false).SetRetryReads(false).
		SetReadPreference(s.pref).SetServerSelectionTimeout(wait).SetConnectTimeout(wait).
		// GRAI's dialer does the TLS handshake with Go's crypto/tls, which
		// checks no certificate revocation: it posts to no OCSP responder
		// and ignores a stapled OCSP response, so a staple that reports the
		// certificate revoked, or its absence for a Must-Staple certificate,
		// no longer fails the connection as it did when the driver did the
		// handshake. The driver posted to every OCSP responder named by a
		// server certificate that verified, outside the dialer and its
		// egress grant, and read the answers without a size limit; a draft
		// can supply the CA that signs such a certificate. This option
		// keeps those requests off should the driver ever do TLS again.
		SetDisableOCSPEndpointCheck(true)
	if err := opts.Validate(); err != nil {
		// A DNS server that cannot be reached, times out or fails says
		// nothing about the configuration. A name that does not exist does.
		var dns *net.DNSError
		if errors.As(err, &dns) && !dns.IsNotFound {
			return nil, errResolve
		}
		return nil, errConfig
	}
	if err := limitSeeds(opts, strings.HasPrefix(s.uri, "mongodb+srv://")); err != nil {
		return nil, err
	}
	return opts, nil
}

// maxSeeds caps the servers of one connection. The driver runs a monitor, an
// RTT monitor and a pool for each seed, and an SRV record of thousands of
// targets would hold all of those in a worker that other connections share.
// A replica set has at most 50 members, and srvMaxHosts exists for larger
// sharded clusters.
const maxSeeds = 64

var errSeeds = worker.PublicError("The MongoDB URI or its SRV record lists more than 64 servers, more than GRAI connects to.")

// limitSeeds applies maxSeeds to the seed list that ApplyURI resolved. Only a
// mongodb+srv cluster without a replica set name or a load balancer polls its
// SRV record for new servers, so only there srvMaxHosts is set: it bounds what
// polling adds, and the driver refuses it beside the other two. There the
// seeds are also sampled down to the limit, as srvMaxHosts would have done in
// the URI, since any mongos of a sharded cluster serves every request.
func limitSeeds(opts *options.ClientOptions, srv bool) error {
	balanced := opts.LoadBalanced != nil && *opts.LoadBalanced
	if srv && opts.ReplicaSet == nil && !balanced {
		limit := maxSeeds
		if opts.SRVMaxHosts != nil && *opts.SRVMaxHosts > 0 {
			limit = min(limit, *opts.SRVMaxHosts)
		}
		opts.SetSRVMaxHosts(limit)
		if len(opts.Hosts) > limit {
			hosts := slices.Clone(opts.Hosts)
			rand.Shuffle(len(hosts), func(i, j int) { hosts[i], hosts[j] = hosts[j], hosts[i] })
			opts.SetHosts(hosts[:limit])
		}
	}
	if len(opts.Hosts) > maxSeeds {
		return errSeeds
	}
	return nil
}

// Try TLS without credentials first. Only a closed socket followed by a
// successful anonymous MongoDB handshake can select plaintext. A certificate
// verification failure always stops the connection attempt.
func (s settings) detect(ctx context.Context, w worker.Session, seeds []string, wait time.Duration) (*tls.Config, error) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	for i, seed := range seeds {
		host, _, err := net.SplitHostPort(seed)
		if err != nil {
			host = strings.Trim(seed, "[]")
			seed = net.JoinHostPort(host, "27017")
		}
		deadline, _ := ctx.Deadline()
		probe, stop := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(seeds)-i))
		conn, err := w.Dial(probe, seed)
		if err != nil {
			stop()
			continue
		}
		t := s.tlsConfig.Clone()
		t.ServerName = host
		err = tls.Client(conn, t).HandshakeContext(probe)
		conn.Close()
		if err == nil {
			stop()
			return s.tlsConfig, nil
		}
		if s.Connection.CACertificate != "" || !(errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET)) {
			stop()
			return nil, errDial
		}
		client, err := mongo.Connect(options.Client().SetHosts([]string{seed}).SetDialer(dialer{Session: w, wire: s.wire}).SetDirect(true).SetServerSelectionTimeout(wait))
		if err == nil {
			err = client.Database("admin").RunCommand(probe, bson.D{{Key: "hello", Value: 1}}).Err()
			client.Disconnect(probe)
		}
		stop()
		if err == nil {
			return nil, nil
		}
	}
	return nil, errDial
}
