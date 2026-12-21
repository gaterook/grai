// Package neo4j implements the native Neo4j Bolt worker.
package neo4j

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	bolt "github.com/neo4j/neo4j-go-driver/v6/neo4j"
	"github.com/neo4j/neo4j-go-driver/v6/neo4j/config"
)

type object = map[string]any

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
func str(v any) string          { s, _ := v.(string); return s }
func obj(v any) object          { m, _ := v.(object); return m }
func arr(v any) []any           { a, _ := v.([]any); return a }
func integer(v json.Number, fallback, minValue, maxValue int) int {
	n, err := strconv.Atoi(v.String())
	if err != nil {
		return fallback
	}
	return max(minValue, min(n, maxValue))
}

type settings struct {
	URI, Database, CACertificate string
	Authentication               struct{ Method, User string }
	Advanced                     struct{ MaxRows, TransactionTimeoutMs, ConnectTimeoutMs json.Number }
	address, host                string
	secure, routing              bool
	roots                        *x509.CertPool
}

var databaseName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9.-]{2,62}$`)
var hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

func parseSettings(cfg gpp.ConnectionConfig) (settings, error) {
	var s settings
	invalid := errors.New("Enter a Neo4j URI, database and credentials.")
	if json.Unmarshal(cfg.Config, &s) != nil {
		return s, invalid
	}
	u, err := url.Parse(strings.TrimSpace(s.URI))
	if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return s, invalid
	}
	switch u.Scheme {
	case "neo4j", "neo4j+s":
		s.routing = true
	case "bolt", "bolt+s":
	default:
		return s, invalid
	}
	s.secure = strings.HasSuffix(u.Scheme, "+s")
	s.host = u.Hostname()
	ip := net.ParseIP(s.host)
	if ip == nil && !hostName.MatchString(s.host) {
		return s, invalid
	}
	if !s.secure && !strings.EqualFold(s.host, "localhost") && !ip.IsLoopback() {
		return s, errors.New("Use bolt+s or neo4j+s outside localhost.")
	}
	port := u.Port()
	if port == "" {
		port = "7687"
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return s, invalid
	}
	s.address = net.JoinHostPort(s.host, port)
	if s.Database == "" {
		s.Database = "neo4j"
	}
	if !databaseName.MatchString(s.Database) || strings.EqualFold(s.Database, "system") {
		return s, errors.New("Choose a graph database other than system.")
	}
	if s.Authentication.Method == "" {
		s.Authentication.Method = "password"
	}
	if s.Authentication.Method != "token" && (s.Authentication.Method != "password" || strings.TrimSpace(s.Authentication.User) == "") {
		return s, invalid
	}
	if s.CACertificate != "" {
		s.roots = x509.NewCertPool()
		if !s.secure || !s.roots.AppendCertsFromPEM([]byte(s.CACertificate)) {
			return s, errors.New("Provide valid CA certificates for a TLS connection.")
		}
	}
	return s, nil
}
func (s settings) dial(ctx context.Context, w worker.Session) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(integer(s.Advanced.ConnectTimeoutMs, 5000, 1000, 30000))*time.Millisecond)
	defer cancel()
	if w.Dial == nil {
		return nil, errConnection
	}
	conn, err := w.Dial(ctx, s.address)
	if err != nil {
		return nil, errConnection
	}
	if s.secure {
		t := tls.Client(conn, &tls.Config{ServerName: s.host, RootCAs: s.roots, MinVersion: tls.VersionTLS12})
		if err := t.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, errConnection
		}
		conn = t
	}
	return conn, nil
}

// The Go driver only exposes its own TCP dialer. Give it an authenticated
// per-call loopback socket, forwarding only after mutual TLS. Each outbound
// connection still goes through the worker's grant, SSH and upstream TLS.
// What the server sends passes the call's guard on its way to the driver.
func relay(ctx context.Context, s settings, w worker.Session) (string, *tls.Config, *guard, func(), error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, nil, nil, err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		return "", nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", nil, nil, nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	local := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}}}
	server := local.Clone()
	server.ClientAuth = tls.RequireAndVerifyClientCert
	server.ClientCAs = roots
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", nil, nil, nil, err
	}
	g := newGuard()
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	wg.Go(func() {
		defer recoverRelay(g, listener)
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				// A panic here would end the whole worker. Close the
				// connection instead, so that the driver fails this call.
				defer recoverRelay(g, client)
				defer client.Close()
				stop := context.AfterFunc(ctx, func() { client.Close() })
				defer stop()
				local := tls.Server(client, server)
				handshake, done := context.WithTimeout(ctx, 3*time.Second)
				err := local.HandshakeContext(handshake)
				done()
				// After a refusal the call reads nothing more from the server.
				if err != nil || g.refusal() != nil {
					return
				}
				upstream, err := s.dial(ctx, w)
				if err != nil {
					return
				}
				defer closeConn(g, upstream)
				closeUpstream := context.AfterFunc(ctx, func() { closeConn(g, upstream) })
				defer closeUpstream()
				drained := make(chan struct{})
				wg.Go(func() {
					defer close(drained)
					defer recoverRelay(g, client)
					defer closeConn(g, upstream)
					io.Copy(toServer{g, upstream}, local)
				})
				if g.pass(local, upstream) != nil && g.refusal() != nil {
					// Stop reading the server, end the stream to the driver
					// after the messages that passed, and give the driver a
					// moment to read them before the connection closes.
					closeConn(g, upstream)
					local.SetWriteDeadline(time.Now().Add(time.Second))
					local.CloseWrite()
					wait := time.NewTimer(2 * time.Second)
					defer wait.Stop()
					select {
					case <-drained:
					case <-wait.C:
					case <-ctx.Done():
					}
				}
			})
		}
	})
	return "bolt+s://" + listener.Addr().String(), local, g, func() { cancel(); stop(); listener.Close(); wg.Wait() }, nil
}

// recoverRelay turns a panic in a relay goroutine into the call's refusal and
// closes c, so that the driver fails at once rather than the worker crashing.
func recoverRelay(g *guard, c io.Closer) {
	if r := recover(); r != nil {
		g.refuse(errRelay)
		c.Close()
	}
}

// closeConn closes the server's connection, which comes from code outside
// this package, without letting a panic in it end the worker.
func closeConn(g *guard, c io.Closer) {
	defer recoverRelay(g, io.NopCloser(nil))
	c.Close()
}

// toServer forwards what the driver sends to the server until the guard
// refuses an answer, and drops it afterwards, so that the driver can still
// read the answers that passed.
type toServer struct {
	g *guard
	w io.Writer
}

func (t toServer) Write(p []byte) (int, error) {
	if t.g.refusal() == nil {
		n, err := t.w.Write(p)
		if err == nil || t.g.refusal() == nil {
			return n, err
		}
	}
	return len(p), nil
}

var errConnection = worker.PublicError("Could not connect to Neo4j. Check the URI, TLS and credentials.")
var errQuery = worker.PublicError("Neo4j refused the statement or the transaction timed out.")
var errRead = worker.PublicError("Neo4j did not confirm a read-only statement. The transaction was rolled back.")

type client struct {
	settings
	ctx    context.Context
	driver bolt.Driver
	stop   func()
	limits gpp.Limits
	callID string
	guard  *guard
}

// failed returns the guard's refusal when it refused part of the call: the
// driver then reports only a broken connection. Otherwise it returns fallback.
func (c *client) failed(fallback error) error {
	if err := c.guard.refusal(); err != nil {
		return err
	}
	return fallback
}

func open(ctx context.Context, w worker.Session, s settings, limits gpp.Limits, callID string) (*client, error) {
	if w.Secret == nil || w.Dial == nil {
		return nil, errConnection
	}
	secret, err := w.Secret(ctx, "/authentication/"+s.Authentication.Method)
	if err != nil || secret == "" {
		return nil, worker.PublicError("The Neo4j credential is unavailable.")
	}
	auth := bolt.BasicAuth(s.Authentication.User, secret, "")
	if s.Authentication.Method == "token" {
		secret = strings.TrimSpace(secret)
		if secret == "" || w.Taint != nil && w.Taint(secret) != nil {
			return nil, errConnection
		}
		auth = bolt.BearerAuth(secret)
	}
	uri, tlsConfig, g, stop, err := relay(ctx, s, w)
	if err != nil {
		return nil, errConnection
	}
	driver, err := bolt.NewDriver(uri, auth, func(c *config.Config) {
		c.TlsConfig = tlsConfig
		c.MaxConnectionPoolSize = 1
		c.MaxTransactionRetryTime = 0
		c.TelemetryDisabled = true
		c.UserAgent = "GateRook"
		c.SocketConnectTimeout = time.Duration(integer(s.Advanced.ConnectTimeoutMs, 5000, 1000, 30000)) * time.Millisecond
	})
	if err != nil {
		stop()
		return nil, errConnection
	}
	return &client{settings: s, ctx: ctx, driver: driver, stop: stop, limits: limits, callID: callID, guard: g}, nil
}
func (c *client) close() { defer c.stop(); c.driver.Close(c.ctx) }

type txFunc func(bolt.ExplicitTransaction) error

func (c *client) transaction(db, purpose string, write bool, fetch int, fn txFunc) error {
	mode := bolt.AccessModeRead
	if write {
		mode = bolt.AccessModeWrite
	}
	session := c.driver.NewSession(c.ctx, bolt.SessionConfig{DatabaseName: db, AccessMode: mode, FetchSize: max(1, min(fetch, 1000))})
	defer session.Close(c.ctx)
	timeout := time.Duration(integer(c.Advanced.TransactionTimeoutMs, 600000, 100, 600000)) * time.Millisecond
	if t := c.limits.StatementTimeout(); t > 0 {
		timeout = min(timeout, t)
	}
	if deadline, ok := c.ctx.Deadline(); ok {
		timeout = min(timeout, time.Until(deadline)-time.Second)
	}
	if timeout < 100*time.Millisecond {
		return worker.PublicError("No time left for the Neo4j transaction.")
	}
	metadata := object{"app": "GateRook", "purpose": purpose}
	if c.callID != "" {
		metadata["call"] = c.callID
	}
	tx, err := session.BeginTransaction(c.ctx, bolt.WithTxTimeout(timeout), bolt.WithTxMetadata(metadata))
	if err != nil {
		return c.failed(errConnection)
	}
	defer tx.Close(c.ctx)
	if err := fn(tx); err != nil {
		// Once the change was sent, a refused answer leaves its outcome
		// unknown to the worker.
		if write && c.guard.refusal() != nil {
			return errCommit
		}
		return err
	}
	if write && tx.Commit(c.ctx) != nil {
		return errCommit
	}
	return nil
}
func (c *client) run(tx bolt.ExplicitTransaction, statement string, p object, limit int) ([]object, bolt.ResultSummary, error) {
	result, err := tx.Run(c.ctx, statement, p)
	if err != nil {
		return nil, nil, c.failed(errQuery)
	}
	var rows []object
	for len(rows) < limit && result.Next(c.ctx) {
		rows = append(rows, result.Record().AsMap())
	}
	summary, err := result.Consume(c.ctx)
	if err != nil {
		return nil, nil, c.failed(errQuery)
	}
	if summary.Counters().ContainsUpdates() || summary.Counters().ContainsSystemUpdates() {
		return nil, nil, errRead
	}
	return rows, summary, nil
}
func (c *client) lookup(db, purpose, q string, p object, limit int) ([]object, bolt.ResultSummary, error) {
	var rows []object
	var summary bolt.ResultSummary
	err := c.transaction(db, purpose, false, limit, func(tx bolt.ExplicitTransaction) error {
		var err error
		rows, summary, err = c.run(tx, q, p, limit)
		return err
	})
	return rows, summary, err
}
