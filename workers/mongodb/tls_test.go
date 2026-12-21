package mongodb

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore"
)

// A draft can supply the CA that signs a server certificate, and so the OCSP
// responders that certificate names. Neither the driver nor GRAI's TLS
// handshake may contact them: those requests would bypass the dialer and its
// egress grant.
func TestNoOCSPResponderRequests(t *testing.T) {
	var requests atomic.Int64
	responder := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer responder.Close()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "draft CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "db.test"}, DNSNames: []string{"db.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, OCSPServer: []string{responder.URL, responder.URL + "/second"}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}}})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	s := &server{t: t}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	w := worker.Session{Dial: func(ctx context.Context, address string) (net.Conn, error) {
		if address != "db.test:27017" {
			t.Errorf("unexpected dial %s", address)
			return nil, errDial
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
	}}
	pemCA := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	cfg := config
	cfg.Config = raw(object{"connection": object{"host": "db.test", "databases": []string{"store"}, "tls": true, "caCertificate": pemCA}, "advanced": object{"namespaceAllowlist": []string{"store.items"}}})

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	res := probe(ctx, w, gpp.TestParams{Connection: cfg})
	if !res.OK || res.Checks[2].Detail != "TLS enabled: true" {
		t.Fatalf("%+v %+v", res.Error, res.Checks)
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("the driver sent %d requests to OCSP responders", n)
	}
}

// issuer is a certificate authority for TLS tests.
type issuer struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func newIssuer(t testing.TB, name string) issuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return issuer{cert: cert, key: key, pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

// leaf issues a server certificate for the given names and addresses, valid
// until notAfter.
func (ca issuer) leaf(t testing.TB, names []string, ips []net.IP, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "fake mongod"}, DNSNames: names, IPAddresses: ips,
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key}
}

// The worker verifies MongoDB's TLS as the driver did before GRAI's dialer
// took the handshake over: the server name comes from the dialed host, the
// trust from caCertificate or the system, and allowInvalidHostnames relaxes
// only the host name. Each case runs a connection test against a server that
// speaks only TLS, or only plaintext, and checks the server names that the
// handshakes sent.
func TestTLSVerification(t *testing.T) {
	ca, stranger := newIssuer(t, "draft CA"), newIssuer(t, "unknown CA")
	later := time.Now().Add(time.Hour)
	host := []string{"db.test:27017"}
	ip := []string{"127.0.0.1:27017"}
	for _, tt := range []struct {
		name       string
		connection object
		cert       tls.Certificate
		plaintext  bool   // the server speaks no TLS
		maxVersion uint16 // the newest TLS version the server speaks
		hosts      []string
		hello      func(b []byte, r request) []byte
		ok         bool
		tls        bool     // TLS enabled, as the test reports it
		names      []string // the server names the TLS handshakes sent, deduplicated
	}{
		{name: "trusted", connection: object{"host": "db.test", "tls": true, "caCertificate": ca.pem}, cert: ca.leaf(t, []string{"db.test"}, nil, later), hosts: host, ok: true, tls: true, names: []string{"db.test"}},
		{name: "wrong host", connection: object{"host": "db.test", "tls": true, "caCertificate": ca.pem}, cert: ca.leaf(t, []string{"other.test"}, nil, later), hosts: host, names: []string{"db.test"}},
		{name: "unknown CA", connection: object{"host": "db.test", "tls": true, "caCertificate": ca.pem}, cert: stranger.leaf(t, []string{"db.test"}, nil, later), hosts: host, names: []string{"db.test"}},
		{name: "system trust", connection: object{"host": "db.test", "tls": true}, cert: ca.leaf(t, []string{"db.test"}, nil, later), hosts: host, names: []string{"db.test"}},
		{name: "expired", connection: object{"host": "db.test", "tls": true, "caCertificate": ca.pem}, cert: ca.leaf(t, []string{"db.test"}, nil, time.Now().Add(-time.Hour)), hosts: host, names: []string{"db.test"}},
		{name: "TLS 1.1 only", connection: object{"host": "db.test", "tls": true, "caCertificate": ca.pem}, cert: ca.leaf(t, []string{"db.test"}, nil, later), maxVersion: tls.VersionTLS11, hosts: host, names: []string{"db.test"}},
		{name: "tls=true in the URI", connection: object{"uri": "mongodb://db.test:27017/?tls=true", "caCertificate": ca.pem}, cert: ca.leaf(t, []string{"db.test"}, nil, later), hosts: host, ok: true, tls: true, names: []string{"db.test"}},
		{name: "default port in the URI", connection: object{"uri": "mongodb://DB.test/?ssl=true", "caCertificate": ca.pem}, cert: ca.leaf(t, []string{"db.test"}, nil, later), hosts: host, ok: true, tls: true, names: []string{"db.test"}},
		{name: "IP address", connection: object{"host": "127.0.0.1", "tls": true, "caCertificate": ca.pem}, cert: ca.leaf(t, nil, []net.IP{net.ParseIP("127.0.0.1")}, later), hosts: ip, ok: true, tls: true, names: []string{""}},
		{name: "IPv6 address", connection: object{"uri": "mongodb://[::1]:27017/?tls=true", "caCertificate": ca.pem}, cert: ca.leaf(t, nil, []net.IP{net.ParseIP("::1")}, later), hosts: []string{"[::1]:27017"}, ok: true, tls: true, names: []string{""}},
		// The seed says it is a secondary and names the primary, which the
		// driver must reach under the primary's own name.
		{name: "second host", connection: object{"host": "db.test", "tls": true, "caCertificate": ca.pem}, cert: ca.leaf(t, []string{"db.test", "db2.test"}, nil, later), hosts: []string{"db.test:27017", "db2.test:27017"},
			hello: func(b []byte, r request) []byte {
				b = bsoncore.AppendStringElement(b, "setName", "rs0")
				b = bsoncore.AppendStringElement(b, "primary", "db2.test:27017")
				idx, b := bsoncore.AppendArrayElementStart(b, "hosts")
				b = bsoncore.AppendStringElement(b, "0", "db.test:27017")
				b = bsoncore.AppendStringElement(b, "1", "db2.test:27017")
				b, _ = bsoncore.AppendArrayEnd(b, idx)
				if r.server != "db2.test" {
					b = bsoncore.AppendBooleanElement(b, "ismaster", false)
					b = bsoncore.AppendBooleanElement(b, "isWritablePrimary", false)
					b = bsoncore.AppendBooleanElement(b, "secondary", true)
				}
				return b
			}, ok: true, tls: true, names: []string{"db.test", "db2.test"}},
		{name: "IP address not in the certificate", connection: object{"host": "127.0.0.1", "tls": true, "caCertificate": ca.pem}, cert: ca.leaf(t, []string{"db.test"}, nil, later), hosts: ip, names: []string{""}},
		{name: "invalid host names allowed", connection: object{"host": "db.test", "tls": true, "caCertificate": ca.pem, "allowInvalidHostnames": true}, cert: ca.leaf(t, []string{"other.test"}, nil, later), hosts: host, ok: true, tls: true, names: []string{"db.test"}},
		{name: "invalid host names allowed, unknown CA", connection: object{"host": "db.test", "tls": true, "caCertificate": ca.pem, "allowInvalidHostnames": true}, cert: stranger.leaf(t, []string{"db.test"}, nil, later), hosts: host, names: []string{"db.test"}},
		{name: "auto, TLS server", connection: object{"host": "db.test", "tls": "auto", "caCertificate": ca.pem}, cert: ca.leaf(t, []string{"db.test"}, nil, later), hosts: host, ok: true, tls: true, names: []string{"db.test"}},
		{name: "auto, unknown CA", connection: object{"host": "db.test", "tls": "auto", "caCertificate": ca.pem}, cert: stranger.leaf(t, []string{"db.test"}, nil, later), hosts: host, names: []string{"db.test"}},
		{name: "auto, plaintext server", connection: object{"host": "db.test", "tls": "auto"}, plaintext: true, hosts: host, ok: true},
		{name: "TLS to a plaintext server", connection: object{"host": "db.test", "tls": true, "caCertificate": ca.pem}, plaintext: true, hosts: host},
		{name: "plaintext to a TLS server", connection: object{"host": "db.test", "tls": false}, cert: ca.leaf(t, []string{"db.test"}, nil, later), hosts: host},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := &fake{t: t, reachable: tt.hosts, hello: tt.hello}
			if !tt.plaintext {
				f.tls = &tls.Config{Certificates: []tls.Certificate{tt.cert}, MaxVersion: tt.maxVersion}
			}
			cfg := config
			tt.connection["databases"] = []string{"store"}
			cfg.Config = raw(object{"connection": tt.connection, "advanced": object{"namespaceAllowlist": []string{"store.items"}, "serverSelectionTimeoutMs": 1000}})
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			res := probe(ctx, f.session(), gpp.TestParams{Connection: cfg})
			if res.OK != tt.ok {
				t.Fatalf("OK %t: %+v", res.OK, res.Error)
			}
			if !tt.ok && res.Error.Message != errDial.Error() {
				t.Fatalf("%+v", res.Error)
			}
			if tt.ok && res.Checks[2].Detail != fmt.Sprintf("TLS enabled: %t", tt.tls) {
				t.Fatalf("%+v", res.Checks)
			}
			if names := slices.Compact(slices.Sorted(slices.Values(f.serverNames()))); !slices.Equal(names, tt.names) {
				t.Fatalf("server names %q", names)
			}
		})
	}
}

// GRAI's dialer finishes the TLS handshake before it returns a connection,
// under the dial's context: a server that never answers the handshake fails
// the dial when the context ends.
func TestDialerHandshake(t *testing.T) {
	ca := newIssuer(t, "draft CA")
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	config := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	f := &fake{t: t, tls: &tls.Config{Certificates: []tls.Certificate{ca.leaf(t, []string{"db.test"}, nil, time.Now().Add(time.Hour))}}}
	state := newWireState()
	conn, err := dialer{Session: f.session(), tls: config, wire: state}.DialContext(t.Context(), "tcp", "db.test:27017")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c, ok := conn.(*wireGuard).Conn.(*tls.Conn)
	if !ok || !c.ConnectionState().HandshakeComplete || c.ConnectionState().ServerName != "db.test" || config.ServerName != "" {
		t.Fatalf("%T %+v", conn.(*wireGuard).Conn, config)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	silent := make(chan net.Conn, 1)
	go func() {
		if c, err := listener.Accept(); err == nil {
			silent <- c
		}
	}()
	w := worker.Session{Dial: func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if conn, err := (dialer{Session: w, tls: config, wire: state}).DialContext(ctx, "tcp", "db.test:27017"); err == nil || time.Since(start) > 5*time.Second || state.refusal() != nil {
		t.Fatal(conn, err, time.Since(start))
	}
	select {
	case c := <-silent:
		c.Close()
	default:
	}
}
