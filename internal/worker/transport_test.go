package worker

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

func TestTransport(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Redirect(w, r, "/another-path", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	host, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	n, _ := strconv.Atoi(port)
	grant := gpp.EgressGrant{Hosts: []string{host}, TCP: []string{server.Listener.Addr().String()}, AllowPrivate: []string{"127.0.0.0/8"}}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	cfg, _ := json.Marshal(map[string]any{"advanced": map[string]any{"caCertificate": string(cert)}})
	c := gpp.ConnectionConfig{Config: cfg}
	for _, tc := range []struct {
		name   string
		change func(*gpp.EgressGrant)
	}{
		{"unspecified-host", func(g *gpp.EgressGrant) { g.Hosts = nil }},
		{"missing-port", func(g *gpp.EgressGrant) { g.TCP = nil }},
		{"core-port", func(g *gpp.EgressGrant) { g.CorePorts = []int{n} }},
		{"denied-local", func(g *gpp.EgressGrant) { g.AllowPrivate = nil }},
		{"permitted", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := grant
			if tc.change != nil {
				tc.change(&g)
			}
			req, _ := http.NewRequestWithContext(t.Context(), "POST", server.URL, nil)
			resp, err := transport(t.Context(), c, g, Session{})(req)
			if err == nil {
				defer resp.Body.Close()
			}
			if tc.change != nil && err == nil {
				t.Error("sent denied request")
			}
			if tc.change == nil && (err != nil || resp.StatusCode != 307) {
				t.Fatalf("redirect: %v, %v", resp, err)
			}
		})
	}
	if calls.Load() != 1 {
		t.Fatalf("%d requests", calls.Load())
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	req, _ := http.NewRequestWithContext(t.Context(), "GET", server.URL, nil)
	if _, err := transport(ctx, c, grant, Session{})(req); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, ip := range []string{"0.0.0.0", "169.254.169.254", "::ffff:169.254.169.254", "fd00:ec2::254", "100.100.100.200", "ff02::1", "fe80::1"} {
		if permitted(netip.MustParseAddr(ip), gpp.EgressGrant{AllowPrivate: []string{"0.0.0.0/0", "::/0"}}) {
			t.Errorf("accepted %s", ip)
		}
	}
}

// The transport inflates gzip answers, and a reader's cap bounds the inflated
// bytes rather than the compressed ones.
func TestTransportInflatesWithinReaderCap(t *testing.T) {
	const limit = 1 << 20
	var compressed bytes.Buffer
	z := gzip.NewWriter(&compressed)
	z.Write(bytes.Repeat([]byte("0"), 64<<20))
	z.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			t.Error("the request did not accept gzip")
		}
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(compressed.Bytes())
	}))
	defer server.Close()
	host, _, _ := net.SplitHostPort(server.Listener.Addr().String())
	grant := gpp.EgressGrant{Hosts: []string{host}, TCP: []string{server.Listener.Addr().String()}, AllowPrivate: []string{"127.0.0.0/8"}}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	cfg, _ := json.Marshal(map[string]any{"advanced": map[string]any{"caCertificate": string(cert)}})
	req, _ := http.NewRequestWithContext(t.Context(), "GET", server.URL, nil)
	resp, err := transport(t.Context(), gpp.ConnectionConfig{Config: cfg}, grant, Session{})(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || !resp.Uncompressed || len(b) != limit+1 || compressed.Len() > limit {
		t.Fatal(err, resp.Uncompressed, len(b), compressed.Len())
	}
}

func TestSafeError(t *testing.T) {
	_, err := safe(nil, errors.New("secret embedded by a downstream library"))
	if strings.Contains(err.Error(), "secret") {
		t.Fatal("driver error leaked")
	}
	_, err = safe(nil, PublicError("safe summary"))
	if !strings.Contains(err.Error(), "safe summary") {
		t.Fatal("missing diagnostic")
	}
}

func TestPineconeGrant(t *testing.T) {
	c := gpp.ConnectionConfig{Type: "pinecone"}
	g := gpp.EgressGrant{Hosts: []string{"api.pinecone.io"}, TCP: []string{"api.pinecone.io:443"}, AllowPrivate: []string{"127.0.0.0/8"}}
	for _, address := range []string{"api.pinecone.io:443", "name.svc.region.pinecone.io:443", "name.svc.region.pinecone.io.com:443", "data.pinecone.io:443", "api.pinecone.io:80", "localhost:443"} {
		got := httpGrant(c, g, address)
		want := address == "api.pinecone.io:443" || address == "name.svc.region.pinecone.io:443"
		if _, _, err := checkEndpoint(address, got); (err == nil) != want || len(got.AllowPrivate) != 0 {
			t.Errorf("%s grant %+v", address, got)
		}
	}
}

func TestSeedGrants(t *testing.T) {
	records := []*net.SRV{{Target: "node.db.example.org.", Port: 27017}, {Target: "server.unrelated.org.", Port: 27017}}
	for _, s := range []string{"node.db.example.org:27017", "node.db.example.org:27016", "server.unrelated.org:27017", "another.db.example.org:27017"} {
		if allowedSeed("cluster.db.example.org", s, records) != (s == "node.db.example.org:27017") {
			t.Error(s)
		}
	}
}

func TestS3BucketGrant(t *testing.T) {
	c := gpp.ConnectionConfig{Type: "s3", Config: json.RawMessage(`{"region":"us-east-1"}`)}
	g := gpp.EgressGrant{Hosts: []string{"s3.us-east-1.amazonaws.com", "sts.us-east-1.amazonaws.com"}, TCP: []string{"s3.us-east-1.amazonaws.com:443", "sts.us-east-1.amazonaws.com:443"}}
	for addr, allow := range map[string]bool{"logs.s3.us-east-1.amazonaws.com:443": true, "logs.s3.us-east-1.amazonaws.com:80": false, "logs.sts.us-east-1.amazonaws.com:443": false, "logs.s3.us-east-1.amazonaws.com.evil.test:443": false, "logs..s3.us-east-1.amazonaws.com:443": false} {
		if _, _, err := checkEndpoint(addr, httpGrant(c, g, addr)); (err == nil) != allow {
			t.Fatalf("%s: %v", addr, err)
		}
	}
}

func TestGoogleGrant(t *testing.T) {
	g := gpp.EgressGrant{TCP: []string{"www.googleapis.com:443"}}
	c := gpp.ConnectionConfig{Type: "gcp", Config: json.RawMessage("{}")}
	for addr, ok := range map[string]bool{"compute.googleapis.com:443": true, "billing-123.us.run.app:443": true, "compute.googleapis.com.invalid:443": false, "example.com:443": false, "any.run.app:80": false} {
		if _, _, e := checkEndpoint(addr, httpGrant(c, g, addr)); (e == nil) != ok {
			t.Fatal(addr, e)
		}
	}
	r, _ := http.NewRequest("GET", "https://billing-123.us.run.app/", nil)
	r.Header.Set("Authorization", "Bearer test-only")
	if _, e := transport(t.Context(), c, g, Session{})(r); e != forbidden {
		t.Fatal(e)
	}
}

func TestAzureDataGrant(t *testing.T) {
	grant := gpp.EgressGrant{TCP: []string{"login.microsoftonline.com:443"}}
	for name, ok := range map[string]bool{"demo.blob.core.windows.net": true, "demo.vault.azure.net": true, "demo.azconfig.io": true, "demo.azconfig.azure.us": false, "demo.evil.vault.azure.net": false, "demo.blob.core.windows.net.invalid": false} {
		if azureDataHost("AzureCloud", name, grant) != ok {
			t.Fatal(name)
		}
	}
}

func TestHTTPResourcePins(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer server.Close()
	addr := server.Listener.Addr().String()
	grant := gpp.EgressGrant{Hosts: []string{"127.0.0.1"}, TCP: []string{addr}, AllowPrivate: []string{"127.0.0.1/32"}}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	hash := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
	for _, match := range []bool{true, false} {
		if !match {
			hash[0] ^= 1
		}
		cfg, _ := json.Marshal(map[string]any{"baseUrls": []string{server.URL}, "tls": map[string]any{"caCertificates": string(ca), "minVersion": "TLSv1.3", "pins": []string{"sha256/" + base64.StdEncoding.EncodeToString(hash[:])}}})
		req, _ := http.NewRequestWithContext(t.Context(), "GET", server.URL, nil)
		r, err := transport(t.Context(), gpp.ConnectionConfig{Type: "http", Config: cfg}, grant, Session{})(req)
		if err == nil {
			r.Body.Close()
		}
		if (err == nil) != match {
			t.Errorf("pin match %v, error %v", match, err)
		}
	}
}

func TestSignedAWSOrigins(t *testing.T) {
	c := gpp.ConnectionConfig{Type: "aws"}
	g := gpp.EgressGrant{TCP: []string{"sts.eu-west-1.amazonaws.com:443"}, AllowPrivate: []string{"10.0.0.0/8"}}
	for addr, want := range map[string]bool{"iam.amazonaws.com:443": true, "queue.eu-west-1.api.aws:443": true, "s3.cn-north-1.amazonaws.com.cn:443": true, "runtime.sagemaker.eu-west-1.amazonaws.com:8443": true, "iam.amazonaws.com:8443": false, "api.amazonaws.com.invalid:443": false, "a.notamazonaws.com:443": false} {
		got := httpGrant(c, g, addr)
		if (len(got.Hosts) > 0) != want || len(got.AllowPrivate) > 0 {
			t.Errorf("grant %s = %v", addr, got)
		}
	}
}
