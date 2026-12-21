package packages

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"testing"
)

// loopbackOnly refuses, before any name lookup, every connection that would
// leave this computer. A test that loses a check then fails instead of
// reaching an outside host.
func loopbackOnly(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, fmt.Errorf("test: refused to connect to %s", addr)
	}
	return (&net.Dialer{}).DialContext(ctx, network, addr)
}

func TestMain(m *testing.M) {
	// TestJavaVendorArchive downloads the pinned JRE only on request.
	if os.Getenv("GRAI_TEST_DOWNLOAD_JAVA") != "1" {
		tr := http.DefaultTransport.(*http.Transport)
		tr.Proxy = nil
		tr.DialContext = loopbackOnly
	}
	os.Exit(m.Run())
}
