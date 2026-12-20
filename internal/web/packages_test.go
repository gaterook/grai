package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/ops"
)

type blockingPackageSource struct {
	ready    atomic.Bool
	attempts atomic.Int32
	started  chan struct{}
	release  chan struct{}
}

func (f *blockingPackageSource) ConnectorPackage(kind string) (ops.PackageStatus, error) {
	if kind == "mcp-server" {
		return ops.PackageStatus{State: "builtin"}, nil
	}
	if f.ready.Load() {
		return ops.PackageStatus{State: "cached", Received: 100, Total: 100}, nil
	}
	return ops.PackageStatus{State: "missing", Total: 100}, nil
}

func (f *blockingPackageSource) PrefetchConnector(ctx context.Context, kind string) error {
	if f.attempts.Add(1) == 1 {
		close(f.started)
		select {
		case <-f.release:
			return errors.New("secret mirror URL")
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	f.ready.Store(true)
	return nil
}

func TestPackagePreparationAuthAndRetry(t *testing.T) {
	src := &blockingPackageSource{started: make(chan struct{}), release: make(chan struct{})}
	// The page is not listening: the handler checks the Host against the port it would have.
	s := Server{downloads: newPackageDownloads(src), port: 1}
	defer s.Close(context.Background())
	sessionID, sessionCSRF, err := s.newSession()
	if err != nil {
		t.Fatal(err)
	}
	h := s.routes()
	do := func(method, kind string, session, csrf bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "/api/connector-types/"+kind+"/package", nil)
		req.Host = "127.0.0.1:1"
		if session {
			req.AddCookie(&http.Cookie{Name: s.sessionCookieName(), Value: sessionID})
		}
		if csrf {
			req.Header.Set(csrfHeaderName, sessionCSRF)
		}
		r := httptest.NewRecorder()
		h.ServeHTTP(r, req)
		if strings.Contains(r.Body.String(), "secret") {
			t.Fatal("private download error leaked")
		}
		return r
	}
	if do("GET", "mysql", false, false).Code != 401 || do("POST", "mysql", true, false).Code != 403 ||
		do("GET", "mysql", true, false).Code != 403 ||
		do("POST", "unknown", true, true).Code != 404 || do("POST", "mcp-server", true, true).Code != 200 {
		t.Fatal("missing session, CSRF, type or built-in guard")
	}
	if got := do("GET", "mysql", true, true); got.Code != 200 || !strings.Contains(got.Body.String(), "missing") || src.attempts.Load() != 0 {
		t.Fatalf("GET must have no side effects: %d %s", got.Code, got.Body)
	}
	if got := do("POST", "mysql", true, true); got.Code != 202 {
		t.Fatalf("prefetch response: %d", got.Code)
	}
	select {
	case <-src.started:
	case <-time.After(3 * time.Second):
		t.Fatal("background job did not start")
	}
	for range 3 {
		got := do("POST", "mysql", true, true)
		if got.Code != 202 || !strings.Contains(got.Body.String(), "downloading") {
			t.Fatalf("expected a single in-flight download: %d %s", got.Code, got.Body)
		}
	}
	wait := func(state string) {
		t.Helper()
		end := time.Now().Add(3 * time.Second)
		for {
			got := do("GET", "mysql", true, true)
			if got.Code == 200 && strings.Contains(got.Body.String(), state) {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("waiting for %s: %d %s", state, got.Code, got.Body)
			}
			time.Sleep(time.Millisecond)
		}
	}
	close(src.release)
	wait("failed")
	if src.attempts.Load() != 1 {
		t.Fatal("duplicate job")
	}
	if got := do("POST", "mysql", true, true); got.Code != 202 {
		t.Fatalf("retry response: %d", got.Code)
	}
	wait("cached")
	if src.attempts.Load() != 2 {
		t.Fatal("expected one explicit retry")
	}
}
