//go:build !sqlserver && !oracle

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

// longPlugin is the name of the authentication plugin a hostile server's
// greeting asks for. The MySQL driver logs it during a connection test.
var longPlugin = strings.Repeat("p", 1<<20)

// answers runs a connection test and fails unless it answers within 20 s. A
// call that waits for a log nobody reads never answers.
func (c client) answers(t *testing.T) gpp.TestResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	raw, err := c.peer.Call(ctx, gpp.MethodConnectorTest, gpp.TestParams{Connection: c.conn, CallToken: c.token, Generation: generation, Egress: c.grant, TimeoutMs: 15000})
	var res gpp.TestResult
	if err != nil || json.Unmarshal(raw, &res) != nil {
		t.Errorf("connection test: %v %.300s", err, raw)
	}
	return res
}

// survivesLogFlood plays a hostile server's attack on the worker's log: one
// connection test of a server whose greeting names longPlugin, then a driver
// panic, then sixteen such tests at once, as many as the worker serves at a
// time. Every call answers, and a later call is served. token gives each
// call its token.
func survivesLogFlood(t *testing.T, peer *gpp.JsonRpcPeer, token func(client) client) {
	t.Helper()
	long := hostile(peer, "mysql", loopback(t, mysqlPluginServer(longPlugin, nil)), "disable")
	poison := hostile(peer, "mysql", loopback(t, mysqlPluginServer("mysql_native_password", mysqlPanics)), "disable")
	if token(long).answers(t); t.Failed() {
		t.FailNow()
	}
	if _, err := token(poison).queryWithin(t, "SELECT 2"); err == nil || !strings.HasSuffix(err.Error(), ": "+errDriverFailed.Error()) {
		t.Fatalf("want the driver panic reported, got %v", err)
	}
	var wg sync.WaitGroup
	for range 16 {
		c := token(long)
		wg.Go(func() { c.answers(t) })
	}
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}
	// The server refuses the statement: the worker had a slot for it.
	if _, err := token(poison).queryWithin(t, "SELECT 3"); err == nil || !strings.HasSuffix(err.Error(), ": "+failedMessage) {
		t.Fatalf("want the later call served, got %v", err)
	}
}

func TestStuckLogLeavesWorkerUsable(t *testing.T) {
	// The worker's log is standard error, a pipe the core reads. While
	// nobody read it, a guarded driver panic and the MySQL driver's log of
	// what a server sent never answered, and sixteen such calls took every
	// request slot of the worker for good.
	w := stuckLog(t)
	survivesLogFlood(t, inProcess(t), func(c client) client { return c })
	select {
	case <-w.entered:
	default:
		t.Fatal("nothing was written to the log, so it was never stuck")
	}
	// The MySQL driver's own logger writes to standard error itself, past
	// the stuck log, and waits for the write.
	w.unblock()
	if !strings.Contains(w.logBuffer.String(), "[mysql] ") {
		t.Fatal("the MySQL driver did not log through the worker's log")
	}
}

// passwordSecret answers the worker's secret requests with a password.
type passwordSecret string

func (p passwordSecret) GetSecret(context.Context, string, string) (gpp.ResolvedSecret, error) {
	return gpp.ResolvedSecret{Text: []byte(p)}, nil
}

func (passwordSecret) GetLogin(context.Context, string, string) (gpp.ResolvedLogin, error) {
	return gpp.ResolvedLogin{}, errors.New("no login")
}

func (passwordSecret) GetMeta(context.Context, string, string) (gpp.SecretMetaResult, error) {
	return gpp.SecretMetaResult{Set: true, Source: "local"}, nil
}

func TestCoreKeepsReadingTheWorkerLog(t *testing.T) {
	// The core read a worker's standard error line by line and stopped at
	// the first line over 64 KiB, such as the MySQL driver's log of a
	// 1 MiB plugin name. Every later write to it then blocked. The worker
	// runs here as the core runs it, behind the core's own reader. The
	// worker cuts each entry of the MySQL driver to 2 KiB, so this fails
	// only if that cut and the core's reader both give way: internal/gpp
	// tests the reader alone with longer lines.
	if runtime.GOOS == "windows" {
		t.Skip("the worker starts through a shell script")
	}
	home := t.TempDir()
	script := filepath.Join(home, "sql-worker")
	body := "#!/bin/sh\nGRAI_SQL_TEST_CHILD=1\nexport GRAI_SQL_TEST_CHILD\nexec '" + strings.ReplaceAll(os.Args[0], "'", `'\''`) + "' '-test.run=^TestSQLChild$'\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	registry := gpp.NewSecretCallbackRegistry()
	mgr := gpp.NewHostManager(gpp.HostManagerConfig{GraiHome: home, DisableSandbox: true, IdleTimeout: -1}, registry)
	t.Cleanup(func() { mgr.ShutdownAll(context.Background()) })
	spec := gpp.HostSpec{ID: "go-sql", Version: "0.1.0", JarPath: script, Native: true}
	if spec.Generation() != generation {
		t.Fatalf("the worker's generation is %s", spec.Generation())
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	host, err := mgr.GetOrStart(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	// A token allows a few secret reads, so each call gets its own.
	survivesLogFlood(t, host.Peer(), func(c client) client {
		permit, err := registry.Open(host.Instance, generation, c.conn.ID, "call", c.conn.SecretFields, passwordSecret("secret"), nil, nil, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(permit.Close)
		c.token = permit.Token()
		return c
	})
}
