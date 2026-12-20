//go:build !sqlserver && !oracle

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

// isolationSecrets gives every call the password "secret".
type isolationSecrets struct{}

func (isolationSecrets) GetSecret(context.Context, string, string) (gpp.ResolvedSecret, error) {
	return gpp.ResolvedSecret{Text: []byte("secret"), Version: "v1"}, nil
}

func (isolationSecrets) GetLogin(context.Context, string, string) (gpp.ResolvedLogin, error) {
	return gpp.ResolvedLogin{Username: "reader", Password: []byte("secret"), Version: "v1"}, nil
}

func (isolationSecrets) GetMeta(context.Context, string, string) (gpp.SecretMetaResult, error) {
	return gpp.SecretMetaResult{Set: true, Source: "local", Version: "v1"}, nil
}

// isolationWorker builds the worker and returns a host manager and the spec
// of its hosts, as the core starts them.
func isolationWorker(t *testing.T, ctx context.Context) (*gpp.HostManager, gpp.HostSpec) {
	t.Helper()
	home := t.TempDir()
	path := filepath.Join(home, "sql-worker.exe")
	build := exec.CommandContext(ctx, "go", "build", "-trimpath", "-ldflags=-s -w", "-o", path, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	mgr := gpp.NewHostManager(gpp.HostManagerConfig{GraiHome: home, JavaPath: filepath.Join(home, "absent-java")}, nil)
	t.Cleanup(func() {
		stop, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		mgr.ShutdownAll(stop)
	})
	spec := gpp.HostSpec{ID: "go-sql", Version: "0.1.0", JarPath: path, Native: true, SandboxMode: gpp.SandboxTrustedFirstParty, TypeToolHashes: map[string]map[string]string{}}
	var defs []gpp.TypeTools
	if err := json.Unmarshal(manifest, &defs); err != nil {
		t.Fatal(err)
	}
	for _, typ := range defs {
		hashes := map[string]string{}
		for _, tool := range typ.Tools {
			h, err := gpp.PublishedDefinitionHash(tool)
			if err != nil {
				t.Fatal(err)
			}
			hashes[tool.Name] = h
		}
		spec.TypeToolHashes[typ.Type] = hashes
	}
	return mgr, spec
}

// isolationClient is a client of the server on a loopback port through a
// host, with a call token the core opened for that host.
func isolationClient(t *testing.T, mgr *gpp.HostManager, host *gpp.HostProcess, kind string, port int) client {
	t.Helper()
	permit, err := mgr.Registry().Open(host.Instance, generation, "hostile", "call", []string{"/credentials/password"}, isolationSecrets{}, nil, nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(permit.Close)
	c := hostile(host.Peer(), kind, port, "disable")
	c.token = permit.Token()
	return c
}

// isolationTest runs a connection test through a host, as the core does.
func isolationTest(ctx context.Context, host *gpp.HostProcess, c client) (gpp.TestResult, error) {
	return host.Test(ctx, gpp.TestParams{Generation: generation, CallToken: c.token, Connection: c.conn, Egress: c.grant, TimeoutMs: 15000})
}

// mysqlColumnCount is a MySQL server that answers the first query with a
// result set of count columns and then sends nothing more. The MySQL driver
// sizes the column list of a query's rows by the count before any column
// arrives. Other statements succeed.
func mysqlColumnCount(count int) func(net.Conn) {
	return func(c net.Conn) {
		seq := byte(0)
		packet := func(payload []byte) error {
			if _, err := c.Write([]byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), seq}); err != nil {
				return err
			}
			seq++
			_, err := c.Write(payload)
			return err
		}
		read := func() ([]byte, error) {
			h := make([]byte, 4)
			if _, err := io.ReadFull(c, h); err != nil {
				return nil, err
			}
			seq = h[3] + 1
			b := make([]byte, int(h[0])|int(h[1])<<8|int(h[2])<<16)
			_, err := io.ReadFull(c, b)
			return b, err
		}
		caps := uint32(1 | 4 | 8 | 0x200 | 0x2000 | 0x8000 | 0x20000 | 0x80000)
		greeting := append([]byte{10}, "8.0.36\x00"...)
		greeting = append(greeting, 1, 0, 0, 0)
		greeting = append(greeting, "abcdefgh"...)
		greeting = append(greeting, 0, byte(caps), byte(caps>>8), 0xff, 2, 0, byte(caps>>16), byte(caps>>24), 21)
		greeting = append(greeting, make([]byte, 10)...)
		greeting = append(greeting, "ijklmnopqrst\x00mysql_native_password\x00"...)
		if packet(greeting) != nil {
			return
		}
		if _, err := read(); err != nil {
			return
		}
		ok := []byte{0, 0, 0, 2, 0, 0, 0}
		packet(ok)
		for {
			cmd, err := read()
			if err != nil {
				return
			}
			if len(cmd) > 0 && cmd[0] == 3 && strings.HasPrefix(string(cmd[1:]), "SELECT") {
				packet(lenenc(count))
				io.Copy(io.Discard, c)
				return
			}
			packet(ok)
		}
	}
}

// TestDisposableWorkerStopsAtMemoryCap tests a draft against a MySQL server
// that announces 16,777,215 columns in a four-byte packet. The driver's column
// list for them takes about 800 MiB: the draft's disposable worker stops at
// its 512 MiB cap, while the shared worker keeps passing the saved SQLite
// connection's tests in the same process.
func TestDisposableWorkerStopsAtMemoryCap(t *testing.T) {
	if testing.Short() {
		t.Skip("requires a worker build")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	mgr, spec := isolationWorker(t, ctx)

	sharedSpec := spec
	sharedSpec.MemoryCapMB = gpp.SharedMemoryCapMB
	shared, err := mgr.GetOrStart(ctx, sharedSpec)
	if err != nil {
		t.Fatal(err)
	}
	saved := gpp.TestParams{Generation: generation, CallToken: "saved", Connection: fileConnection(seed(t, t.TempDir()))}
	savedTest := func() {
		t.Helper()
		if res, err := shared.Test(ctx, saved); err != nil || !res.OK {
			t.Fatalf("the saved connection's test: %+v %v", res.Error, err)
		}
	}
	savedTest()

	draftSpec := spec
	draftSpec.MemoryCapMB = gpp.DisposableMemoryCapMB
	draft, release, err := mgr.StartDisposable(ctx, draftSpec, true)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	hostile := isolationClient(t, mgr, draft, "mysql", loopback(t, mysqlColumnCount(1<<24-1)))
	start := time.Now()
	_, err = isolationTest(ctx, draft, hostile)
	var capErr *gpp.MemoryCapError
	if !errors.As(err, &capErr) || capErr.CapMB != gpp.DisposableMemoryCapMB || !capErr.Disposable {
		t.Fatalf("the draft's test: %v", err)
	}
	took := time.Since(start)
	if exit := release(); exit.Code != gpp.WorkerMemoryCapExitCode || !exit.OutOfMemory || exit.Killed {
		t.Fatalf("the draft's worker ended with %+v", exit)
	}
	t.Logf("the draft's worker stopped at its cap %v after the test began", took)

	savedTest()
	if !shared.Alive() || len(mgr.RunningHostIDs()) != 1 {
		t.Fatal("the shared worker stopped")
	}
	if again, err := mgr.GetOrStart(ctx, sharedSpec); err != nil || again != shared {
		t.Fatalf("the shared worker was replaced: %v", err)
	}
}

// TestDisposableWorkerReadsLargeRowUnderCap reads a row of 60 MiB, within the
// largest answer the worker accepts in one call, on a disposable worker with
// its production cap: the cap leaves room for it and the worker ends cleanly.
func TestDisposableWorkerReadsLargeRowUnderCap(t *testing.T) {
	if testing.Short() {
		t.Skip("requires a worker build")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	mgr, spec := isolationWorker(t, ctx)
	spec.MemoryCapMB = gpp.DisposableMemoryCapMB
	draft, release, err := mgr.StartDisposable(ctx, spec, false)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	// A connection test reads at most a few MiB, so the row comes as a query.
	c := isolationClient(t, mgr, draft, "postgres", loopback(t, dataFake(standardStatuses(), binaryRows(1, 60<<20)).serve))
	c.check(t, "sql_query", object{"sql": "SELECT id, data FROM t"}, "[binary: "+strconv.Itoa(60<<20)+" bytes]")
	if exit := release(); exit.Code != 0 || exit.OutOfMemory || exit.Killed {
		t.Fatalf("the draft's worker ended with %+v", exit)
	}
}
