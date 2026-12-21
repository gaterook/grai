package duckdb

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

func TestNativeHostLiteralGrants(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	t.Setenv("HOME", t.TempDir())
	home := t.TempDir()
	bin := filepath.Join(home, "grai-duckdb-test-worker")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Link(self, bin); err != nil {
		t.Fatal(err)
	}
	mgr := gpp.NewHostManager(gpp.HostManagerConfig{GraiHome: home}, nil)
	defer mgr.ShutdownAll(ctx)
	file := writeFile(t, filepath.Join(t.TempDir(), "example.duckdb"), duckBytes(t))
	spec := gpp.HostSpec{ID: "go-duckdb", Native: true, JarPath: bin, SandboxMode: gpp.SandboxTrustedFirstParty, ReadWriteFiles: []string{file}}
	conn := connection(file)
	args := raw(obj{"sql": "INSERT INTO events VALUES (1)"})
	payload := preview(gpp.DescribeActionParams{Connection: conn, Call: gpp.ToolCall{Tool: execute, Arguments: args}}).Payload
	check := func(write bool) {
		t.Helper()
		host, err := mgr.GetOrStart(ctx, spec)
		if err != nil || host.Sandbox != "sandbox-exec" {
			t.Fatalf("sandboxed host: %v", err)
		}
		res, err := host.Test(ctx, gpp.TestParams{Generation: spec.Generation(), Connection: conn, CallToken: "test"})
		if err != nil || !res.OK {
			t.Fatalf("probe: %v, %+v", err, res.Error)
		}
		out, err := host.Execute(ctx, gpp.ExecuteParams{Generation: spec.Generation(), Connection: conn, Tool: execute, CallToken: "execute", Arguments: args, Approved: true, ApprovedPayload: payload})
		if ok := err == nil && !out.IsError; ok != write || !host.Alive() {
			t.Fatalf("want write success %v: %v, %+v", write, err, out)
		}
	}
	check(false)
	spec.ReadWriteFiles = append(spec.ReadWriteFiles, file+".wal")
	check(true)
	// Closing the writer checkpoints the table. The insert without the
	// journal grant must not have reached the next connection.
	db, err := sql.Open("duckdb", file)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM events").Scan(&count); err != nil || count != 1 {
		t.Fatalf("got %d rows, want exactly one: %v", count, err)
	}
}
