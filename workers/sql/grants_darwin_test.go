//go:build !sqlserver && !oracle

package main

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

func TestNativeHostLiteralGrants(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	home := t.TempDir()
	spec := nativeHostSpec(t, ctx, home)
	t.Setenv("HOME", t.TempDir())
	mgr := gpp.NewHostManager(gpp.HostManagerConfig{GraiHome: home}, nil)
	defer mgr.ShutdownAll(ctx)
	dir := t.TempDir()
	file := sqliteFixture(t, filepath.Join(dir, "notes.db"), "WAL", "notes")
	conn := fileConnection(file)
	args := js(object{"sql": "INSERT INTO notes VALUES (1)"})
	policy := gpp.PolicyView{Section: openPolicy}
	check := func(write bool) {
		t.Helper()
		host, err := mgr.GetOrStart(ctx, spec)
		if err != nil || host.Sandbox != "sandbox-exec" {
			t.Fatalf("sandboxed host: %v", err)
		}
		res, err := host.Test(ctx, gpp.TestParams{Generation: spec.Generation(), CallToken: "test", Connection: conn})
		if err != nil || !res.OK {
			t.Fatalf("WAL probe: %v, %+v", err, res.Error)
		}
		call := gpp.ToolCall{CallID: "prepare", Tool: "sql_execute", Arguments: args}
		prep, err := host.Prepare(ctx, gpp.PrepareParams{Generation: spec.Generation(), Connection: conn, Call: call, CallToken: "prepare", Policy: policy, Limits: callLimits})
		if err != nil || prep.Outcome != gpp.PreparedApproval || prep.Preview == nil {
			t.Fatalf("prepare: %v, %+v", err, prep)
		}
		out, err := host.Execute(ctx, gpp.ExecuteParams{Generation: spec.Generation(), Connection: conn, Tool: call.Tool, Arguments: args, CallID: "approval", CallToken: "execute", Approved: true, ApprovalID: "approval", ApprovedPayload: prep.Preview.Payload, PreparedState: prep.PreparedState, Policy: policy, Limits: callLimits})
		if ok := err == nil && !out.IsError; ok != write || !host.Alive() {
			t.Fatalf("want write success %v: %v, %+v", write, err, out)
		}
	}
	check(false)
	onlyFiles(t, dir, "notes.db")
	spec.ReadWriteFiles = []string{file, file + "-journal", file + "-wal", file + "-shm"}
	check(true)
	db, err := sql.Open("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM notes").Scan(&count); err != nil || count != 1 {
		t.Fatalf("got %d rows, want exactly one: %v", count, err)
	}
}
