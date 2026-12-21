//go:build !sqlserver && !oracle

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/localpath"
	shared "github.com/gaterook/grai/internal/worker"
)

// Run the actual program in another process, without running any database
// services. The test binary must never write test harness output to stdout.
func TestSQLChild(t *testing.T) {
	if os.Getenv("GRAI_SQL_TEST_CHILD") == "1" {
		main()
		os.Exit(0)
	}
}

// TestMainLimitsMemory runs main in a child process, as the worker binary runs.
func TestMainLimitsMemory(t *testing.T) {
	if os.Getenv("GRAI_SQL_TEST_MAIN") == "1" {
		os.Stdin.Close()
		main()
		os.Stderr.WriteString(strconv.FormatInt(debug.SetMemoryLimit(-1), 10))
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestMainLimitsMemory$")
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GOMEMLIMIT=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "GRAI_SQL_TEST_MAIN=1")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("child: %v: %s", err, stderr.String())
	}
	if got := strings.TrimSpace(stderr.String()); !strings.HasSuffix(got, strconv.Itoa(shared.MemoryLimit)) {
		t.Fatalf("the worker's memory limit is %q, want %d", got, shared.MemoryLimit)
	}
}

func rpc(t *testing.T, home string, handler gpp.PeerHandler) *gpp.JsonRpcPeer {
	t.Helper()
	// The deadline kills a worker process that never exits, and with it any
	// call that never answers, so that the test fails rather than the whole
	// run. It bounds the process's whole life, which spans the test: a test
	// that runs two worker processes takes about 18 s under the race
	// detector, and load on a shared machine has stretched that past 20 s.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSQLChild$")
	cmd.Env = append(os.Environ(), "GRAI_SQL_TEST_CHILD=1")
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	peer := gpp.NewPeer(stdout, stdin, handler, gpp.PeerOptions{}).Start()
	t.Cleanup(func() {
		defer cancel()
		peer.Close()
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	})
	if _, err := peer.Call(ctx, gpp.MethodPluginLoad, gpp.LoadParams{Generation: generation, DataDir: home}); err == nil {
		t.Fatal("load accepted before handshake")
	}
	body, err := peer.Call(ctx, gpp.MethodHostHello, gpp.HelloParams{Protocol: 1, Core: gpp.HelloCore{ConnectorAPI: gpp.ConnectorAPIVersion}})
	var hello gpp.HelloResult
	if err != nil || json.Unmarshal(body, &hello) != nil || hello.Protocol != 1 {
		t.Fatalf("handshake: %s %v", body, err)
	}
	body, err = peer.Call(ctx, gpp.MethodPluginLoad, gpp.LoadParams{Generation: generation, Instance: 1, DataDir: filepath.Join(home, "plugin-data", "go-sql")})
	var result gpp.LoadedResult
	if err != nil || json.Unmarshal(body, &result) != nil || result.Generation != generation || len(result.Types) != 3 {
		t.Fatalf("load: %s %v", body, err)
	}
	for _, m := range result.Types {
		if len(m.Tools) != 10 {
			t.Fatalf("unexpected tools for %s", m.Type)
		}
		for _, tool := range m.Tools {
			mutation := tool.Name == "sql_execute" || tool.Name == "sql_cancel_query"
			if (tool.Nature != gpp.NatureRead) != mutation {
				t.Fatal("tool nature does not match the SQL contract")
			}
		}
	}
	return peer
}

func fileConnection(path string) gpp.ConnectionConfig {
	return gpp.ConnectionConfig{ID: "id", Type: "sqlite", Name: "work", Config: js(map[string]any{"connection": map[string]string{"file": path}})}
}

func seed(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "notes + data.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`CREATE TABLE owners(id INTEGER PRIMARY KEY);
 CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT NOT NULL, owner INTEGER REFERENCES owners(id));
 CREATE UNIQUE INDEX idx_body ON notes(body);
 CREATE VIEW all_notes AS SELECT * FROM notes;
 INSERT INTO notes(id,body) VALUES (1,'first'), (2,'O''Brien'), (3,'third');`); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSQLitePeer(t *testing.T) {
	home := t.TempDir()
	file := seed(t, t.TempDir())
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	peer := rpc(t, home, nil)
	ctx := t.Context()
	conn := fileConnection(file)
	p := gpp.TestParams{Generation: generation, Connection: conn, CallID: "test", CallToken: "scope"}
	body, err := peer.Call(ctx, gpp.MethodConnectorTest, p)
	var res gpp.TestResult
	if err != nil || json.Unmarshal(body, &res) != nil || !res.OK {
		t.Fatalf("test: %s %v", body, err)
	}
	health, err := peer.Call(ctx, gpp.MethodConnectorHealth, p)
	if err != nil || !bytes.Contains(health, []byte(`"state":"healthy"`)) {
		t.Fatalf("health: %s %v", health, err)
	}
	if _, err := peer.Call(ctx, gpp.MethodConnectorTest, gpp.TestParams{Generation: "wrong", CallToken: "scope", Connection: conn}); err == nil {
		t.Fatal("accepted stale generation")
	}
	limits := gpp.Limits{MaxRows: 2, MaxResponseBytes: 1 << 20, MaxCellChars: 512}
	// The core sends the connection's policy with every classify and execute.
	policy := gpp.PolicyView{Section: json.RawMessage(`{"allowlist":[]}`)}
	run := func(tool string, args string) gpp.ToolResult {
		t.Helper()
		call := gpp.ToolCall{CallID: "read", Tool: tool, Arguments: json.RawMessage(args)}
		raw, err := peer.Call(ctx, gpp.MethodConnectorClassify, gpp.ClassifyParams{Generation: generation, Call: call, Connection: conn, Policy: policy})
		var cls gpp.Classification
		if err != nil || json.Unmarshal(raw, &cls) != nil || cls.Kind != gpp.ClassificationRead {
			t.Fatalf("classify: %s %v", raw, err)
		}
		raw, err = peer.Call(ctx, gpp.MethodConnectorExecute, gpp.ExecuteParams{Policy: policy, Generation: generation, Connection: conn, Tool: tool, Arguments: call.Arguments, CallID: "read", CallToken: "scope", Limits: limits})
		var out gpp.ToolResult
		if err != nil || json.Unmarshal(raw, &out) != nil || out.IsError {
			t.Fatalf("read %s: %s %v", tool, raw, err)
		}
		return out
	}
	listing := run("sql_list_schemas", `{"connection":"work","pattern":"not%"}`)
	if !bytes.Contains(listing.StructuredContent, []byte(`"name":"notes"`)) || bytes.Contains(listing.StructuredContent, []byte("owners")) {
		t.Fatal(string(listing.StructuredContent))
	}
	detail := run("sql_describe_table", `{"table":"main.notes"}`)
	for _, field := range []string{`"primaryKey":["id"]`, `"name":"idx_body"`, `"refTable":"owners"`, `"name":"body"`} {
		if !bytes.Contains(detail.StructuredContent, []byte(field)) {
			t.Errorf("%s missing from %s", field, detail.StructuredContent)
		}
	}
	data := run("sql_query", `{"sql":"SELECT id, body FROM notes ORDER BY id"}`)
	if !data.Truncated || data.TruncatedReason != "row_limit" || len(data.Table.Rows) != 2 || data.Table.Columns[1].SourceColumn != "body" || data.Table.Columns[1].SourceTable != "notes" || len(data.StructuredContent) != 0 {
		t.Fatalf("bad rows: %+v", data)
	}
	item := run("sql_query", `{"sql":"SELECT body FROM notes WHERE body = 'O''Brien';"}`)
	if !reflect.DeepEqual(item.Table.Rows, []any{[]any{"O'Brien"}}) {
		t.Fatal(item.Table.Rows)
	}
	scalar := run("sql_query", `{"sql":"SELECT 42 AS answer"}`)
	if !reflect.DeepEqual(scalar.Table.Rows, []any{[]any{float64(42)}}) {
		t.Fatal(scalar.Table.Rows)
	}
	count := run("sql_query", `{"sql":"SELECT COUNT(*) FROM notes"}`)
	if !reflect.DeepEqual(count.Table.Rows, []any{[]any{float64(3)}}) {
		t.Fatal(count.Table.Rows)
	}
	limits.MaxCellChars = 2
	cut := run("sql_query", `{"sql":"SELECT body FROM notes"}`)
	if !cut.Truncated || cut.TruncatedReason != "size_limit" || len(cut.Table.Rows) != 0 {
		t.Fatal("unexpected cell truncation")
	}
	// Each request carries the policy, and the first one, whose statement is
	// permitted, runs: so each refusal after it comes from its statement. DDL
	// is never a read, the driver's error for an unknown column is never
	// quoted, and a read never runs a second statement.
	for _, c := range []struct{ sql, want string }{
		{"SELECT id FROM notes", ""},
		{"DROP TABLE notes", errPolicy.Error()},
		{"SELECT secret_value FROM notes", failedMessage},
		{"SELECT * FROM notes; DELETE FROM notes", errStatement.Error()},
	} {
		raw, err := peer.Call(ctx, gpp.MethodConnectorExecute, gpp.ExecuteParams{Policy: policy, Generation: generation, Connection: conn, Tool: "sql_query", Arguments: js(map[string]any{"sql": c.sql}), CallToken: "scope", Approved: true, Limits: limits})
		var out gpp.ToolResult
		var refused *gpp.RPCError
		if c.want == "" && (err != nil || json.Unmarshal(raw, &out) != nil || out.IsError) {
			t.Fatalf("%s: %s %v", c.sql, raw, err)
		}
		if c.want != "" && (!errors.As(err, &refused) || refused.Message != c.want || strings.Contains(err.Error(), "secret_value")) {
			t.Fatalf("%s: want the redacted error %q, got %v", c.sql, c.want, err)
		}
	}
	after, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("SQLite file changed")
	}
	if _, err := peer.Call(ctx, gpp.MethodHostShutdown, nil); err != nil {
		t.Fatal(err)
	}
}

func TestSQLiteIsolation(t *testing.T) {
	home := t.TempDir()
	public := t.TempDir()
	p := seed(t, home)
	private := filepath.Join(home, "grai.db")
	if err := os.Rename(p, private); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(public, "private-alias")
	if err := os.Link(private, alias); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{private, alias, filepath.Join(public, "missing.db"), private + "?mode=rwc"} {
		if _, err := sqliteFile(name, testFiles(t, home)); !errors.Is(err, errFile) {
			t.Fatalf("unexpected path success: %s", name)
		}
	}
	// A name that is not a full path is refused before any file-system
	// call, with a message that says which paths to use.
	for _, name := range []string{"relative.db", ":memory:"} {
		if _, err := sqliteFile(name, testFiles(t, home)); !errors.Is(err, localpath.ErrPathForm) {
			t.Fatalf("unexpected path success: %s", name)
		}
	}
	if _, err := os.Stat(filepath.Join(public, "missing.db")); !os.IsNotExist(err) {
		t.Fatal("created a missing database")
	}
	own := seed(t, public)
	q, err := newQuery(fileConnection(own), "")
	if err != nil {
		t.Fatal(err)
	}
	db, err := q.sqlite(testFiles(t, home))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("DELETE FROM notes"); err == nil {
		t.Fatal("the underlying SQLite handle permitted writes")
	}
	if e := os.Remove(own); e == nil {
		if e = os.Symlink(private, own); e == nil {
			if _, err := q.sqlite(testFiles(t, home)); !errors.Is(err, errFile) {
				t.Fatal("accepted changed symlink")
			}
		}
	}
}

func TestReadOnlyGrammar(t *testing.T) {
	c := fileConnection("/tmp/example.db")
	for _, s := range []string{"DROP TABLE t", "SELECT load_extension('x')", "SELECT * FROM attached.secret", "PRAGMA table_info('notes')", "SELECT * INTO tmp FROM t", "SELECT * FROM t FOR UPDATE", "SELECT 1;SELECT 2", "WITH x AS (DELETE FROM notes) SELECT * FROM x"} {
		if _, err := plan(c, "sql_query", js(map[string]string{"sql": s}), nil); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
	args := json.RawMessage(`{"sql":"SELECT * FROM notes"}`)
	if _, err := plan(c, "sql_query", args, json.RawMessage(`{"allowlist":["main.secrets"]}`)); err == nil {
		t.Fatal("ignored table restrictions")
	}
	if _, err := plan(c, "sql_execute", args, nil); err == nil {
		t.Fatal("mutation tool accepted")
	}
	if _, err := plan(c, "sql_query", json.RawMessage(`{"sql":"SELECT 1","connection":"another"}`), nil); err == nil {
		t.Fatal("wrong connection accepted")
	}
}

func TestRemoteRestrictions(t *testing.T) {
	for _, kind := range []string{"postgres", "mysql"} {
		c := gpp.ConnectionConfig{Type: kind, Config: json.RawMessage(`{"connection":{"host":"127.0.0.1","database":"app","port":5311,"sslMode":"disable"},"credentials":{"user":"reader"}}`)}
		q, err := plan(c, "sql_query", json.RawMessage(`{"sql":"SELECT id FROM notes WHERE body='secret'"}`), nil)
		if err != nil || q.mutation {
			t.Fatalf("bind: %v %v", q, err)
		}
		if _, err := newQuery(c, "other"); err == nil {
			t.Fatal("allowed an unselected database")
		}
		if _, _, err := q.target(t.Context(), gpp.EgressGrant{}); err == nil {
			t.Fatal("missing egress grant")
		}
		grant := gpp.EgressGrant{Hosts: []string{"127.0.0.1"}, TCP: []string{"127.0.0.1:5311"}, AllowPrivate: []string{"127.0.0.0/8"}}
		if _, _, err := q.target(t.Context(), grant); err != nil {
			t.Fatal(err)
		}
		grant.CorePorts = []int{5311}
		if _, _, err := q.target(t.Context(), grant); err == nil {
			t.Fatal("allowed core port")
		}
	}
	for _, ip := range []string{"169.254.169.254", "0.0.0.0", "::1", "10.0.0.1", "224.0.0.1"} {
		if permitted(netip.MustParseAddr(ip), gpp.EgressGrant{}, false) {
			t.Errorf("ungranted destination %s", ip)
		}
	}
	if permitted(netip.MustParseAddr("1.2.3.4"), gpp.EgressGrant{}, true) {
		t.Fatal("unencrypted remote destination")
	}
}

// Exercise the core launcher, native handshake, tool hashes, and platform
// sandbox from the same working tree that builds this worker.
func nativeHostSpec(t *testing.T, ctx context.Context, home string) gpp.HostSpec {
	t.Helper()
	if testing.Short() {
		t.Skip("requires a worker build")
	}
	workerPath := filepath.Join(home, "sql-worker.exe")
	build := exec.CommandContext(ctx, "go", "build", "-trimpath", "-ldflags=-s -w", "-o", workerPath, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	spec := gpp.HostSpec{ID: "go-sql", Version: "0.1.0", JarPath: workerPath, Native: true, SandboxMode: gpp.SandboxTrustedFirstParty, TypeToolHashes: map[string]map[string]string{}}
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
	return spec
}

func TestNativeHost(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	home := t.TempDir()
	spec := nativeHostSpec(t, ctx, home)
	mgr := gpp.NewHostManager(gpp.HostManagerConfig{GraiHome: home, JavaPath: filepath.Join(home, "absent-java")}, nil)
	defer mgr.ShutdownAll(ctx)
	host, err := mgr.GetOrStart(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	input := gpp.TestParams{Generation: spec.Generation(), CallToken: "scope", Connection: fileConnection(seed(t, t.TempDir()))}
	res, err := host.Test(ctx, input)
	if err != nil || !res.OK {
		t.Fatalf("sandboxed test: %v %+v", err, res.Error)
	}
}

func TestEmptySQLiteDatabase(t *testing.T) {
	file := filepath.Join(t.TempDir(), "empty.db")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	w := worker{files: testFiles(t, t.TempDir())}
	res := w.test(t.Context(), gpp.TestParams{Connection: fileConnection(file)})
	if !res.OK {
		t.Fatal(res.Error)
	}
	if info, err := os.Stat(file); err != nil || info.Size() != 0 {
		t.Fatal("read modified a zero-length database")
	}
}
