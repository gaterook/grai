package ops

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/store"
)

// Use the sibling release JARs only to seed disposable databases. Every
// connector operation must use the managed package mirror.
func jdbcFixture(t *testing.T, ctx context.Context, java, source, root, password, kind string) map[string]any {
	t.Helper()
	runtimeDir := filepath.Join(filepath.Dir(root), "runtime")
	cp := []string{filepath.Join(runtimeDir, "plugin-host.jar")}
	for _, module := range []string{"h2", "msaccess", "duckdb"} {
		jars, err := filepath.Glob(filepath.Join(runtimeDir, "modules", module+"-*.jar"))
		if err != nil || len(jars) != 1 {
			t.Fatalf("expected one %s fixture JAR in %s: %v", module, runtimeDir, err)
		}
		cp = append(cp, jars[0])
	}
	dir := t.TempDir()
	args := []string{"--enable-native-access=ALL-UNNAMED", "-Djava.io.tmpdir=" + dir, "-Duser.home=" + dir,
		"--class-path", strings.Join(cp, string(os.PathListSeparator)), source, kind}
	if kind != "h2" {
		file := filepath.Join(t.TempDir(), map[string]string{"msaccess": "notes.accdb", "duckdb": "notes.duckdb"}[kind])
		cmd := exec.CommandContext(ctx, java, append(args, file)...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s fixture: %v, %s", kind, err, out)
		}
		return map[string]any{"file": file}
	}
	cmd := exec.CommandContext(ctx, java, args...)
	cmd.Dir = dir
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stdin.Close()
		if err := cmd.Wait(); err != nil {
			t.Errorf("fixture process: %v, %s", err, stderr.String())
		}
	})
	if _, err = fmt.Fprintln(stdin, password); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal("fixture startup", err)
	}
	port, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || port < 1 || port > 65535 {
		t.Fatal("fixture port", line)
	}
	return map[string]any{"host": "127.0.0.1", "port": port, "database": "mem:shop", "user": "sa"}
}

func TestPackagedConnectorsJDBC(t *testing.T) {
	root := os.Getenv("GRAI_TEST_PACKAGE_DIR")
	if root == "" {
		t.Skip("set GRAI_TEST_PACKAGE_DIR and use -overlay from scripts/build.sh")
	}
	root, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := filepath.Abs(filepath.Join("testdata", "JdbcFixtures.java"))
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	home := t.TempDir()
	t.Setenv("GRAI_HOME", home)
	t.Setenv("GRAI_RUNTIME_DIR", "")
	t.Setenv("GRAI_NO_AUTO_UPDATE", "1")
	java, _, err := gpp.LocateJava("", home)
	if err != nil {
		t.Fatal(err)
	}
	password := rand.Text()
	mirror := httptest.NewServer(http.FileServer(http.Dir(root)))
	defer mirror.Close()
	t.Setenv("GRAI_BASE_URL", mirror.URL)
	t.Setenv("GRAI_JAVA_BASE_URL", mirror.URL+"/unexpected-java")
	eng, err := Open(Config{HomeDir: home, JavaPath: java})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(context.Background())
	if !eng.runtime.managed() {
		t.Fatal("missing package overlay")
	}
	idx := packages.Release()
	// Keep the fixture process alive until its subtest cleanup closes stdin.
	parentCtx := t.Context()
	for _, tc := range []struct{ kind, prefix string }{
		{"h2", "h2_"},
		{"msaccess", "access_"},
		{"duckdb", "duckdb_"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			// Each connector starts fresh JVMs, sometimes under Windows x64 emulation.
			ctx, cancel := context.WithTimeout(parentCtx, 2*time.Minute)
			t.Cleanup(cancel)
			asset, ok := idx.Driver(tc.kind)
			if !ok || asset.Platform != "" || asset.ID != tc.kind {
				t.Fatalf("%s must be a JDBC package", tc.kind)
			}
			name := "fixture-" + tc.kind
			fixtureJava, _, err := gpp.LocateJavaFor(tc.kind, java, home)
			if err != nil {
				t.Fatal(err)
			}
			config := jdbcFixture(t, ctx, fixtureJava, fixture, root, password, tc.kind)
			d, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: name, Type: tc.kind, Env: "dev", Config: config})
			if err != nil {
				t.Fatal(err)
			}
			if tc.kind == "h2" {
				if _, err = eng.SetDraftSecretDirect(ctx, d.ID, "/password", []byte(password), "test"); err != nil {
					t.Fatal(err)
				}
			}
			var dataDir string
			if tc.kind == "duckdb" {
				dataDir = t.TempDir()
				grant := map[string]any{"dataFolders": []any{dataDir}}
				if _, err := eng.PatchDraft(ctx, d.ID, grant, false); !errors.Is(err, ErrAccessDenied) {
					t.Fatalf("non-human folder grant: %v", err)
				}
				if _, err := eng.PatchDraft(ctx, d.ID, grant, true); err != nil {
					t.Fatal(err)
				}
			}
			check, err := eng.TestDraft(ctx, d.ID)
			if err != nil || !check.OK {
				t.Fatalf("connection test: %v, %+v", err, check.Error)
			}
			if !packages.Active(home, asset) {
				t.Fatal("JDBC package did not activate")
			}
			saved, err := eng.CommitDraft(ctx, CommitDraftRequest{DraftID: d.ID, DirectHuman: true, Actor: "test"})
			if err != nil || saved.Status != "committed" {
				t.Fatalf("save: %v, %s", err, saved.Status)
			}
			invoke := func(op string, args map[string]any) ToolCallResponse {
				t.Helper()
				args["connection"] = name
				raw, err := json.Marshal(args)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := eng.CallTool(ctx, ToolCallRequest{ClientName: "codex", Connection: name, ToolName: tc.prefix + op, ReadOnlyCall: op != "execute", Arguments: raw})
				if err != nil {
					t.Fatal(err)
				}
				return resp
			}
			call := func(op string, args map[string]any) ToolCallResponse {
				t.Helper()
				resp := invoke(op, args)
				if op != "execute" && (resp.Status != "ok" || resp.Result == nil || resp.Result.IsError) {
					t.Fatalf("%s: status %s %s %+v", op, resp.Status, resp.Reason, resp.Result)
				}
				return resp
			}
			verified := func(op string) {
				if testing.Verbose() {
					fmt.Printf("GRAI_EXEC_OK %s %s%s\n", tc.kind, tc.prefix, op)
				}
			}
			list := call("list_tables", map[string]any{}).Result
			if list.Table == nil || !bytes.Contains(mustJDBCRows(t, list.Table.Rows), []byte("NOTES")) {
				t.Fatalf("missing table: %+v", list)
			}
			verified("list_tables")
			detail := call("describe_table", map[string]any{"table": "NOTES"}).Result
			var desc struct {
				Name    string
				Columns []struct{ Name string }
			}
			if json.Unmarshal(detail.StructuredContent, &desc) != nil || desc.Name != "NOTES" || len(desc.Columns) != 2 || desc.Columns[0].Name != "ID" || desc.Columns[1].Name != "BODY" {
				t.Fatalf("incorrect table metadata: %s", detail.StructuredContent)
			}
			verified("describe_table")
			query := func(sql, expected string) {
				t.Helper()
				res := call("query", map[string]any{"sql": sql}).Result
				if res.Table == nil || len(res.Table.Columns) != 2 || string(mustJDBCRows(t, res.Table.Rows)) != expected {
					t.Fatalf("expected %s: %+v", expected, res)
				}
			}
			query("SELECT ID, BODY FROM NOTES ORDER BY ID", "[[1,\"seed\"]]")
			if tc.kind == "duckdb" {
				checkDuckDBAccess(t, dataDir, invoke)
			}
			verified("query")
			const insert = "INSERT INTO NOTES (ID, BODY) VALUES (2, 'approved')"
			write := call("execute", map[string]any{"sql": insert})
			if write.Status != "pending" || write.Approval == nil || len(write.Approval.Digest) < 10 {
				t.Fatalf("missing pending approval: %+v", write)
			}
			if tc.kind == "duckdb" {
				var action gpp.ActionPreview
				if err := json.Unmarshal(write.Approval.ActionPreviewJSON, &action); err != nil || action.Text != insert {
					t.Fatalf("approval does not show the exact DuckDB statement: %s", write.Approval.ActionPreviewJSON)
				}
			}
			query("SELECT ID, BODY FROM NOTES WHERE ID=2", "[]")
			approved, err := eng.DecideApproval(ctx, DecideApprovalRequest{IDOrHandle: write.Approval.ID, Decision: "approve", DigestPrefix: write.Approval.Digest[:10], Via: "app"})
			if err != nil || approved.Status != store.ApprovalStatusCompleted {
				t.Fatalf("approval: %v, %s %s", err, approved.Status, approved.ErrorText)
			}
			query("SELECT ID, BODY FROM NOTES WHERE ID>0 ORDER BY ID", "[[1,\"seed\"],[2,\"approved\"]]")
			verified("execute")
		})
	}
	if host, ok := idx.Find("plugin-host"); !ok || !packages.Active(home, host) {
		t.Fatal("plugin host package was not activated")
	}
	if audit, err := eng.VerifyAuditChain(parentCtx); err != nil || !audit.Valid {
		t.Fatalf("audit: %v, %+v", err, audit)
	}
}

// Exercise both the SQL classifier and the file checks made by the running
// connector after a person has granted exactly one folder.
func checkDuckDBAccess(t *testing.T, dataDir string, invoke func(string, map[string]any) ToolCallResponse) {
	t.Helper()
	csv := func(dir, row string) string {
		t.Helper()
		path := filepath.Join(dir, "orders.csv")
		if err := os.WriteFile(path, []byte("id,body\n"+row+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	read := func(path string) string {
		return "SELECT id, body FROM read_csv('" + strings.ReplaceAll(filepath.ToSlash(path), "'", "''") + "')"
	}
	allowed := csv(dataDir, "1,granted")
	outside := csv(t.TempDir(), "2,ungranted")
	for _, sql := range []string{"DELETE FROM NOTES", "SELECT 1; DELETE FROM NOTES", read(outside)} {
		resp := invoke("query", map[string]any{"sql": sql})
		if resp.Status != "denied" || resp.Approval != nil || resp.RuleID == "core.classify-error" {
			t.Fatalf("expected DuckDB to refuse %q: %+v", sql, resp)
		}
	}
	resp := invoke("query", map[string]any{"sql": read(allowed)})
	if resp.Status != "ok" || resp.Result == nil || resp.Result.IsError || resp.Result.Table == nil ||
		string(mustJDBCRows(t, resp.Result.Table.Rows)) != `[[1,"granted"]]` {
		t.Fatalf("read granted CSV: %+v %+v", resp, resp.Result)
	}
	// A link created after the connection test must not extend the grant.
	link := filepath.Join(dataDir, "linked.csv")
	if err := os.Symlink(outside, link); err != nil {
		t.Logf("cannot exercise symlinks: %v", err)
		return
	}
	defer os.Remove(link)
	for _, path := range []string{link, filepath.Join(dataDir, "*.csv")} {
		resp := invoke("query", map[string]any{"sql": read(path)})
		if resp.Status != "denied" && resp.Status != "error" || resp.Result != nil || resp.Approval != nil {
			t.Fatalf("read through an escaping link: %+v %+v", resp, resp.Result)
		}
	}
}

func mustJDBCRows(t *testing.T, rows []any) []byte {
	t.Helper()
	raw, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestAccessWritePaths(t *testing.T) {
	home, dir := t.TempDir(), t.TempDir()
	paths := func(file string) []string {
		raw, err := json.Marshal(map[string]string{"file": file})
		if err != nil {
			t.Fatal(err)
		}
		files, _ := (&Engine{homeDir: home}).localDBFiles(gpp.ConnectionConfig{Type: "msaccess", Config: raw})
		return files
	}
	seed := func(path, signature string) string {
		t.Helper()
		if err := os.WriteFile(path, append(make([]byte, 4), signature...), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for ext, header := range map[string]string{"mdb": "Standard Jet DB", "accdb": "Standard ACE DB"} {
		db := seed(filepath.Join(dir, "orders."+ext), header)
		real, err := filepath.EvalSymlinks(db)
		if err != nil {
			t.Fatal(err)
		}
		if allowed := paths(db); len(allowed) != 1 || allowed[0] != real {
			t.Fatalf("expected file grant for %q: %q", real, allowed)
		}
	}
	private := seed(filepath.Join(home, "private.accdb"), "Standard ACE DB")
	fake := seed(filepath.Join(dir, "fake.accdb"), "Not an Access database")
	link := filepath.Join(dir, "link.mdb")
	if err := os.Symlink(private, link); err == nil && len(paths(link)) != 0 {
		t.Fatal("granted symlink into private directory")
	}
	for _, invalid := range []string{"relative.mdb", dir, private, fake, filepath.Join(dir, "absent.accdb")} {
		if got := paths(invalid); len(got) != 0 {
			t.Fatalf("unexpected Access write grant %v", got)
		}
	}
}
