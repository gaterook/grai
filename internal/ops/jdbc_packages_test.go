package ops

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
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

// Use the sibling release JARs only to create an Access file and an H2 TCP
// server. Every connector operation must use the managed package mirror.
func jdbcFixtures(t *testing.T, ctx context.Context, java, source, root, password, access string) int {
	t.Helper()
	runtimeDir := filepath.Join(filepath.Dir(root), "runtime")
	cp := []string{filepath.Join(runtimeDir, "plugin-host.jar")}
	for _, kind := range []string{"h2", "msaccess"} {
		jars, err := filepath.Glob(filepath.Join(runtimeDir, "modules", kind+"-*.jar"))
		if err != nil || len(jars) != 1 {
			t.Fatalf("expected one %s fixture JAR in %s: %v", kind, runtimeDir, err)
		}
		cp = append(cp, jars[0])
	}
	cmd := exec.CommandContext(ctx, java, "--class-path", strings.Join(cp, string(os.PathListSeparator)), source, access)
	cmd.Dir = t.TempDir()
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
	return port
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
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	password := rand.Text()
	file := filepath.Join(t.TempDir(), "notes.accdb")
	port := jdbcFixtures(t, ctx, java, fixture, root, password, file)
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
	for _, tc := range []struct {
		kind, prefix string
		config       map[string]any
	}{
		{"h2", "h2_", map[string]any{"host": "127.0.0.1", "port": port, "database": "mem:shop", "user": "sa"}},
		{"msaccess", "access_", map[string]any{"file": file}},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			asset, ok := idx.Driver(tc.kind)
			if !ok || asset.Platform != "" {
				t.Fatalf("%s must be a JDBC package", tc.kind)
			}
			name := "fixture-" + tc.kind
			d, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: name, Type: tc.kind, Env: "dev", Config: tc.config})
			if err != nil {
				t.Fatal(err)
			}
			if tc.kind == "h2" {
				if _, err = eng.SetDraftSecretDirect(ctx, d.ID, "/password", []byte(password), "test"); err != nil {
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
			call := func(op string, args map[string]any) ToolCallResponse {
				t.Helper()
				args["connection"] = name
				raw, err := json.Marshal(args)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := eng.CallTool(ctx, ToolCallRequest{ClientName: "codex", Connection: name, ToolName: tc.prefix + op, ReadOnlyCall: op != "execute", Arguments: raw})
				if err != nil || op != "execute" && (resp.Status != "ok" || resp.Result == nil || resp.Result.IsError) {
					t.Fatalf("%s: %v status %s %s %+v", op, err, resp.Status, resp.Reason, resp.Result)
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
			verified("query")
			write := call("execute", map[string]any{"sql": "INSERT INTO NOTES (ID, BODY) VALUES (2, 'approved')"})
			if write.Status != "pending" || write.Approval == nil || len(write.Approval.Digest) < 10 {
				t.Fatalf("missing pending approval: %+v", write)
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
	if audit, err := eng.VerifyAuditChain(ctx); err != nil || !audit.Valid {
		t.Fatalf("audit: %v, %+v", err, audit)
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
