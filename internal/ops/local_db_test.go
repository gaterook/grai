package ops

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/localpath"
	"github.com/gaterook/grai/internal/store"
)

func localFilesHome(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	return dir
}

func localFile(t *testing.T, folder, name, header string) string {
	t.Helper()
	p := filepath.Join(folder, name)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(header), 0600); err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

func localConfig(t *testing.T, kind, file string) gpp.ConnectionConfig {
	t.Helper()
	m := map[string]any{"file": file}
	if kind == "sqlite" {
		m = map[string]any{"connection": m}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return gpp.ConnectionConfig{Type: kind, Config: raw}
}

func TestLocalDBFiles(t *testing.T) {
	home := localFilesHome(t)
	e := &Engine{homeDir: t.TempDir()}
	const sqlite = "SQLite format 3\x00"
	const duck = "12345678DUCK"
	const jet = "1234Standard Jet DB"
	for _, tc := range []struct {
		kind, name, header string
		siblings           []string
	}{
		{"sqlite", "db.bin", sqlite, []string{"-journal", "-wal", "-shm"}},
		{"sqlite", "empty.SQLITE3", "", []string{"-journal", "-wal", "-shm"}},
		{"duckdb", "book.duckdb", duck, []string{".wal", ".wal.checkpoint", ".wal.recovery"}},
		{"msaccess", "data.mdb", jet, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := localFile(t, home, tc.name, tc.header)
			want := []string{db}
			for _, suffix := range tc.siblings {
				want = append(want, db+suffix)
			}
			cfg := localConfig(t, tc.kind, "~/"+tc.name)
			got, err := e.localDBFiles(cfg)
			if err != nil || !slices.Equal(got, want) {
				t.Fatalf("grants %q, %v, want %q", got, err, want)
			}
			for _, suffix := range tc.siblings {
				sibling := db + suffix
				if err := os.Mkdir(sibling, 0700); err != nil {
					t.Fatal(err)
				}
				if got, err := e.localDBFiles(cfg); err == nil || got != nil {
					t.Fatalf("directory sibling %s: %q, %v", suffix, got, err)
				}
				if err := os.Remove(sibling); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("missing", sibling); err == nil {
					if got, err := e.localDBFiles(cfg); err == nil || got != nil {
						t.Fatalf("symlink sibling %s: %q, %v", suffix, got, err)
					}
					if err := os.Remove(sibling); err != nil {
						t.Fatal(err)
					}
				}
			}
		})
	}
	private := localFile(t, e.homeDir, "grai.db", sqlite)
	denied := []string{
		private, home, "//server/share/orders.db", "~/missing.db",
		localFile(t, home, "bad.db", "wrong"),
		localFile(t, home, ".gitconfig", ""),
		localFile(t, home, ".ssh/keys.db", sqlite),
		localFile(t, home, "cookies.sqlite", sqlite),
	}
	link := filepath.Join(home, "alias.db")
	if os.Symlink(private, link) == nil {
		denied = append(denied, link)
	}
	hardlink := filepath.Join(home, "hardlink.db")
	if os.Link(private, hardlink) == nil {
		denied = append(denied, hardlink)
	}
	for _, path := range denied {
		if got, err := e.localDBFiles(localConfig(t, "sqlite", path)); err == nil || got != nil {
			t.Errorf("granted %q: %q, %v", path, got, err)
		}
	}
	for _, cfg := range []gpp.ConnectionConfig{
		{Type: "sqlite", Config: json.RawMessage(`{"file":"~/db.bin"}`)},
		{Type: "sqlite", Config: json.RawMessage(`{"connection":{"path":"~/db.bin"}}`)},
		localConfig(t, "duckdb", "~/db.bin"),
	} {
		if got, err := e.localDBFiles(cfg); err == nil || got != nil {
			t.Errorf("granted %s: %q, %v", cfg.Config, got, err)
		}
	}
	if got, err := e.localDBFiles(localConfig(t, "postgres", "~/db.bin")); err != nil || got != nil {
		t.Errorf("postgres got %q, %v", got, err)
	}
}

func TestLocalSettingsOnAllChannels(t *testing.T) {
	home := localFilesHome(t)
	ctx, e := t.Context(), newTestEngine(t)
	bad := map[string]any{"connection": map[string]any{"file": "~/.ssh/missing.db"}}
	for _, byPerson := range []bool{true, false} {
		_, err := e.CreateDraft(ctx, CreateDraftRequest{Name: "db", Type: "sqlite", Config: bad, ByPerson: byPerson})
		if !errors.Is(err, localpath.ErrRefused) {
			t.Fatalf("create as person=%t: %v", byPerson, err)
		}
		_, err = e.stageDirectSubmission(ctx, DirectConnectionSubmission{Name: "db", Type: "sqlite", Config: bad}, byPerson)
		if !errors.Is(err, localpath.ErrRefused) {
			t.Fatalf("form as person=%t: %v", byPerson, err)
		}
	}
	if _, err := e.SuggestConnection(ctx, HelperRequest{Type: "sqlite", Config: bad}); !errors.Is(err, localpath.ErrRefused) {
		t.Fatalf("suggest: %v", err)
	}
	for _, tc := range []struct {
		kind   string
		config map[string]any
	}{
		{"postgres", map[string]any{"sshTunnel": map[string]any{"credentials": map[string]any{"privateKeyPath": "//host/share"}}}},
		{"kubernetes", map[string]any{"KUBECONFIGPATH": "file"}},
		{"duckdb", map[string]any{"DataFolders": []string{home}}},
		{"msaccess", map[string]any{"file": "//host/share/file.mdb"}},
		{"sqlite", map[string]any{"CONNECTION": map[string]any{"FILE": "~/.ssh/x.db"}}},
	} {
		if err := e.checkLocalPathSettings(tc.kind, tc.config); !errors.Is(err, localpath.ErrRefused) {
			t.Errorf("%s path: %v", tc.kind, err)
		}
	}
	if runtime.GOOS == "darwin" {
		if err := e.checkLocalPathSettings("sqlite", map[string]any{"connection": map[string]any{"file": "~/Library/LaunchAgents/x.db"}}); !errors.Is(err, localpath.ErrRefused) {
			t.Fatalf("LaunchAgents: %v", err)
		}
	}
	d, err := e.CreateDraft(ctx, CreateDraftRequest{Name: "local", Type: "sqlite", Config: map[string]any{"connection": map[string]any{"file": "~/missing.db"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, person := range []bool{false, true} {
		if _, err = e.PatchDraft(ctx, d.ID, bad, person); !errors.Is(err, localpath.ErrRefused) {
			t.Fatalf("patch as person=%t: %v", person, err)
		}
	}
	denied := func(res gpp.TestResult, err error) {
		t.Helper()
		if err != nil || res.OK || res.Error == nil || res.Error.Code != "LOCAL_FILE" {
			t.Fatalf("test: %+v %v", res, err)
		}
	}
	denied(e.TestDraft(ctx, d.ID))
	if _, err = e.CommitDraft(ctx, CommitDraftRequest{DraftID: d.ID, DirectHuman: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.UpdateConnectionFromUI(ctx, "local", UpdateConnectionRequest{Config: bad}); !errors.Is(err, localpath.ErrRefused) {
		t.Fatalf("edit: %v", err)
	}
	denied(e.TestConnection(ctx, "local"))
	denied(e.TestConnectionEdit(ctx, "local", TestConnectionEditRequest{Config: bad}))
	if h, err := e.CheckConnectionHealth(ctx, "local"); err != nil || h.State != "unhealthy" || !strings.Contains(h.Message, "SQLite") {
		t.Fatalf("health: %+v %v", h, err)
	}
	resp, err := e.CallTool(ctx, ToolCallRequest{Connection: "local", ClientName: "codex", ToolName: "sql_query", Arguments: json.RawMessage(`{"sql":"select 1"}`)})
	if err != nil || resp.Status != "denied" || resp.RuleID != "core.local-file" {
		t.Fatalf("tool: %+v %v", resp, err)
	}
	if e.hosts.Started(e.runtime.ByType["sqlite"].ModuleID) {
		t.Fatal("started a shared host for an invalid path")
	}
}

func TestOnlyAPersonGrantsDuckDBFolders(t *testing.T) {
	home := localFilesHome(t)
	ctx, e := t.Context(), newTestEngine(t)
	cfg := map[string]any{"file": "~/data.duckdb"}
	d, err := e.CreateDraft(ctx, CreateDraftRequest{Name: "analytics", Type: "duckdb", Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	grant := map[string]any{"dataFolders": []any{filepath.Join(home, "data")}}
	if _, err := e.PatchDraft(ctx, d.ID, grant, false); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("model adding folders: %v", err)
	}
	if _, err := e.PatchDraft(ctx, d.ID, grant, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.PatchDraft(ctx, d.ID, map[string]any{"dataFolders": nil}, false); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("model removing folders: %v", err)
	}
}

func TestCommittedFilesFollowTheWholeModule(t *testing.T) {
	home := localFilesHome(t)
	ctx, e := t.Context(), newTestEngine(t)
	source := e.committedFilesFor(e.runtime.ByType["postgres"].ModuleID)
	if source == nil {
		t.Fatal("the SQL worker gets no grant source on Postgres startup")
	}
	check := func(db string) {
		t.Helper()
		var want []string
		if db != "" {
			want = []string{db, db + "-journal", db + "-shm", db + "-wal"}
		}
		if got, err := source(ctx); err != nil || !slices.Equal(got, want) {
			t.Fatalf("files %q, %v, want %q", got, err, want)
		}
	}
	db := localFile(t, home, "first.db", "")
	other := localFile(t, home, "second.db", "")
	_, err := e.CreateDraft(ctx, CreateDraftRequest{Name: "draft", Type: "sqlite", Config: map[string]any{"connection": map[string]any{"file": other}}})
	if err != nil {
		t.Fatal(err)
	}
	check("")
	c := store.Connection{ID: "cn_local", Name: "local", Type: "sqlite", Env: "dev", Enabled: true, ConfigJSON: localConfig(t, "sqlite", db).Config}
	if err := e.store.CreateConnection(ctx, &c); err != nil {
		t.Fatal(err)
	}
	check(db)
	c.ConfigJSON = localConfig(t, "sqlite", other).Config
	if err := e.store.UpdateConnection(ctx, &c); err != nil {
		t.Fatal(err)
	}
	check(other)
	c.Enabled = false
	if err := e.store.UpdateConnection(ctx, &c); err != nil {
		t.Fatal(err)
	}
	check("")
	c.Enabled = true
	if err := e.store.UpdateConnection(ctx, &c); err != nil {
		t.Fatal(err)
	}
	check(other)
	if _, err := e.store.DB().Exec("UPDATE connections SET row_mac='' WHERE id=?", c.ID); err != nil {
		t.Fatal(err)
	}
	check("")
}
