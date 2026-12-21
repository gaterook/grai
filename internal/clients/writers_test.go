package clients

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/platform"
)

// dirEntries lists a folder, to show that a refused write left no
// temporary file behind.
func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestCodexTOMLRefusesUnmarkedEntry(t *testing.T) {
	bin := createDummyBinary(t, t.TempDir(), "grai")
	block := codexTOMLBlock(bin)
	refused := map[string]struct {
		content     string
		line        int
		replaceable bool
	}{
		"table":                     {"model = \"gpt-5\"\n\n[mcp_servers.grai]\ncommand = \"theirs\"\n", 3, true},
		"quoted table":              {"[mcp_servers.\"grai\"]\ncommand = \"theirs\"\n", 1, true},
		"spaced literal table":      {"[ mcp_servers . 'grai' ]  # mine\ncommand = \"theirs\"\n", 1, true},
		"quoted root":               {"[\"mcp_servers\".grai]\ncommand = \"theirs\"\n", 1, true},
		"escaped key":               {"[mcp_servers.\"gr\\u0061i\"]\ncommand = \"theirs\"\n", 1, true},
		"subtable":                  {"[mcp_servers.grai.env]\nTOKEN = \"x\"\n", 1, true},
		"table beside ours":         {block + "\n\n[mcp_servers.grai]\ncommand = \"theirs\"\n", 9, true},
		"array of tables":           {"[[mcp_servers.grai]]\ncommand = \"theirs\"\n", 1, false},
		"root dotted keys":          {"mcp_servers.grai.command = \"theirs\"\n", 1, false},
		"quoted root dotted keys":   {"\"mcp_servers\" . \"grai\" = { command = \"theirs\" }\n", 1, false},
		"inline in mcp_servers":     {"[mcp_servers]\ngrai = { command = \"theirs\" }\n", 2, false},
		"dotted in mcp_servers":     {"[mcp_servers]\nother = { command = \"x\" }\ngrai.command = \"theirs\"\n", 3, false},
		"root inline table":         {"mcp_servers = { grai = { command = \"theirs\" } }\n", 1, false},
		"multi-line root inline":    {"mcp_servers = {\n  grai = { command = \"theirs\" },\n}\n", 1, false},
		"begin marker without end":  {tomlBeginMarker + "\n[mcp_servers.grai]\ncommand = \"theirs\"\n", 2, true},
		"table after a multi-line":  {"notes = \"\"\"\nline\n\"\"\"\n[mcp_servers.grai]\ncommand = \"theirs\"\n", 4, true},
		"table after nested arrays": {"matrix = [\n  [1, 2],\n  [3, 4],\n]\n[mcp_servers.grai]\ncommand = \"theirs\"\n", 5, true},
	}
	for name, tc := range refused {
		t.Run("refused/"+name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := filepath.Join(dir, "config.toml")
			if err := os.WriteFile(cfg, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, replace := range []bool{false, true} {
				_, err := ConnectCodex(Options{BinaryPath: bin, Mode: "toml", ConfigPath: cfg, Replace: replace})
				if replace && tc.replaceable {
					continue
				}
				var unmarked *UnmarkedEntryError
				if !errors.As(err, &unmarked) || !errors.Is(err, ErrUnmarkedEntry) || unmarked.Line != tc.line || unmarked.Replaceable != tc.replaceable {
					t.Fatalf("replace=%v: got %v, want a refusal at line %d", replace, err, tc.line)
				}
				msg := err.Error()
				if !strings.HasPrefix(msg, cfg+" already has a") || !strings.Contains(msg, "GRAI left the file unchanged") {
					t.Fatalf("message: %s", msg)
				}
				if tc.replaceable != strings.Contains(msg, "grai clients connect codex --mode toml --replace") {
					t.Fatalf("message: %s", msg)
				}
				if b, _ := os.ReadFile(cfg); string(b) != tc.content {
					t.Fatalf("file changed:\n%s", b)
				}
				if names := dirEntries(t, dir); !slices.Equal(names, []string{"config.toml"}) {
					t.Fatalf("left %v", names)
				}
			}
		})
	}

	inline := "mcp_servers = { other = { command = \"x\" } }\n"
	cfg := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(cfg, []byte(inline), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ConnectCodex(Options{BinaryPath: bin, Mode: "toml", ConfigPath: cfg, Replace: true}); err == nil || !strings.Contains(err.Error(), "defines mcp_servers as an inline table (line 1)") || !strings.Contains(err.Error(), block) {
		t.Fatalf("inline mcp_servers: %v", err)
	}
	if b, _ := os.ReadFile(cfg); string(b) != inline {
		t.Fatal("inline mcp_servers: file changed")
	}

	accepted := map[string]string{
		"other servers":      "[mcp_servers.grai2]\ncommand = \"x\"\n\n[mcp_servers.other]\ngrai = 1\n",
		"comment":            "# [mcp_servers.grai]\n# mcp_servers.grai.command = \"x\"\n",
		"basic multi-line":   "notes = \"\"\"\n[mcp_servers.grai]\ncommand = \\\"\"\"\" \"\"\"\n",
		"literal multi-line": "notes = '''\n[mcp_servers.grai]\nmcp_servers.grai.command = 'x'\n'''\n",
		"array of strings":   "lines = [\n  \"[mcp_servers.grai]\",\n  ['[[mcp_servers.grai]]'],\n]\n",
		"string value":       "x = \"[mcp_servers.grai]\" # [mcp_servers.grai]\ngrai = 1\n[profiles.grai]\ngrai = 2\n",
		"other root dotted":  "mcp_servers.other.command = \"x\"\n",
		"empty":              "",
		"crlf":               "model = \"gpt-5\"\r\n[profiles.x]\r\nmodel = \"o3\"\r\n",
	}
	for name, content := range accepted {
		t.Run("accepted/"+name, func(t *testing.T) {
			cfg := filepath.Join(t.TempDir(), "config.toml")
			if err := os.WriteFile(cfg, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := ConnectCodex(Options{BinaryPath: bin, Mode: "toml", ConfigPath: cfg}); err != nil {
				t.Fatal(err)
			}
			b, _ := os.ReadFile(cfg)
			if !strings.HasPrefix(string(b), strings.TrimRight(content, "\r\n")) || strings.Count(string(b), tomlBeginMarker) != 1 || !strings.HasSuffix(string(b), block+"\n") {
				t.Fatalf("got:\n%s", b)
			}
		})
	}

	t.Run("own entry and its additions", func(t *testing.T) {
		cfg := filepath.Join(t.TempDir(), "config.toml")
		content := "model = \"gpt-5\"\n\n" + codexTOMLBlock("/old/grai") + "\nenv_vars = [\"TOKEN\"]\n\n[mcp_servers.grai.env]\nA = \"1\"\n\n[profiles.x]\nmodel = \"o3\"\n"
		if err := os.WriteFile(cfg, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ConnectCodex(Options{BinaryPath: bin, Mode: "toml", ConfigPath: cfg}); err != nil {
			t.Fatal(err)
		}
		want := strings.Replace(content, codexTOMLBlock("/old/grai"), block, 1)
		if b, _ := os.ReadFile(cfg); string(b) != want {
			t.Fatalf("got:\n%s\nwant:\n%s", b, want)
		}
	})

	t.Run("replace", func(t *testing.T) {
		cfg := filepath.Join(t.TempDir(), "config.toml")
		content := "model = \"gpt-5\"\n\n[mcp_servers.grai]\ncommand = \"theirs\"\nargs = [\n  \"[x]\",\n]\n\n[mcp_servers.grai.env]\nA = \"1\"\n\n# keep this comment\n[profiles.x]\nmodel = \"o3\"\n"
		if err := os.WriteFile(cfg, []byte(content), 0o640); err != nil {
			t.Fatal(err)
		}
		if _, err := ConnectCodex(Options{BinaryPath: bin, Mode: "toml", ConfigPath: cfg, Replace: true}); err != nil {
			t.Fatal(err)
		}
		want := "model = \"gpt-5\"\n\n# keep this comment\n[profiles.x]\nmodel = \"o3\"\n\n" + block + "\n"
		b, _ := os.ReadFile(cfg)
		if string(b) != want {
			t.Fatalf("got:\n%s\nwant:\n%s", b, want)
		}
		if info, _ := os.Stat(cfg); runtime.GOOS != "windows" && info.Mode().Perm() != 0o640 {
			t.Fatalf("mode %v", info.Mode().Perm())
		}
	})
}

func TestMergeJSONPreservesNumbers(t *testing.T) {
	bin := createDummyBinary(t, t.TempDir(), "grai")
	dir := t.TempDir()
	cfg := filepath.Join(dir, "mcp.json")
	existing := `{"mcpServers":{"other":{"command":"keep","id":9007199254740993,"big":1e400}},"price":1.50,"html":"<a&b>","list":[1,2.0]}`
	if err := os.WriteFile(cfg, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := ConnectCursor(Options{BinaryPath: bin, ConfigPath: cfg})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(cfg)
	for _, want := range []string{"9007199254740993", "1e400", "1.50", `"<a&b>"`, "2.0", `"command": "keep"`, `"grai": {`, `"command": "` + bin + `"`, `"cursor"`} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("missing %s in:\n%s", want, b)
		}
	}
	if res.Preview != string(b) {
		t.Fatal("preview differs from the file")
	}

	for name, content := range map[string]string{
		"root array":         `[]`,
		"root string":        `"x"`,
		"root null":          `null`,
		"root number":        `42`,
		"invalid":            `{"mcpServers":`,
		"servers array":      `{"mcpServers":[]}`,
		"servers string":     `{"mcpServers":"x"}`,
		"servers null":       `{"mcpServers":null}`,
		"servers number":     `{"mcpServers":1}`,
		"servers with other": `{"other":1,"mcpServers":["grai"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := filepath.Join(dir, "mcp.json")
			if err := os.WriteFile(cfg, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := ConnectCursor(Options{BinaryPath: bin, ConfigPath: cfg})
			if err == nil || !strings.Contains(err.Error(), "is not a JSON object. GRAI left the file unchanged; fix the file and run the command again") || !strings.HasPrefix(err.Error(), cfg) {
				t.Fatalf("got %v", err)
			}
			if strings.HasPrefix(name, "servers") != strings.Contains(err.Error(), `"mcpServers" is not a JSON object`) {
				t.Fatalf("got %v", err)
			}
			if b, _ := os.ReadFile(cfg); string(b) != content {
				t.Fatal("file changed")
			}
			if names := dirEntries(t, dir); !slices.Equal(names, []string{"mcp.json"}) {
				t.Fatalf("left %v", names)
			}
		})
	}

	for _, content := range []string{"", " \n"} {
		cfg := filepath.Join(t.TempDir(), "mcp.json")
		if err := os.WriteFile(cfg, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ConnectCursor(Options{BinaryPath: bin, ConfigPath: cfg}); err != nil {
			t.Fatalf("empty file %q: %v", content, err)
		}
	}
}

func TestWriteConfigThroughSymlink(t *testing.T) {
	bin := createDummyBinary(t, t.TempDir(), "grai")
	link := func(t *testing.T, target, path string) {
		t.Helper()
		if err := os.Symlink(target, path); err != nil {
			t.Skipf("symbolic links unavailable: %v", err)
		}
	}
	assertLink := func(t *testing.T, path, target string) {
		t.Helper()
		got, err := os.Readlink(path)
		if err != nil || got != target {
			t.Fatalf("%s is no longer a link to %s: %q %v", path, target, got, err)
		}
	}

	t.Run("relative link keeps the target's mode", func(t *testing.T) {
		home, dots := t.TempDir(), t.TempDir()
		target := filepath.Join(dots, "mcp.json")
		if err := os.WriteFile(target, []byte(`{"mcpServers":{"other":{"command":"x"}}}`), 0o640); err != nil {
			t.Fatal(err)
		}
		rel, err := filepath.Rel(home, target)
		if err != nil {
			t.Fatal(err)
		}
		cfg := filepath.Join(home, "mcp.json")
		link(t, rel, cfg)
		if _, err := ConnectCursor(Options{BinaryPath: bin, ConfigPath: cfg}); err != nil {
			t.Fatal(err)
		}
		assertLink(t, cfg, rel)
		b, _ := os.ReadFile(target)
		if !strings.Contains(string(b), `"other"`) || !strings.Contains(string(b), `"grai"`) {
			t.Fatalf("target: %s", b)
		}
		if info, _ := os.Stat(target); runtime.GOOS != "windows" && info.Mode().Perm() != 0o640 {
			t.Fatalf("mode %v", info.Mode().Perm())
		}
		if names := dirEntries(t, home); !slices.Equal(names, []string{"mcp.json"}) {
			t.Fatalf("home: %v", names)
		}
		if names := dirEntries(t, dots); !slices.Equal(names, []string{"mcp.json"}) {
			t.Fatalf("dotfiles: %v", names)
		}
	})

	t.Run("chain of links and codex", func(t *testing.T) {
		home, dots := t.TempDir(), t.TempDir()
		target := filepath.Join(dots, "config.toml")
		if err := os.WriteFile(target, []byte("model = \"gpt-5\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		middle := filepath.Join(dots, "current.toml")
		link(t, target, middle)
		cfg := filepath.Join(home, "config.toml")
		link(t, middle, cfg)
		if _, err := ConnectCodex(Options{BinaryPath: bin, Mode: "toml", ConfigPath: cfg}); err != nil {
			t.Fatal(err)
		}
		assertLink(t, cfg, middle)
		assertLink(t, middle, target)
		if b, _ := os.ReadFile(target); !strings.Contains(string(b), tomlBeginMarker) {
			t.Fatalf("target: %s", b)
		}
	})

	t.Run("dangling link to an existing folder", func(t *testing.T) {
		home, dots := t.TempDir(), t.TempDir()
		target := filepath.Join(dots, "mcp.json")
		cfg := filepath.Join(home, "mcp.json")
		link(t, target, cfg)
		if _, err := ConnectCursor(Options{BinaryPath: bin, ConfigPath: cfg}); err != nil {
			t.Fatal(err)
		}
		assertLink(t, cfg, target)
		info, err := os.Stat(target)
		if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
			t.Fatalf("target: %v %v", info, err)
		}
	})

	refusedLinks := map[string]func(t *testing.T, dots string) string{
		"missing folder": func(t *testing.T, dots string) string { return filepath.Join(dots, "missing", "mcp.json") },
		"folder": func(t *testing.T, dots string) string {
			dir := filepath.Join(dots, "mcp.json")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			return dir
		},
		"another user's file": func(t *testing.T, dots string) string {
			target := filepath.Join(dots, "mcp.json")
			if err := os.WriteFile(target, []byte(`{"keep":true}`), 0o600); err != nil {
				t.Fatal(err)
			}
			ownedByMe = func(os.FileInfo) bool { return false }
			t.Cleanup(func() { ownedByMe = ownedByCurrentUser })
			return target
		},
		"read-only folder": func(t *testing.T, dots string) string {
			if runtime.GOOS == "windows" || os.Geteuid() == 0 {
				t.Skip("needs a folder this user cannot write")
			}
			dir := filepath.Join(dots, "locked")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(dir, "mcp.json")
			if err := os.WriteFile(target, []byte(`{"keep":true}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
			return target
		},
	}
	for name, setup := range refusedLinks {
		t.Run("refused/"+name, func(t *testing.T) {
			home, dots := t.TempDir(), t.TempDir()
			target := setup(t, dots)
			before, _ := os.ReadFile(target)
			cfg := filepath.Join(home, "mcp.json")
			link(t, target, cfg)
			_, err := ConnectCursor(Options{BinaryPath: bin, ConfigPath: cfg})
			var linked *LinkedConfigError
			if !errors.As(err, &linked) || linked.Target != target {
				t.Fatalf("got %v", err)
			}
			msg := err.Error()
			if !strings.HasPrefix(msg, cfg+" links to "+target+", which GRAI cannot write (it may be managed by another tool). Add this entry there yourself:\n") ||
				!strings.Contains(msg, `"grai": {`) || !strings.Contains(msg, `"command": "`+bin+`"`) {
				t.Fatalf("message: %s", msg)
			}
			assertLink(t, cfg, target)
			if after, _ := os.ReadFile(target); string(after) != string(before) {
				t.Fatal("target changed")
			}
			if names := dirEntries(t, home); !slices.Equal(names, []string{"mcp.json"}) {
				t.Fatalf("home: %v", names)
			}
		})
	}

	t.Run("link loop", func(t *testing.T) {
		home := t.TempDir()
		a, b := filepath.Join(home, "a.json"), filepath.Join(home, "b.json")
		link(t, b, a)
		link(t, a, b)
		if _, err := ConnectCursor(Options{BinaryPath: bin, ConfigPath: a}); err == nil {
			t.Fatal("a link loop was written")
		}
		assertLink(t, a, b)
		assertLink(t, b, a)
	})

	t.Run("disconnect keeps the link", func(t *testing.T) {
		opts := isolatedClients(t)
		paths := platform.ClientPaths()
		dots := t.TempDir()
		target := filepath.Join(dots, "cursor.json")
		if err := os.WriteFile(target, []byte(`{"mcpServers":{"other":{"command":"x"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(paths.CursorConfig), 0o700); err != nil {
			t.Fatal(err)
		}
		link(t, target, paths.CursorConfig)
		if _, err := ConnectCursor(opts); err != nil {
			t.Fatal(err)
		}
		notes, err := Disconnect(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(notes, "Removed GRAI from "+paths.CursorConfig) {
			t.Fatalf("notes: %v", notes)
		}
		assertLink(t, paths.CursorConfig, target)
		if b, _ := os.ReadFile(target); strings.Contains(string(b), `"grai"`) || !strings.Contains(string(b), `"other"`) {
			t.Fatalf("target: %s", b)
		}
	})
}

func TestOwnedByCurrentUser(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("not checked on Windows")
	}
	mine, err := os.Stat(t.TempDir())
	if err != nil || !ownedByCurrentUser(mine) {
		t.Fatalf("a new folder is not mine: %v", err)
	}
	if os.Geteuid() != 0 {
		root, err := os.Stat("/")
		if err != nil || ownedByCurrentUser(root) {
			t.Fatalf("/ is mine: %v", err)
		}
	}
}

func TestClaudeDesktopOpensThroughOpener(t *testing.T) {
	bin := createDummyBinary(t, t.TempDir(), "grai")
	out := filepath.Join(t.TempDir(), "grai.mcpb")
	res, err := ConnectClaudeDesktop(Options{HomeDir: t.TempDir(), BinaryPath: bin, OutputPath: out})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Opened || !slices.Contains(openedPaths(), out) {
		t.Fatalf("opened %v", openedPaths())
	}
}
