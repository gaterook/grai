package web

import (
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConsoleClientSetupGuardAndPrivacy(t *testing.T) {
	eng, srv, base := newSignInTestServer(t)
	home := t.TempDir()
	for _, key := range []string{"HOME", "USERPROFILE", "APPDATA", "XDG_CONFIG_HOME", "CODEX_HOME", "CLAUDE_CONFIG_DIR", "PATH"} {
		t.Setenv(key, home)
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	post := func(token, body string, want int) string {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, base+"/api/clients/connect", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(csrfHeaderName, token)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw := readBody(t, res)
		if res.StatusCode != want || strings.Contains(raw, "private-token") || strings.Contains(raw, "preview") || strings.Contains(raw, home) {
			t.Fatalf("%s returned %d, want %d: %s", body, res.StatusCode, want, raw)
		}
		return raw
	}
	const setup = `{"target":"codex-toml"}`
	post("", setup, http.StatusUnauthorized)
	token := signIn(t, srv, client, "/console")
	post("", setup, http.StatusForbidden)
	post(token, `{"target":"unknown"}`, http.StatusBadRequest)
	post(token, `{"target":"codex-toml","configPath":"other"}`, http.StatusBadRequest)
	post(token, `{"target":"codex-toml","replace":"true"}`, http.StatusBadRequest)
	srv.clientSetup.Lock()
	post(token, setup, http.StatusConflict)
	srv.clientSetup.Unlock()

	cfg := filepath.Join(home, "config.toml")
	if err := os.WriteFile(cfg, []byte("key = \"private-token\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(post(token, setup, http.StatusOK), "Restart Codex") {
		t.Fatal("configured without explaining the restart")
	}
	if raw, err := os.ReadFile(cfg); err != nil || !strings.Contains(string(raw), "[mcp_servers.grai]") || !strings.Contains(string(raw), "private-token") {
		t.Fatalf("did not merge configuration: %s %v", raw, err)
	}
	if !strings.Contains(post(token, `{"target":"antigravity"}`, http.StatusOK), "Restart Antigravity") {
		t.Fatal("configured Antigravity without explaining the restart")
	}
	if raw, err := os.ReadFile(filepath.Join(home, ".gemini", "config", "mcp_config.json")); err != nil || !strings.Contains(string(raw), `"grai"`) {
		t.Fatalf("did not configure Antigravity: %s %v", raw, err)
	}
	if !strings.Contains(post(token, `{"target":"codex"}`, http.StatusOK), "unconfirmed") {
		t.Fatal("a missing CLI should leave only the staged plugin")
	}
	if grants, err := eng.ListClients(t.Context()); err != nil || len(grants) != 0 {
		t.Fatalf("setup must not create grants: %+v %v", grants, err)
	}
	rows, err := eng.Store().ListSetupChanges(t.Context(), 10)
	if err != nil || len(rows) < 3 || rows[2].What != "client-setup" || rows[2].ChangeTo != "staged" || rows[1].Subject != "antigravity" || rows[0].Subject != "codex-toml" {
		t.Fatalf("missing setup audit: %+v %v", rows, err)
	}
}
