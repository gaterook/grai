package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/approval"
	"github.com/gaterook/grai/internal/daemon"
	"github.com/gaterook/grai/internal/disclaim"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/updater/updatertest"
	"github.com/gaterook/grai/internal/version"
	"github.com/gaterook/grai/internal/web"
)

func shortHomeDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "grai-c-*")
	if err != nil {
		dir = t.TempDir()
	} else {
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
	}
	return dir
}

func TestUIHelpAndArguments(t *testing.T) {
	var out bytes.Buffer
	app := &App{HomeDir: shortHomeDir(t), Stdout: &out, Stderr: &out}
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--help"}, 0, "Open the local settings overview"},
		{[]string{"ui", "--help"}, 0, "grai ui [--no-browser]"},
		{[]string{"ui", "unexpected"}, 1, "grai ui [--no-browser]"},
		{[]string{"logs", "--help"}, 0, "Maximum entries"},
		{[]string{"logs", "--limit", "0"}, 1, "usage: grai logs"},
		{[]string{"logs", "--limit", "101"}, 1, "usage: grai logs"},
		{[]string{"logs", "unexpected"}, 1, "usage: grai logs"},
	} {
		out.Reset()
		if code := Run(t.Context(), app, tc.args); code != tc.code || !strings.Contains(out.String(), tc.want) {
			t.Fatalf("%v: exit %d, output %q", tc.args, code, out.String())
		}
	}
}

func TestCLIVersionScanClientsAndDaemonLifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	home := shortHomeDir(t)
	dummyBin := filepath.Join(t.TempDir(), "grai")
	_ = os.WriteFile(dummyBin, []byte("#!/bin/sh\necho grai\n"), 0o755)

	run := func(stdin string, args ...string) (int, string, string) {
		t.Helper()
		var out, errBuf bytes.Buffer
		code := Run(ctx, &App{
			HomeDir: home,
			ExePath: dummyBin,
			Stdin:   strings.NewReader(stdin),
			Stdout:  &out,
			Stderr:  &errBuf,
		}, args)
		return code, out.String(), errBuf.String()
	}

	// 1. version --json
	code, out, stderr := run("", "version", "--json")
	if code != 0 || !strings.Contains(out, `"version": "`+version.Version+`"`) {
		t.Fatalf("version failed: code=%d out=%q err=%q", code, out, stderr)
	}
	var info struct {
		Console int  `json:"gateRookConsole"`
		Keys    bool `json:"gateRookKeys"`
	}
	if json.Unmarshal([]byte(out), &info) != nil || info.Console != web.GateRookConsoleVersion || info.Keys != web.GateRookConsoleKeys {
		t.Fatal("version and desktop console capability disagree")
	}

	// 2. scan repo (zero secret disclosure)
	repo := t.TempDir()
	secretPW := "CliScanPass77!"
	envPath := filepath.Join(repo, ".env")
	_ = os.WriteFile(envPath, []byte("DATABASE_URL=postgres://u:"+secretPW+"@127.0.0.1:5432/shop\n"), 0o600)
	code, out, stderr = run("", "scan", "--json", repo)
	if code != 0 {
		t.Fatalf("scan failed: code=%d err=%q", code, stderr)
	}
	if strings.Contains(out, secretPW) || !strings.Contains(out, `"postgres"`) {
		t.Fatalf("scan output unexpected or leaked secret: %s", out)
	}

	// 3. clients connect cursor --dry-run
	cursorCfg := filepath.Join(t.TempDir(), "mcp.json")
	code, out, stderr = run("", "clients", "connect", "cursor", "--config", cursorCfg, "--dry-run", "--json")
	if code != 0 || !strings.Contains(out, `"dryRun": true`) {
		t.Fatalf("clients connect cursor failed: code=%d out=%q err=%q", code, out, stderr)
	}

	// The same for Antigravity, and the names that connect knows.
	antigravityCfg := filepath.Join(t.TempDir(), "mcp_config.json")
	code, out, stderr = run("", "clients", "connect", "antigravity", "--config", antigravityCfg, "--dry-run", "--json")
	if _, err := os.Stat(antigravityCfg); code != 0 || !strings.Contains(out, `"client": "antigravity"`) || !os.IsNotExist(err) {
		t.Fatalf("dry run for Antigravity: code=%d out=%q err=%q file=%v", code, out, stderr, err)
	}
	code, out, stderr = run("", "clients", "connect", "antigravity", "--config", antigravityCfg)
	if raw, err := os.ReadFile(antigravityCfg); code != 0 || err != nil || !strings.Contains(string(raw), `"antigravity"`) || !strings.Contains(out, antigravityCfg) {
		t.Fatalf("clients connect antigravity: code=%d out=%q err=%q file=%s %v", code, out, stderr, raw, err)
	}
	if code, _, stderr = run("", "clients", "connect", "gravity"); code == 0 || !strings.Contains(stderr, "claude-code, antigravity, cursor") {
		t.Fatalf("an unknown app: code=%d err=%q", code, stderr)
	}

	// 4. Start in-process daemon so CLI secret import + secret set + connections + approvals + activity all run end-to-end!
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- daemon.Run(ctx, daemon.RunConfig{
			HomeDir:                      home,
			BrowserOpener:                func(string) error { return nil },
			DisableSandbox:               true,
			DisableBackgroundUpdateCheck: true,
			OnReady:                      func(daemon.Meta) { close(ready) },
		})
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("daemon exited early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("daemon ready timeout")
	}

	// status --json
	code, out, stderr = run("", "status", "--json")
	if code != 0 || !strings.Contains(out, `"running": true`) {
		t.Fatalf("status failed: code=%d out=%q err=%q", code, out, stderr)
	}

	if !strings.Contains(out, `"peerCheck"`) || !strings.Contains(out, `"browserOpener"`) || !strings.Contains(out, `"integrity"`) {
		t.Fatalf("missing diagnostics: %s", out)
	}
	code, out, stderr = run("", "doctor", "--json")
	if code != 0 || !strings.Contains(out, `"page_peer_check"`) || !strings.Contains(out, `"browser_opener"`) || strings.Contains(out, `"macos_permissions"`) != (disclaim.Warning() != "") {
		t.Fatalf("doctor: %s %s", out, stderr)
	}

	if code, out, stderr = run("", "clients", "forget-gaterook"); code != 0 || !strings.Contains(out, "remembers no GateRook") {
		t.Fatalf("forget-gaterook: code=%d out=%q err=%q", code, out, stderr)
	}
	if code, _, _ = run("", "clients", "forget-gaterook", "extra"); code != 1 {
		t.Fatalf("forget-gaterook with an argument: code=%d", code)
	}

	// connections draft -> secret import --parse-dsn --apply -> connections list -> activity --verify-chain
	code, out, stderr = run("", "connections", "draft", "--name", "cli-pg", "--type", "postgres", "--json")
	if code != 0 {
		t.Fatalf("connections draft failed: code=%d err=%q", code, stderr)
	}
	var draft struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(out), &draft); err != nil || draft.ID == "" {
		t.Fatalf("decode draft: %v out=%q", err, out)
	}

	code, out, stderr = run("", "connections", "test", draft.ID, "--trust")
	if code != 1 || !strings.Contains(stderr, "Only the person") || strings.Contains(out+stderr, "/t/") {
		t.Fatalf("trust flag: code=%d out=%q err=%q", code, out, stderr)
	}

	// The refused trust action is not a test. Test the still empty draft
	// before importing any addresses or credentials.
	code, out, stderr = run("", "logs", "--json")
	if code != 0 || strings.TrimSpace(out) != "[]" {
		t.Fatalf("empty connection logs: %d %q %q", code, out, stderr)
	}
	code, out, stderr = run("", "connections", "test", draft.ID, "--json")
	if code != 0 || !strings.Contains(out, `"ok": false`) {
		t.Fatalf("empty draft test: %d %q %q", code, out, stderr)
	}
	code, out, stderr = run("", "logs", "--limit", "1", "--json")
	var logs []ops.ConnectionLog
	if code != 0 || json.Unmarshal([]byte(out), &logs) != nil || len(logs) != 1 || logs[0].Type != "postgres" || logs[0].Code == "OK" || strings.Contains(out, draft.ID) {
		t.Fatalf("connection logs: %d %q %q", code, out, stderr)
	}
	code, out, stderr = run("", "logs")
	if code != 0 || !strings.Contains(out, "test postgres") || !strings.Contains(out, logs[0].Code) {
		t.Fatalf("connection logs text: %d %q %q", code, out, stderr)
	}

	code, out, stderr = run("", "secret", "import", "--draft", draft.ID, "--from-file", envPath, "--dotenv", "DATABASE_URL", "--parse-dsn", "--apply")
	if code != 0 || strings.Contains(out+stderr, secretPW) || !strings.Contains(out, "needs your approval") || !strings.Contains(out, "opened request") {
		t.Fatalf("secret import failed or leaked: code=%d out=%q err=%q", code, out, stderr)
	}

	code, out, stderr = run("", "connections", "list", "--json")
	if code != 0 || strings.Contains(out, `"cli-pg"`) {
		t.Fatalf("connections list failed: code=%d out=%q err=%q", code, out, stderr)
	}

	// Also test secret set via non-TTY stdin pipe on a second draft.
	code, out, _ = run("", "connections", "draft", "--name", "cli-redis", "--type", "redis", "--json")
	if code != 0 {
		t.Fatalf("second draft failed")
	}
	var draft2 struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(out), &draft2)
	code, out, stderr = run("RedisPipeSecret!\n", "secret", "set", "--draft", draft2.ID, "--field", "/credentials/password")
	if code != 0 || strings.Contains(out, "RedisPipeSecret!") {
		t.Fatalf("secret set failed: code=%d out=%q err=%q", code, out, stderr)
	}

	// A connection string for another server removes that password and says so.
	redisEnv := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(redisEnv, []byte("REDIS_URL=redis://cache.example.com:6380/0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, stderr = run("", "secret", "import", "--draft", draft2.ID, "--from-file", redisEnv, "--dotenv", "REDIS_URL", "--parse-dsn")
	if code != 0 || !strings.Contains(out, "GRAI removed /credentials/password from this draft") {
		t.Fatalf("import for another server: code=%d out=%q err=%q", code, out, stderr)
	}

	// activity --verify-chain
	code, out, stderr = run("", "activity", "--verify-chain")
	if code != 0 || !strings.Contains(out, "Audit hash chain: VALID") {
		t.Fatalf("activity verify failed: code=%d out=%q err=%q", code, out, stderr)
	}

	// stop daemon cleanly
	code, out, stderr = run("", "stop")
	if code != 0 {
		t.Fatalf("stop failed: code=%d err=%q", code, stderr)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("daemon shutdown err: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not exit after grai stop")
	}
}

// The CLI can be run by a model. Only the signed-in page may reveal
// backend text or the digest of a write that includes that text.
func TestCLIApprovalsOnlyShowTheModelView(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	home := shortHomeDir(t)

	// The request waits in GRAI's store before the daemon starts.
	eng, err := ops.Open(ops.Config{HomeDir: home, DisableSandbox: true})
	if err != nil {
		t.Fatal(err)
	}
	grant, ep, err := eng.EnsureClientGrant(ctx, "codex", "default")
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := eng.Approvals().RequestOrReuse(ctx, approval.NewRequest{
		Kind: store.ApprovalKindToolCall, EndpointID: ep.ID, EndpointSlug: ep.Slug, ClientID: grant.ID, ClientLabel: grant.ClientName,
		Connection: "box", Env: gpp.EnvDev, CallID: "call-k06", ToolName: "ssh_write_file", ToolKey: "ssh_write_file",
		Arguments: json.RawMessage(`{"path":"/srv/app/site.conf","content":"server_name app.example;\n"}`),
		Preview: gpp.ActionPreview{Kind: "TEXT", Language: "diff", Summary: "replace /srv/app/site.conf",
			Text:        "--- /srv/app/site.conf\n+++ /srv/app/site.conf\n-server_name billing-7f2.internal.example;\n+server_name app.example;\n",
			ModelText:   "--- /srv/app/site.conf\n+++ /srv/app/site.conf\nThe current file (42 bytes) is shown to the person only.\n+server_name app.example;\n",
			ModelHidden: []string{"sha256Before"},
			Payload:     json.RawMessage(`{"path":"/srv/app/site.conf","sha256Before":"9b74c9897bac770ffc029102a200c5de4f1a7b2c3d4e5f60718293a4b5c6d7e8"}`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	ap := ticket.Approval
	if err := eng.Close(ctx); err != nil {
		t.Fatal(err)
	}

	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- daemon.Run(ctx, daemon.RunConfig{
			HomeDir:                      home,
			BrowserOpener:                func(string) error { return nil },
			DisableSandbox:               true,
			DisableBackgroundUpdateCheck: true,
			OnReady:                      func(daemon.Meta) { close(ready) },
		})
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("daemon exited early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("daemon ready timeout")
	}
	run := func(args ...string) (int, string, string) {
		t.Helper()
		var out, errBuf bytes.Buffer
		code := Run(ctx, &App{HomeDir: home, ExePath: filepath.Join(t.TempDir(), "grai"), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf}, args)
		return code, out.String(), errBuf.String()
	}

	code, out, stderr := run("approvals", "list")
	if code != 0 || len(ap.Digest) < 12 || !strings.Contains(out, ap.ID) || strings.Contains(out, "digest=") {
		t.Fatalf("approvals list: code=%d out=%q err=%q", code, out, stderr)
	}
	code, out, stderr = run("approvals", "list", "--json")
	var cards []ops.ApprovalCardView
	if code != 0 || json.Unmarshal([]byte(out), &cards) != nil || len(cards) != 1 || cards[0].Digest != "" || !strings.Contains(cards[0].Request.Text, "shown to the person only") || strings.Contains(out, "billing-7f2") {
		t.Fatalf("approvals list --json: code=%d out=%q err=%q", code, out, stderr)
	}

	if code, out, stderr := run("approvals", "approve", ap.ID, "--yes"); code != 1 || !strings.Contains(stderr, "did not approve") || strings.Contains(out+stderr, "/t/") {
		t.Fatalf("unexpected approval: %d %s %s", code, out, stderr)
	}
	for _, sub := range []string{"show", "reject"} {
		code, out, stderr := run("approvals", sub, ap.ID, "--json")
		if code != 0 || strings.Contains(out, "billing-7f2") || strings.Contains(out, ap.Digest[:12]) || !strings.Contains(out, "shown to the person only") {
			t.Fatalf("approvals %s: code=%d out=%q err=%q", sub, code, out, stderr)
		}
	}
	code, out, stderr = run("activity", "--verify-chain", "--json")
	var report ops.ActivityReport
	if code != 0 || json.Unmarshal([]byte(out), &report) != nil || report.Chain == nil || !report.Chain.Valid || report.Chain.HeadHash != "" || strings.Contains(out, "billing-7f2") {
		t.Fatalf("CLI activity: code=%d out=%q err=%q", code, out, stderr)
	}
	for _, row := range report.Items {
		if row.Hash != "" {
			t.Error("CLI returned an audit hash")
		}
	}

	if code, _, stderr = run("stop"); code != 0 {
		t.Fatalf("stop failed: code=%d err=%q", code, stderr)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("daemon shutdown err: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not exit after grai stop")
	}
}

func TestCLIUpdateCheckAndApply(t *testing.T) {
	ctx := context.Background()
	home := shortHomeDir(t)
	targetBin := filepath.Join(t.TempDir(), "grai")
	_ = os.WriteFile(targetBin, []byte("old-binary"), 0o755)

	newPayload := []byte("#!/bin/sh\necho refreshed \"$@\"\n")
	name := updater.AssetName("9.9.9", runtime.GOOS, runtime.GOARCH)
	archive := updatertest.Archive(t, newPayload)
	sums := updatertest.Checksums(map[string][]byte{name: archive})
	key := updatertest.NewKey(t)
	sig := updatertest.Sign(t, sums, updatertest.Signer{ID: "cli-test", Key: key})
	keys := []updater.ReleaseKey{{ID: "cli-test", PEM: updatertest.PEM(t, key)}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			_ = json.NewEncoder(w).Encode(updater.ReleaseManifest{Version: "9.9.9", Assets: []updater.AssetInfo{{OS: runtime.GOOS, Arch: runtime.GOARCH, Name: name, URL: "http://" + r.Host + "/" + name}}})
		case "/checksums.txt":
			_, _ = w.Write(sums)
		case "/checksums.txt.sig":
			_, _ = w.Write(sig)
		case "/" + name:
			_, _ = w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	var out bytes.Buffer
	a := App{HomeDir: home, ExePath: targetBin, Stdout: &out, Stderr: &out}
	// The ordinary CLI trusts the embedded keys only. The local release
	// becomes installable only when the test explicitly trusts its signer.
	for _, mode := range []string{"--check", "--apply"} {
		err := a.cmdUpdate(ctx, []string{mode, "--url", srv.URL + "/manifest.json"})
		if !errors.Is(err, updater.ErrSignatureInvalid) {
			t.Fatalf("%s accepted or misreported an untrusted signer: %v", mode, err)
		}
	}
	if got, err := os.ReadFile(targetBin); err != nil || string(got) != "old-binary" {
		t.Fatal("untrusted release changed the installed binary")
	}
	run := func(flags ...string) error {
		out.Reset()
		return a.update(ctx, append(flags, "--url", srv.URL+"/manifest.json", "--json"), keys)
	}
	if err := run("--check"); err != nil || !strings.Contains(out.String(), `"updateAvailable": true`) {
		t.Fatalf("check: %v %s", err, &out)
	}
	if err := run("--apply", "--allow-downgrade"); err == nil {
		t.Fatal("downgrade without explicit version")
	}
	if err := run("--apply", "--version", "v9.9.8"); err == nil {
		t.Fatal("wrong version")
	}
	if err := run("--apply"); err != nil {
		t.Fatal(err)
	}
	var res updater.ApplyResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || !res.SignatureVerified || res.RestartRequired {
		t.Fatalf("apply: %v %s", err, &out)
	}
	if runtime.GOOS != "windows" && !strings.Contains(out.String(), "refreshed clients refresh") {
		t.Fatalf("missing refresh output: %s", &out)
	}
	if st := updater.InspectInstallation(home); !st.InPlace || st.Record.Source != updater.SourceUpdate || st.Record.Version != "9.9.9" {
		t.Fatalf("installation: %+v", st)
	}
	got, _ := os.ReadFile(targetBin)
	if string(got) != string(newPayload) {
		t.Fatalf("binary was not replaced: got %q", string(got))
	}
}

// Review of V-01: text from a repository cannot drive the terminal of the person who
// reads grai scan's output.
func TestTerminalTextEscapesControlSequences(t *testing.T) {
	for in, want := range map[string]string{
		"/repo/plain path/é.env":  "/repo/plain path/é.env",
		"a\x1b[1A\x1b[2Kb":        `"a\x1b[1A\x1b[2Kb"`,
		"a\u202eb":                `"a\u202eb"`,
		"line\nbreak":             `"line\nbreak"`,
		"osc\x1b]8;;http://x\x07": `"osc\x1b]8;;http://x\a"`,
	} {
		if got := terminalText(in); got != want {
			t.Errorf("terminalText(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestForgetGateRookFailsWhenTheRecordIsOld(t *testing.T) {
	for _, tc := range []struct {
		result    daemon.ForgetGateRookResult
		out, fail string
	}{
		{daemon.ForgetGateRookResult{Forgotten: true}, "forgotten and signed out", ""},
		{daemon.ForgetGateRookResult{}, "remembers no", ""},
		{daemon.ForgetGateRookResult{Forgotten: true, Warning: "no record"}, "forgotten and signed out", "could come back"},
		{daemon.ForgetGateRookResult{Warning: "no record"}, "remembers no", "no record"},
	} {
		var out bytes.Buffer
		err := (&App{Stdout: &out}).reportForgetGateRook(tc.result)
		if (err != nil) != (tc.fail != "") || !strings.Contains(out.String(), tc.out) || err != nil && !strings.Contains(err.Error(), tc.fail) {
			t.Fatalf("%+v: %q %v", tc.result, out.String(), err)
		}
	}
}
