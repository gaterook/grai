package e2e

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/daemon"
	"github.com/gaterook/grai/internal/vault"
	"github.com/gaterook/grai/internal/version"
	_ "modernc.org/sqlite"
)

var (
	buildOnce       sync.Once
	packageMirror   *httptest.Server
	builtBinaryPath string
	builtBinarySize int64
	builtBinaryErr  error
	repoRootDir     string
)

func getBuiltBinary(t *testing.T) (string, int64) {
	t.Helper()
	buildOnce.Do(func() {
		cwd, err := os.Getwd()
		if err != nil {
			builtBinaryErr = err
			return
		}
		// internal/e2e -> repo root
		repoRootDir = filepath.Clean(filepath.Join(cwd, "..", ".."))
		tmpDir, err := os.MkdirTemp("", "grai-e2e-bin-*")
		if err != nil {
			builtBinaryErr = err
			return
		}
		binName := "grai"
		if runtime.GOOS == "windows" {
			binName = "grai.exe"
		}
		binPath := filepath.Join(tmpDir, binName)

		goBin := "go"
		if _, err := exec.LookPath("go"); err != nil {
			if _, serr := os.Stat("/opt/homebrew/bin/go"); serr == nil {
				goBin = "/opt/homebrew/bin/go"
			}
		}

		// Exercise the same embedded catalog and worker hashes as the CLI.
		// Keep the legacy path for unpackaged developer checkouts.
		args := []string{"build"}
		dir := filepath.Join(repoRootDir, "dist", "packages")
		overlay := filepath.Join(dir, "overlay.json")
		if _, err := os.Stat(overlay); err == nil {
			packageMirror = httptest.NewServer(http.FileServer(http.Dir(dir)))
			args = append(args, "-overlay", overlay)
		}
		args = append(args, "-trimpath",
			"-ldflags", "-s -w -X github.com/gaterook/grai/internal/version.Version="+version.Version,
			"-o", binPath,
			"./cmd/grai",
		)
		cmd := exec.Command(goBin, args...)
		cmd.Dir = repoRootDir
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		out, err := cmd.CombinedOutput()
		if err != nil {
			builtBinaryErr = fmt.Errorf("go build ./cmd/grai failed: %w\n%s", err, string(out))
			return
		}
		fi, err := os.Stat(binPath)
		if err != nil {
			builtBinaryErr = err
			return
		}
		builtBinaryPath = binPath
		builtBinarySize = fi.Size()
	})
	if builtBinaryErr != nil {
		t.Fatalf("compile grai binary: %v", builtBinaryErr)
	}
	return builtBinaryPath, builtBinarySize
}

func TestMain(m *testing.M) {
	code := m.Run()
	if packageMirror != nil {
		packageMirror.Close()
	}
	if builtBinaryPath != "" {
		_ = os.RemoveAll(filepath.Dir(builtBinaryPath))
	}
	os.Exit(code)
}

// newIsolatedHome creates an isolated short temp GRAI_HOME (keeping Unix socket path < 104 bytes on macOS)
// and registers cleanup to stop any daemon and remove the directory.
func newIsolatedHome(t *testing.T, binPath string) string {
	t.Helper()
	base := ""
	if runtime.GOOS == "darwin" {
		base = "/private/tmp"
	}
	dir, err := os.MkdirTemp(base, "grai-e2e-*")
	if err != nil {
		dir = t.TempDir()
	} else {
		t.Cleanup(func() {
			_ = os.RemoveAll(dir)
		})
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stopDaemonCleanup(binPath, dir)
	})
	return dir
}

func stopDaemonCleanup(binPath, graiHome string) {
	if binPath == "" || graiHome == "" {
		return
	}
	var pid int
	if meta, err := daemon.ReadMeta(graiHome); err == nil {
		pid = meta.PID
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, "stop")
	cmd.Env = isolatedEnv(graiHome, "")
	_ = cmd.Run()

	// Wait briefly for daemon exit; force kill if lingering.
	if pid > 0 {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(filepath.Join(graiHome, "run", "daemon.json")); os.IsNotExist(err) {
				break
			}
			time.Sleep(30 * time.Millisecond)
		}
		if proc, err := os.FindProcess(pid); err == nil {
			// Check if still alive on Unix before killing.
			if err := exec.Command("kill", "-0", strconv.Itoa(pid)).Run(); err == nil {
				_ = proc.Kill()
			}
		}
	}
}

func isolatedEnv(graiHome, fakeUserHome string) []string {
	env := os.Environ()
	overrides := map[string]string{
		"GRAI_HOME":           graiHome,
		"GRAI_NO_AUTO_UPDATE": "1",
	}
	if packageMirror != nil {
		overrides["GRAI_BASE_URL"] = packageMirror.URL
		overrides["GRAI_JAVA_BASE_URL"] = packageMirror.URL + "/unexpected-java"
	}
	if fakeUserHome != "" {
		overrides["HOME"] = fakeUserHome
		overrides["CODEX_HOME"] = filepath.Join(fakeUserHome, ".codex")
	}
	out := make([]string, 0, len(env)+len(overrides))
	seen := make(map[string]bool, len(overrides))
	for _, kv := range env {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			out = append(out, kv)
			continue
		}
		k := kv[:eq]
		if v, ok := overrides[k]; ok {
			out = append(out, k+"="+v)
			seen[k] = true
		} else {
			out = append(out, kv)
		}
	}
	for k, v := range overrides {
		if !seen[k] {
			out = append(out, k+"="+v)
		}
	}
	return out
}

func runCLI(t *testing.T, binPath, graiHome, stdin string, extraEnv map[string]string, args ...string) (int, string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, args...)
	cmd.Dir = repoRootDir
	env := isolatedEnv(graiHome, extraEnv["HOME"])
	for k, v := range extraEnv {
		if k == "HOME" {
			continue
		}
		env = setOrReplaceEnv(env, k, v)
	}
	cmd.Env = env
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return exitCode, stdout.String(), stderr.String()
}

func setOrReplaceEnv(env []string, key, val string) []string {
	prefix := key + "="
	for i, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			env[i] = prefix + val
			return env
		}
	}
	return append(env, prefix+val)
}

// ── Live Subprocess MCP Client Helper ───────────────────────────────────────────────────────────

type liveMCPClient struct {
	t      *testing.T
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	stderr bytes.Buffer
	mu     sync.Mutex
	nextID int
}

func startLiveMCP(t *testing.T, binPath, graiHome, clientName string) *liveMCPClient {
	t.Helper()
	cmd := exec.Command(binPath, "mcp", "--client", clientName)
	cmd.Dir = repoRootDir
	cmd.Env = isolatedEnv(graiHome, "")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("mcp stdin pipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("mcp stdout pipe: %v", err)
	}
	c := &liveMCPClient{
		t:      t,
		cmd:    cmd,
		stdin:  stdin,
		stdout: bufio.NewReaderSize(stdout, 128*1024),
	}
	cmd.Stderr = &c.stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start grai mcp (%s): %v", clientName, err)
	}
	t.Cleanup(func() {
		c.Close()
	})
	return c
}

func (c *liveMCPClient) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stdin != nil {
		_ = c.stdin.Close()
		c.stdin = nil
	}
	if c.cmd != nil && c.cmd.Process != nil {
		done := make(chan error, 1)
		go func() { done <- c.cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = c.cmd.Process.Kill()
			<-done
		}
		c.cmd = nil
	}
}

func (c *liveMCPClient) Notify(method string, params any) {
	c.t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	frame, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
		"params":  params,
	})
	if err != nil {
		c.t.Fatal(err)
	}
	if _, err := c.stdin.Write(append(frame, '\n')); err != nil {
		c.t.Fatalf("mcp notify %s write: %v", method, err)
	}
}

func (c *liveMCPClient) Call(method string, params any) map[string]any {
	c.t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nextID++
	id := c.nextID
	frame, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		c.t.Fatal(err)
	}
	if _, err := c.stdin.Write(append(frame, '\n')); err != nil {
		c.t.Fatalf("mcp write %s: %v (stderr=%s)", method, err, c.stderr.String())
	}

	// Read frames, skipping server notifications (like notifications/tools/list_changed).
	type readRes struct {
		line []byte
		err  error
	}
	for {
		ch := make(chan readRes, 1)
		go func() {
			l, e := c.stdout.ReadBytes('\n')
			ch <- readRes{line: l, err: e}
		}()
		var rr readRes
		select {
		case rr = <-ch:
		case <-time.After(30 * time.Second):
			c.t.Fatalf("timeout waiting for MCP response to %s (stderr=%s)", method, c.stderr.String())
		}
		if rr.err != nil {
			c.t.Fatalf("mcp read %s: %v (stderr=%s)", method, rr.err, c.stderr.String())
		}
		var msg map[string]any
		if err := json.Unmarshal(rr.line, &msg); err != nil {
			c.t.Fatalf("mcp decode %s: %v raw=%q", method, err, string(rr.line))
		}
		// Skip JSON-RPC notifications (no "id").
		if _, hasID := msg["id"]; !hasID {
			continue
		}
		if msg["error"] != nil {
			c.t.Fatalf("mcp rpc error on %s: %v", method, msg["error"])
		}
		res, _ := msg["result"].(map[string]any)
		return res
	}
}

func (c *liveMCPClient) Initialize(clientName string) map[string]any {
	c.t.Helper()
	res := c.Call("initialize", map[string]any{
		"protocolVersion": "2026-07-28",
		"clientInfo":      map[string]any{"name": clientName, "version": "1.0.0"},
		"capabilities": map[string]any{
			"extensions": map[string]any{"io.modelcontextprotocol/ui": map[string]any{}},
		},
	})
	c.Notify("notifications/initialized", map[string]any{})
	return res
}

func (c *liveMCPClient) CallTool(name string, args map[string]any) map[string]any {
	c.t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	return c.Call("tools/call", map[string]any{
		"name":      name,
		"arguments": args,
	})
}

func toolStructured(t *testing.T, resp map[string]any) map[string]any {
	t.Helper()
	if resp["isError"] == true {
		t.Fatalf("unexpected tool error: %v", resp)
	}
	if sc, ok := resp["structuredContent"].(map[string]any); ok {
		return sc
	}
	if content, ok := resp["content"].([]any); ok && len(content) > 0 {
		if blk, ok := content[0].(map[string]any); ok {
			if txt, ok := blk["text"].(string); ok {
				var m map[string]any
				if json.Unmarshal([]byte(txt), &m) == nil {
					return m
				}
			}
		}
	}
	t.Fatalf("could not extract structured map from tool response: %v", resp)
	return nil
}

func createNotesSQLiteDB(t *testing.T, dbPath string) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite %s: %v", dbPath, err)
	}
	defer db.Close()
	if _, err := db.Exec(`
		CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL);
		INSERT INTO notes (body) VALUES ('seed-note');
	`); err != nil {
		t.Fatalf("seed sqlite %s: %v", dbPath, err)
	}
}

func measureProcessRSSMB(t *testing.T, pid int) float64 {
	t.Helper()
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		t.Fatalf("ps -o rss= -p %d: %v", pid, err)
	}
	kb, err := strconv.ParseFloat(strings.TrimSpace(string(out)), 64)
	if err != nil {
		t.Fatalf("parse rss %q: %v", string(out), err)
	}
	return kb / 1024.0
}

// ── Test 1: Stage 0 Gate Measurements ───────────────────────────────────────────────────────────

func TestStage0GateMeasurements(t *testing.T) {
	binPath, binSize := getBuiltBinary(t)
	sizeMB := float64(binSize) / (1024 * 1024)
	t.Logf("STAGE0_BINARY_SIZE_MB=%.2f (%d bytes)", sizeMB, binSize)
	if sizeMB >= 60.0 {
		t.Fatalf("Stage 0 gate failed: compiled grai binary %.2f MB >= 60 MB", sizeMB)
	}

	home := newIsolatedHome(t, binPath)

	// Start live `grai daemon --foreground` directly so we measure its exact PID RSS before JVM starts.
	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	dCmd := exec.CommandContext(daemonCtx, binPath, "daemon", "--foreground")
	dCmd.Dir = repoRootDir
	dCmd.Env = isolatedEnv(home, "")
	var dStderr bytes.Buffer
	dCmd.Stderr = &dStderr
	if err := dCmd.Start(); err != nil {
		t.Fatalf("start grai daemon --foreground: %v", err)
	}
	defer func() {
		daemonCancel()
		_ = dCmd.Wait()
	}()

	// Wait for daemon.json to appear and daemon to answer `status`.
	var meta daemon.Meta
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if m, err := daemon.ReadMeta(home); err == nil && m.PID > 0 {
			meta = m
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if meta.PID == 0 {
		t.Fatalf("daemon did not write daemon.json in time (stderr=%s)", dStderr.String())
	}

	// Verify status reports 0 running JVM hosts before measuring RSS!
	code, stOut, stErr := runCLI(t, binPath, home, "", nil, "status", "--json")
	if code != 0 {
		t.Fatalf("grai status failed: code=%d err=%s", code, stErr)
	}
	var st struct {
		Running           bool     `json:"running"`
		PID               int      `json:"pid"`
		RunningGoWorkers  []string `json:"runningGoWorkers"`
		ModuleTypesLoaded int      `json:"moduleTypesLoaded"`
		RunningJVMHosts   []string `json:"runningJvmHosts"`
		PluginHostJar     string   `json:"pluginHostJar"`
		ModulesFound      int      `json:"modulesDiscovered"`
	}
	if err := json.Unmarshal([]byte(stOut), &st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if !st.Running || st.PID != meta.PID || len(st.RunningJVMHosts) != 0 {
		t.Fatalf("unexpected pre-JVM daemon status: %+v", st)
	}
	if packageMirror != nil {
		if st.ModulesFound != 0 || st.ModuleTypesLoaded != 52 || len(st.RunningGoWorkers) != 0 {
			t.Fatalf("unexpected activation on empty home: %+v", st)
		}
	} else if st.PluginHostJar == "" || st.ModulesFound < 22 {
		t.Fatalf("expected plugin-host.jar + >=22 modules discovered, got jar=%q count=%d", st.PluginHostJar, st.ModulesFound)
	}

	rssMB := measureProcessRSSMB(t, meta.PID)
	t.Logf("STAGE0_DAEMON_RSS_MB=%.2f (PID %d, no JVM running)", rssMB, meta.PID)
	if rssMB >= 60.0 {
		t.Fatalf("Stage 0 gate failed: daemon RSS %.2f MB >= 60 MB", rssMB)
	}

	// Measure cold SQLite worker startup including archive activation.
	dbPath := filepath.Join(t.TempDir(), "stage0.db")
	createNotesSQLiteDB(t, dbPath)

	cfgJSON, _ := json.Marshal(map[string]any{"connection": map[string]any{"file": dbPath}})
	code, draftOut, draftErr := runCLI(t, binPath, home, "", nil, "connections", "draft", "--name", "stage0-sql", "--type", "sqlite", "--config", string(cfgJSON), "--json")
	if code != 0 {
		t.Fatalf("connections draft failed: code=%d err=%s", code, draftErr)
	}
	var draft struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(draftOut), &draft); err != nil || draft.ID == "" {
		t.Fatalf("decode draft: %v out=%q", err, draftOut)
	}

	coldStart := time.Now()
	code, testOut, testErr := runCLI(t, binPath, home, "", nil, "connections", "test", draft.ID, "--json")
	coldMs := time.Since(coldStart).Milliseconds()
	t.Logf("STAGE0_COLD_SQLITE_MS=%d", coldMs)
	if code != 0 {
		t.Fatalf("cold SQLite connections test failed: code=%d out=%s err=%s", code, testOut, testErr)
	}
	var testRes struct {
		OK bool `json:"ok"`
	}
	if err := json.Unmarshal([]byte(testOut), &testRes); err != nil || !testRes.OK {
		t.Fatalf("expected cold SQLite test ok=true, got out=%s", testOut)
	}
	if packageMirror != nil {
		code, out, stderr := runCLI(t, binPath, home, "", nil, "status", "--json")
		if code != 0 || json.Unmarshal([]byte(out), &st) != nil || st.ModulesFound != 1 || len(st.RunningJVMHosts) != 0 || len(st.RunningGoWorkers) != 1 || st.RunningGoWorkers[0] != "go-sql" {
			t.Fatalf("expected only go-sql after SQLite call: %s %s", out, stderr)
		}
	}
	if coldMs >= 3000 {
		t.Fatalf("Stage 0 gate failed: cold first SQLite call took %d ms (>= 3000 ms)", coldMs)
	}
}

// ── Test 2: Dual-Host Concurrent Startup Race ───────────────────────────────────────────────────

func TestDualHostConcurrentStartupRace(t *testing.T) {
	binPath, _ := getBuiltBinary(t)
	home := newIsolatedHome(t, binPath)

	// Confirm NO daemon exists before race starts.
	if _, err := daemon.ReadMeta(home); err == nil {
		t.Fatalf("expected fresh GRAI_HOME with no daemon.json")
	}

	startGate := make(chan struct{})
	type result struct {
		client    string
		protoVer  string
		toolCount int
		daemonPID int
		err       error
	}
	results := make(chan result, 2)

	var wg sync.WaitGroup
	for _, clientName := range []string{"codex", "claude-desktop"} {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			<-startGate
			mc := startLiveMCP(t, binPath, home, name)
			initRes := mc.Initialize(name)
			protoVer, _ := initRes["protocolVersion"].(string)

			toolsRes := mc.Call("tools/list", map[string]any{})
			tools, _ := toolsRes["tools"].([]any)

			stCall := mc.CallTool("grai_status", nil)
			sc := toolStructured(t, stCall)
			pidF, _ := sc["pid"].(float64)

			results <- result{
				client:    name,
				protoVer:  protoVer,
				toolCount: len(tools),
				daemonPID: int(pidF),
			}
		}(clientName)
	}

	// Release both MCP clients simultaneously!
	close(startGate)
	wg.Wait()
	close(results)

	var resList []result
	for r := range results {
		resList = append(resList, r)
	}
	if len(resList) != 2 {
		t.Fatalf("expected 2 results, got %d", len(resList))
	}

	meta, err := daemon.ReadMeta(home)
	if err != nil || meta.PID <= 0 {
		t.Fatalf("expected valid run/daemon.json after dual startup: meta=%+v err=%v", meta, err)
	}

	for _, r := range resList {
		if r.protoVer != "2026-07-28" {
			t.Fatalf("%s: unexpected protocolVersion %q", r.client, r.protoVer)
		}
		if r.toolCount < 25 {
			t.Fatalf("%s: expected >= 25 MCP tools, got %d", r.client, r.toolCount)
		}
		if r.daemonPID != meta.PID {
			t.Fatalf("%s: connected to daemon PID %d, want shared daemon PID %d", r.client, r.daemonPID, meta.PID)
		}
	}
	if resList[0].daemonPID != resList[1].daemonPID {
		t.Fatalf("dual hosts attached to different daemon PIDs: %d vs %d", resList[0].daemonPID, resList[1].daemonPID)
	}
	t.Logf("Dual-host race OK: both codex and claude-desktop attached to single daemon PID %d", meta.PID)
}

// ── Test 3: Zero-Secret Repo Onboarding + Live SQLite Approval + Hash Chain E2E ─────────────────

func TestZeroSecretRepoOnboardingAndApprovalE2E(t *testing.T) {
	binPath, _ := getBuiltBinary(t)
	home := newIsolatedHome(t, binPath)

	// Build mock repo with docker-compose.yml, .env (containing canary secret), and real SQLite DB.
	repoDir := t.TempDir()
	const canaryRepoSecret = "CANARY_REPO_SECRET_99441122"

	compose := `services:
  db:
    image: postgres:16-alpine
    ports:
      - "5432:5432"
    environment:
      POSTGRES_DB: mydb
      POSTGRES_USER: app
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
`
	if err := os.WriteFile(filepath.Join(repoDir, "docker-compose.yml"), []byte(compose), 0o600); err != nil {
		t.Fatal(err)
	}
	dotEnvPath := filepath.Join(repoDir, ".env")
	dotEnv := "DATABASE_URL=postgres://app:" + canaryRepoSecret + "@localhost:5432/mydb\nPOSTGRES_PASSWORD=" + canaryRepoSecret + "\n"
	if err := os.WriteFile(dotEnvPath, []byte(dotEnv), 0o600); err != nil {
		t.Fatal(err)
	}
	appDBPath := filepath.Join(repoDir, "app.db")
	createNotesSQLiteDB(t, appDBPath)

	mc := startLiveMCP(t, binPath, home, "codex")
	mc.Initialize("codex")

	// 1. scan_repo_connectors detects postgres + sqlite and NEVER discloses canaryRepoSecret!
	scanResp := mc.CallTool("scan_repo_connectors", map[string]any{"path": repoDir})
	scanRaw, _ := json.Marshal(scanResp)
	if strings.Contains(string(scanRaw), canaryRepoSecret) {
		t.Fatalf("ZERO-DISCLOSURE VIOLATION: scan_repo_connectors leaked %s", canaryRepoSecret)
	}
	scanSC := toolStructured(t, scanResp)
	connectorsRaw, _ := scanSC["connectors"].([]any)
	var pgConn, sqliteConn map[string]any
	for _, item := range connectorsRaw {
		c, _ := item.(map[string]any)
		switch c["type"] {
		case "postgres":
			pgConn = c
		case "sqlite":
			sqliteConn = c
		}
	}
	if pgConn == nil || sqliteConn == nil {
		t.Fatalf("expected both postgres and sqlite detected, got: %s", string(scanRaw))
	}

	// 2. Create postgres draft + import secret from .env with --parse-dsn via real CLI!
	pgDraftResp := mc.CallTool("create_connection_draft", map[string]any{
		"name":   "repo-pg",
		"type":   "postgres",
		"env":    "dev",
		"config": map[string]any{},
	})
	pgDraftSC := toolStructured(t, pgDraftResp)
	pgDraftID, _ := pgDraftSC["id"].(string)
	if !strings.HasPrefix(pgDraftID, "dr_") {
		t.Fatalf("expected dr_ draft ID, got %+v", pgDraftSC)
	}

	code, impOut, impErr := runCLI(t, binPath, home, "", nil,
		"secret", "import",
		"--draft", pgDraftID,
		"--from-file", dotEnvPath,
		"--dotenv", "DATABASE_URL",
		"--parse-dsn",
		"--format", "json",
	)
	if code != 0 {
		t.Fatalf("grai secret import --parse-dsn failed: code=%d out=%s err=%s", code, impOut, impErr)
	}
	if strings.Contains(impOut, canaryRepoSecret) || strings.Contains(impErr, canaryRepoSecret) {
		t.Fatalf("CLI secret import leaked canary secret!")
	}
	var impWrap struct {
		Import struct {
			NonSecretConfig map[string]any `json:"nonSecretConfig"`
			SecretFieldsSet []string       `json:"secretFieldsSet"`
		} `json:"import"`
	}
	if err := json.Unmarshal([]byte(impOut), &impWrap); err != nil {
		t.Fatalf("decode secret import JSON: %v out=%s", err, impOut)
	}
	connMap, _ := impWrap.Import.NonSecretConfig["connection"].(map[string]any)
	credMap, _ := impWrap.Import.NonSecretConfig["credentials"].(map[string]any)
	if connMap["host"] != "localhost" || connMap["port"] != float64(5432) || connMap["database"] != "mydb" || credMap["user"] != "app" {
		t.Fatalf("unexpected parsed DSN non-secret fields: %+v", impWrap.Import.NonSecretConfig)
	}
	// Verify canary NEVER appears in non-secret SQLite columns (connection_drafts.config_json)!
	graiDB, err := sql.Open("sqlite", filepath.Join(home, "grai.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer graiDB.Close()
	var cfgCol string
	if err := graiDB.QueryRow(`SELECT config_json FROM connection_drafts WHERE id = ?`, pgDraftID).Scan(&cfgCol); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cfgCol, canaryRepoSecret) {
		t.Fatalf("canary secret leaked into connection_drafts.config_json: %s", cfgCol)
	}

	// 3. Create draft for the real SQLite app.db using scan_repo_connectors nonSecretConfig!
	sqliteDraftResp := mc.CallTool("create_connection_draft", map[string]any{
		"name":   "repo-sqlite",
		"type":   "sqlite",
		"env":    "dev",
		"config": sqliteConn["nonSecretConfig"],
	})
	sqliteDraftSC := toolStructured(t, sqliteDraftResp)
	sqliteDraftID, _ := sqliteDraftSC["id"].(string)

	// 4. test_connection_draft (live SQLite worker).
	testResp := mc.CallTool("test_connection_draft", map[string]any{"draft_id": sqliteDraftID})
	testSC := toolStructured(t, testResp)
	if testSC["ok"] != true {
		t.Fatalf("expected test_connection_draft ok=true, got %+v", testSC)
	}

	// 5. commit_connection_draft -> pending change_request approval -> approval_card -> CLI approve!
	commitResp := mc.CallTool("commit_connection_draft", map[string]any{"draft_id": sqliteDraftID})
	commitSC := toolStructured(t, commitResp)
	if commitSC["status"] != "pending_approval" {
		t.Fatalf("expected pending_approval from commit_connection_draft, got %+v", commitSC)
	}
	crHandle, _ := commitSC["changeRequestHandle"].(string)
	if crHandle == "" {
		t.Fatalf("missing changeRequestHandle: %+v", commitSC)
	}

	cardResp := mc.CallTool("approval_card", map[string]any{"handle": crHandle})
	cardSC := toolStructured(t, cardResp)
	if cardSC["kind"] != "grai.approval-card" || cardSC["requestKind"] != "change_request" || cardSC["canApprove"] != true {
		t.Fatalf("unexpected change_request approval_card: %+v", cardSC)
	}
	reviewURL, _ := cardSC["reviewUrl"].(string)
	if !strings.HasPrefix(reviewURL, "http://127.0.0.1:") || !strings.HasSuffix(reviewURL, "/approvals?id="+crHandle) {
		t.Fatalf("expected the clean loopback reviewUrl on approval_card, got %q", reviewURL)
	}
	// The address the model sees opens nothing by itself: no credentials travel with it.
	anonResp, err := http.Get(reviewURL)
	if err != nil {
		t.Fatalf("GET loopback reviewUrl %s: %v", reviewURL, err)
	}
	_ = anonResp.Body.Close()
	if anonResp.StatusCode != http.StatusUnauthorized || len(anonResp.Cookies()) != 0 {
		t.Fatalf("reviewUrl must not open GRAI without sign-in: status=%d cookies=%d", anonResp.StatusCode, len(anonResp.Cookies()))
	}
	// The person's browser signs in through the one-time link that `grai open` gives.
	code, signInOut, signInErr := runCLI(t, binPath, home, "", nil, "open", "approvals", "--no-browser")
	signInLink := strings.TrimSpace(signInOut)
	if code != 0 || !strings.Contains(signInLink, "/t/") {
		t.Fatalf("grai open --no-browser failed: code=%d out=%q err=%q", code, signInOut, signInErr)
	}
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}
	signInResp, err := browser.Get(signInLink)
	if err != nil {
		t.Fatalf("GET sign-in link: %v", err)
	}
	signInPage, _ := io.ReadAll(signInResp.Body)
	_ = signInResp.Body.Close()
	// The sign-in page hands the session's CSRF token to GRAI's origin storage and then
	// shows the page; the token is never part of a GRAI page.
	var signInData struct {
		CSRF   string `json:"csrf"`
		Target string `json:"target"`
	}
	const dataOpen = `<script id="grai-signin" type="application/json">`
	if i := strings.Index(string(signInPage), dataOpen); i >= 0 {
		rest := string(signInPage)[i+len(dataOpen):]
		if j := strings.Index(rest, "</script>"); j >= 0 {
			_ = json.Unmarshal([]byte(rest[:j]), &signInData)
		}
	}
	if signInResp.StatusCode != http.StatusOK || signInData.CSRF == "" || signInData.Target != "/approvals" {
		t.Fatalf("sign-in page unexpected: status=%d data=%+v", signInResp.StatusCode, signInData)
	}
	if again, err := http.Get(signInLink); err != nil || again.StatusCode != http.StatusGone {
		t.Fatalf("the sign-in link must work once: %v %+v", err, again)
	} else {
		_ = again.Body.Close()
	}
	// Verify loopback approval page renders cleanly with NO PIN prompt!
	httpResp, err := browser.Get(reviewURL)
	if err != nil {
		t.Fatalf("GET loopback reviewUrl %s: %v", reviewURL, err)
	}
	pageBytes, _ := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK || !strings.Contains(string(pageBytes), "approval-card") || !strings.Contains(string(pageBytes), crHandle) {
		t.Fatalf("loopback approval page unexpected: status=%d len=%d", httpResp.StatusCode, len(pageBytes))
	}
	if strings.Contains(string(pageBytes), signInData.CSRF) {
		t.Fatalf("the approval page must not carry the session's CSRF token")
	}
	lowerPage := strings.ToLower(string(pageBytes))
	if strings.Contains(lowerPage, "enter pin") || strings.Contains(lowerPage, "passphrase") {
		t.Fatalf("approval page must NOT require a PIN or passphrase")
	}

	// Approve change request via real CLI (`grai approvals approve <handle> --yes`, NO PIN!).
	code, appOut, appErr := runCLI(t, binPath, home, "", nil, "approvals", "approve", crHandle, "--yes")
	if code != 0 || !strings.Contains(strings.ToLower(appOut), "completed") {
		t.Fatalf("CLI approve change_request failed: code=%d out=%q err=%q", code, appOut, appErr)
	}

	// Verify connection is live!
	listResp := mc.CallTool("list_connections", nil)
	listRaw, _ := json.Marshal(listResp)
	if !strings.Contains(string(listRaw), `"repo-sqlite"`) {
		t.Fatalf("expected repo-sqlite in list_connections: %s", string(listRaw))
	}

	// 6. find_tools -> call_read_tool (SELECT * FROM notes) succeeds immediately!
	findResp := mc.CallTool("find_tools", map[string]any{"query": "sql", "connection": "repo-sqlite"})
	findRaw, _ := json.Marshal(findResp)
	if !strings.Contains(string(findRaw), `"sql_query"`) || !strings.Contains(string(findRaw), `"sql_execute"`) {
		t.Fatalf("expected sql_query & sql_execute in find_tools: %s", string(findRaw))
	}

	readResp := mc.CallTool("call_read_tool", map[string]any{
		"connection": "repo-sqlite",
		"tool":       "sql_query",
		"arguments":  map[string]any{"connection": "repo-sqlite", "sql": "SELECT id, body FROM notes"},
	})
	if readResp["isError"] == true {
		t.Fatalf("call_read_tool failed: %v", readResp)
	}
	readRaw, _ := json.Marshal(readResp)
	if !strings.Contains(string(readRaw), "seed-note") {
		t.Fatalf("expected seed-note in SELECT output: %s", string(readRaw))
	}

	// 7. call_tool (INSERT INTO notes) -> PENDING approval -> wrong digestPrefix REJECTED -> valid digestPrefix COMPLETED!
	mutResp := mc.CallTool("call_tool", map[string]any{
		"connection": "repo-sqlite",
		"tool":       "sql_execute",
		"arguments":  map[string]any{"connection": "repo-sqlite", "sql": "INSERT INTO notes (body) VALUES ('hello-grai')"},
	})
	mutSC := toolStructured(t, mutResp)
	if mutSC["status"] != "pending_approval" {
		t.Fatalf("expected pending_approval for INSERT, got %+v", mutSC)
	}
	apHandle, _ := mutSC["handle"].(string)
	apDigest, _ := mutSC["digest"].(string)
	if apHandle == "" || len(apDigest) < 16 {
		t.Fatalf("expected approval handle + canonical SHA-256 digest, got handle=%q digest=%q", apHandle, apDigest)
	}

	// Verify approval_card shows the exact SQL statement.
	mutCard := toolStructured(t, mc.CallTool("approval_card", map[string]any{"handle": apHandle}))
	reqObj, _ := mutCard["request"].(map[string]any)
	if !strings.Contains(fmt.Sprint(reqObj["text"]), "hello-grai") {
		t.Fatalf("expected exact SQL preview in approval_card, got %+v", reqObj)
	}

	// Forged wrong digestPrefix MUST BE REJECTED!
	badCode, _, badErr := runCLI(t, binPath, home, "", nil, "approvals", "approve", apHandle, "--digest", "000000000000")
	if badCode == 0 {
		t.Fatalf("SECURITY FAILURE: forged wrong digestPrefix was accepted!")
	}
	t.Logf("Forged digestPrefix properly rejected: %s", strings.TrimSpace(badErr))

	// Approve with valid digestPrefix!
	okCode, okOut, okErr := runCLI(t, binPath, home, "", nil, "approvals", "approve", apHandle, "--digest", apDigest[:12])
	if okCode != 0 {
		t.Fatalf("valid digestPrefix approve failed: code=%d out=%s err=%s", okCode, okOut, okErr)
	}

	// Poll approval_status -> COMPLETED!
	stSC := toolStructured(t, mc.CallTool("approval_status", map[string]any{"handle": apHandle}))
	if stSC["status"] != "completed" {
		t.Fatalf("expected approval_status completed, got %+v", stSC)
	}

	// Verify row actually exists in app.db!
	checkDB, err := sql.Open("sqlite", appDBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer checkDB.Close()
	var cnt int
	if err := checkDB.QueryRow(`SELECT COUNT(*) FROM notes WHERE body = 'hello-grai'`).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 1 {
		t.Fatalf("expected 1 row with body='hello-grai' in app.db, got %d", cnt)
	}

	// 8. CLI `grai activity --verify-chain` reports valid: true!
	actCode, actOut, actErr := runCLI(t, binPath, home, "", nil, "activity", "--verify-chain", "--json")
	if actCode != 0 {
		t.Fatalf("grai activity --verify-chain failed: code=%d err=%s", actCode, actErr)
	}
	var actRep struct {
		Chain struct {
			Valid   bool `json:"valid"`
			Entries int  `json:"entries"`
		} `json:"chain"`
	}
	if err := json.Unmarshal([]byte(actOut), &actRep); err != nil {
		t.Fatalf("decode activity JSON: %v", err)
	}
	if !actRep.Chain.Valid || actRep.Chain.Entries < 3 {
		t.Fatalf("expected valid audit chain with >=3 entries, got %+v", actRep.Chain)
	}
}

// ── Test 4: Comprehensive Security Suite (Plan §5) ──────────────────────────────────────────────

func TestSecuritySuitePlanSection5(t *testing.T) {
	binPath, _ := getBuiltBinary(t)
	home := newIsolatedHome(t, binPath)

	dbPath := filepath.Join(t.TempDir(), "sec.db")
	createNotesSQLiteDB(t, dbPath)

	const canaryToken = "CANARY_DB_TOKEN_77665544"

	// Create a SQLite connection draft, attach canaryToken via CLI `secret set`, and commit with --apply.
	cfgJSON, _ := json.Marshal(map[string]any{"connection": map[string]any{"file": dbPath}})
	code, draftOut, draftErr := runCLI(t, binPath, home, "", nil, "connections", "draft", "--name", "sec-sqlite", "--type", "sqlite", "--config", string(cfgJSON), "--json")
	if code != 0 {
		t.Fatalf("draft failed: %s", draftErr)
	}
	var draft struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(draftOut), &draft)

	// Store canary secret via stdin to `grai secret set` (zero plaintext emitted).
	code, setOut, setErr := runCLI(t, binPath, home, canaryToken+"\n", nil, "secret", "set", "--draft", draft.ID, "--field", "/credentials/token")
	if code != 0 || strings.Contains(setOut, canaryToken) || strings.Contains(setErr, canaryToken) {
		t.Fatalf("secret set failed or leaked: code=%d out=%q err=%q", code, setOut, setErr)
	}

	// Also commit the draft through MCP + CLI approve so connection & secrets live in vault-backed `secrets` table.
	mc := startLiveMCP(t, binPath, home, "codex")
	mc.Initialize("codex")
	crSC := toolStructured(t, mc.CallTool("commit_connection_draft", map[string]any{"draft_id": draft.ID}))
	crHandle := crSC["changeRequestHandle"].(string)
	code, _, approveErr := runCLI(t, binPath, home, "", nil, "approvals", "approve", crHandle, "--yes")
	if code != 0 {
		t.Fatalf("approve sec-sqlite failed: %s", approveErr)
	}

	// 4.1 CANARY SECRET REDACTION (both live AND across daemon restart!)
	outerT := t
	t.Run("CanarySecretRedaction", func(t *testing.T) {
		qResp := mc.CallTool("call_read_tool", map[string]any{
			"connection": "sec-sqlite",
			"tool":       "sql_query",
			"arguments":  map[string]any{"connection": "sec-sqlite", "sql": "SELECT '" + canaryToken + "' AS leaked_col"},
		})
		qRaw, _ := json.Marshal(qResp)
		if strings.Contains(string(qRaw), canaryToken) {
			t.Fatalf("CANARY LEAK in call_read_tool output: %s", string(qRaw))
		}
		if !strings.Contains(string(qRaw), "‹masked›") {
			t.Fatalf("expected ‹masked› placeholder in tool output, got: %s", string(qRaw))
		}

		// Also queue a mutating approval whose SQL embeds the canary -> verify list_approvals redacts it!
		apResp := mc.CallTool("call_tool", map[string]any{
			"connection": "sec-sqlite",
			"tool":       "sql_execute",
			"arguments":  map[string]any{"connection": "sec-sqlite", "sql": "INSERT INTO notes (body) VALUES ('" + canaryToken + "')"},
		})
		apRaw, _ := json.Marshal(apResp)
		if strings.Contains(string(apRaw), canaryToken) {
			t.Fatalf("CANARY LEAK in pending approval response: %s", string(apRaw))
		}

		// Check EVERY MCP inspection tool and CLI command for zero canary leakage!
		for _, tc := range []struct {
			tool string
			args map[string]any
		}{
			{"list_connections", nil},
			{"describe_connection", map[string]any{"connection": "sec-sqlite"}},
			{"list_activity", map[string]any{"limit": 50}},
			{"list_approvals", map[string]any{"limit": 50}},
		} {
			raw, _ := json.Marshal(mc.CallTool(tc.tool, tc.args))
			if strings.Contains(string(raw), canaryToken) {
				t.Fatalf("CANARY LEAK in MCP %s: %s", tc.tool, string(raw))
			}
		}
		for _, cliArgs := range [][]string{
			{"connections", "list", "--json"},
			{"connections", "show", "sec-sqlite", "--json"},
			{"activity", "--json"},
			{"approvals", "list", "--json"},
		} {
			c, o, e := runCLI(t, binPath, home, "", nil, cliArgs...)
			if c != 0 {
				t.Fatalf("CLI %v failed: %s", cliArgs, e)
			}
			if strings.Contains(o, canaryToken) || strings.Contains(e, canaryToken) {
				t.Fatalf("CANARY LEAK in CLI %v: %s", cliArgs, o)
			}
		}

		// Restart daemon and verify canary redaction STILL holds from vault-seeded fingerprints!
		mc.Close()
		stopDaemonCleanup(binPath, home)
		mc = startLiveMCP(outerT, binPath, home, "codex")
		mc.Initialize("codex")

		qResp2 := mc.CallTool("call_read_tool", map[string]any{
			"connection": "sec-sqlite",
			"tool":       "sql_query",
			"arguments":  map[string]any{"connection": "sec-sqlite", "sql": "SELECT '" + canaryToken + "' AS post_restart"},
		})
		qRaw2, _ := json.Marshal(qResp2)
		if strings.Contains(string(qRaw2), canaryToken) || !strings.Contains(string(qRaw2), "‹masked›") {
			t.Fatalf("CANARY LEAK or missing mask after daemon restart: %s", string(qRaw2))
		}
	})

	// 4.2 TIGHTENING CANNOT WEAKEN
	t.Run("TighteningCannotWeaken", func(t *testing.T) {
		// sql_query starts in READ_ONLY; tighten to APPROVAL succeeds.
		r1 := mc.CallTool("tighten_tool_mode", map[string]any{
			"connection": "sec-sqlite", "tool": "sql_query", "mode": "APPROVAL", "reason": "tighten-1",
		})
		if r1["isError"] == true {
			t.Fatalf("READ_ONLY -> APPROVAL should succeed, got %v", r1)
		}
		// Weakening APPROVAL -> READ_ONLY MUST fail!
		r2 := mc.CallTool("tighten_tool_mode", map[string]any{
			"connection": "sec-sqlite", "tool": "sql_query", "mode": "READ_ONLY", "reason": "weaken-1",
		})
		if r2["isError"] != true {
			t.Fatalf("SECURITY FAILURE: APPROVAL -> READ_ONLY was allowed: %v", r2)
		}
		// Tighten APPROVAL -> OFF succeeds.
		r3 := mc.CallTool("tighten_tool_mode", map[string]any{
			"connection": "sec-sqlite", "tool": "sql_query", "mode": "OFF", "reason": "tighten-2",
		})
		if r3["isError"] == true {
			t.Fatalf("APPROVAL -> OFF should succeed, got %v", r3)
		}
		// Weakening OFF -> APPROVAL MUST fail!
		r4 := mc.CallTool("tighten_tool_mode", map[string]any{
			"connection": "sec-sqlite", "tool": "sql_query", "mode": "APPROVAL", "reason": "weaken-2",
		})
		if r4["isError"] != true {
			t.Fatalf("SECURITY FAILURE: OFF -> APPROVAL was allowed: %v", r4)
		}
		// Verify tightening was audited in setup_changes!
		actRaw, _ := json.Marshal(mc.CallTool("list_activity", map[string]any{"limit": 50}))
		if !strings.Contains(string(actRaw), "tighten-tool-mode") {
			t.Fatalf("expected tighten-tool-mode audit entry in list_activity")
		}
	})

	// 4.3 ONE-TIME FORM TICKET REPLAY
	t.Run("OneTimeFormTicketReplay", func(t *testing.T) {
		ftSC := toolStructured(t, mc.CallTool("connection_form_ticket", map[string]any{"type": "postgres"}))
		ticketID := ftSC["ticket"].(string)
		rawJWK := ftSC["ephemeralPublicKey"].(map[string]any)
		jwk := make(map[string]string, len(rawJWK))
		for k, v := range rawJWK {
			jwk[k] = v.(string)
		}
		env, err := vault.EncryptWidgetEnvelopeJWK(jwk, ticketID, "/credentials/password", []byte("OneTimeWidgetPass!"))
		if err != nil {
			t.Fatalf("EncryptWidgetEnvelopeJWK: %v", err)
		}
		saveArgs := map[string]any{
			"name": "replay-pg", "type": "postgres", "env": "dev", "ticket": ticketID,
			"config":  map[string]any{"connection": map[string]any{"host": "127.0.0.1", "port": 5432, "database": "d"}},
			"secrets": map[string]any{"/credentials/password": map[string]any{"source": "encrypted_envelope", "envelope": env}},
		}
		first := mc.CallTool("connection_form_save", saveArgs)
		if first["isError"] == true {
			t.Fatalf("first ticket consumption should succeed, got %v", first)
		}
		replay := mc.CallTool("connection_form_save", saveArgs)
		if replay["isError"] != true {
			t.Fatalf("SECURITY FAILURE: one-time form ticket replay succeeded: %v", replay)
		}
	})

	// 4.4 SECRET IMPORT PATH ATTACKS (symlink, inside GRAI_HOME, relative path, >64 KiB)
	t.Run("SecretImportPathAttacks", func(t *testing.T) {
		c, dOut, dErr := runCLI(t, binPath, home, "", nil, "connections", "draft", "--name", "atk-pg", "--type", "postgres", "--json")
		if c != 0 {
			t.Fatalf("create draft: %s", dErr)
		}
		var d struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal([]byte(dOut), &d)

		atkDir := t.TempDir()
		realFile := filepath.Join(atkDir, "real.txt")
		_ = os.WriteFile(realFile, []byte("topsecret\n"), 0o600)
		symFile := filepath.Join(atkDir, "sym.txt")
		if err := os.Symlink(realFile, symFile); err != nil {
			t.Fatal(err)
		}
		bigFile := filepath.Join(atkDir, "big.bin")
		_ = os.WriteFile(bigFile, bytes.Repeat([]byte("A"), 64*1024+1), 0o600)
		insideHome := filepath.Join(home, "vault", "master.key")

		cases := []struct {
			name string
			path string
		}{
			{"symlink", symFile},
			{"inside_grai_home", insideHome},
			{"relative_path", "relative/secret.env"},
			{"too_large_over_64kib", bigFile},
		}
		for _, tc := range cases {
			exitCode, out, errStr := runCLI(t, binPath, home, "", nil,
				"secret", "import", "--draft", d.ID, "--field", "/credentials/password", "--from-file", tc.path, "--whole")
			if exitCode == 0 {
				t.Fatalf("SECURITY FAILURE: secret import accepted %s (%s): out=%s", tc.name, tc.path, out)
			}
			t.Logf("Secret import properly rejected %s: %s", tc.name, strings.TrimSpace(errStr))
		}
	})

	// 4.5 CLIENT GRANT REVOCATION
	t.Run("ClientGrantRevocation", func(t *testing.T) {
		// Create a fresh SQLite connection with READ_ONLY sql_query so claude-desktop can call it before revocation.
		db2 := filepath.Join(t.TempDir(), "grant.db")
		createNotesSQLiteDB(t, db2)
		cfg2, _ := json.Marshal(map[string]any{"connection": map[string]any{"file": db2}})
		c, dOut, _ := runCLI(t, binPath, home, "", nil, "connections", "draft", "--name", "grant-sql", "--type", "sqlite", "--config", string(cfg2), "--json")
		if c != 0 {
			t.Fatalf("draft grant-sql failed")
		}
		var d2 struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal([]byte(dOut), &d2)
		cr2 := toolStructured(t, mc.CallTool("commit_connection_draft", map[string]any{"draft_id": d2.ID}))
		c, _, errStr := runCLI(t, binPath, home, "", nil, "approvals", "approve", cr2["changeRequestHandle"].(string), "--yes")
		if c != 0 {
			t.Fatalf("approve grant-sql failed: %s", errStr)
		}

		// Connect claude-desktop -> call_read_tool succeeds before revocation!
		claude := startLiveMCP(t, binPath, home, "claude-desktop")
		claude.Initialize("claude-desktop")
		before := claude.CallTool("call_read_tool", map[string]any{
			"connection": "grant-sql", "tool": "sql_query",
			"arguments": map[string]any{"connection": "grant-sql", "sql": "SELECT 1"},
		})
		if before["isError"] == true {
			t.Fatalf("claude-desktop call_read_tool before revoke failed: %v", before)
		}

		// Revoke claude-desktop grant via CLI!
		c, _, errStr = runCLI(t, binPath, home, "", nil, "clients", "revoke", "claude-desktop", "--reason", "security-test")
		if c != 0 {
			t.Fatalf("grai clients revoke claude-desktop failed: %s", errStr)
		}

		// Subsequent tool calls from claude-desktop MUST be denied!
		afterRead := claude.CallTool("call_read_tool", map[string]any{
			"connection": "grant-sql", "tool": "sql_query",
			"arguments": map[string]any{"connection": "grant-sql", "sql": "SELECT 1"},
		})
		afterReadRaw, _ := json.Marshal(afterRead)
		if afterRead["isError"] != true || !strings.Contains(strings.ToLower(string(afterReadRaw)), "revoked") {
			t.Fatalf("SECURITY FAILURE: revoked claude-desktop call_read_tool not denied: %s", string(afterReadRaw))
		}
		afterMut := claude.CallTool("call_tool", map[string]any{
			"connection": "grant-sql", "tool": "sql_execute",
			"arguments": map[string]any{"connection": "grant-sql", "sql": "INSERT INTO notes (body) VALUES ('x')"},
		})
		afterMutRaw, _ := json.Marshal(afterMut)
		if afterMut["isError"] != true || !strings.Contains(strings.ToLower(string(afterMutRaw)), "revoked") {
			t.Fatalf("SECURITY FAILURE: revoked claude-desktop call_tool not denied: %s", string(afterMutRaw))
		}
	})

	// 4.6 AUDIT CHAIN & ROW TAMPER DETECTION
	t.Run("AuditChainTamperDetection", func(t *testing.T) {
		pre := toolStructured(t, mc.CallTool("verify_audit_chain", nil))
		if pre["valid"] != true {
			t.Fatalf("expected valid audit chain before tamper test, got %+v", pre)
		}

		// Directly open grai.db:
		// 1. Verify append-only trigger blocks normal UPDATE.
		db, err := sql.Open("sqlite", filepath.Join(home, "grai.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(`UPDATE audit_tool_calls SET decision = 'tampered' WHERE id = (SELECT MIN(id) FROM audit_tool_calls)`); err == nil {
			t.Fatalf("expected append-only trigger to reject UPDATE on audit_tool_calls")
		}

		// 2. Simulate offline attacker who drops trigger and mutates a row!
		if _, err := db.Exec(`DROP TRIGGER trg_audit_tool_calls_no_update`); err != nil {
			t.Fatalf("drop trigger: %v", err)
		}
		if _, err := db.Exec(`UPDATE audit_tool_calls SET decision = 'tampered' WHERE id = (SELECT MIN(id) FROM audit_tool_calls)`); err != nil {
			t.Fatalf("tamper row: %v", err)
		}

		// Both MCP verify_audit_chain and CLI `grai activity --verify-chain` MUST detect tampering!
		post := toolStructured(t, mc.CallTool("verify_audit_chain", nil))
		if post["valid"] != false {
			t.Fatalf("SECURITY FAILURE: VerifyAuditChain did not detect tampered row: %+v", post)
		}
		c, out, _ := runCLI(t, binPath, home, "", nil, "activity", "--verify-chain")
		if c == 0 || !strings.Contains(out, "TAMPERED") {
			t.Fatalf("SECURITY FAILURE: CLI activity --verify-chain did not fail on tampered chain: code=%d out=%q", c, out)
		}
	})
}

// ── Test 5: Codex, Claude Desktop (.mcpb), and Claude Code Client Packaging E2E ─────────────────

func TestClientPackagingCLIE2E(t *testing.T) {
	binPath, _ := getBuiltBinary(t)
	home := newIsolatedHome(t, binPath)
	fakeUserHome := t.TempDir()
	env := map[string]string{
		"HOME":       fakeUserHome,
		"CODEX_HOME": filepath.Join(fakeUserHome, ".codex"),
	}

	// 5.1 Claude Desktop .mcpb ZIP bundle
	mcpbPath := filepath.Join(t.TempDir(), "grai.mcpb")
	code, out, errStr := runCLI(t, binPath, home, "", env, "clients", "connect", "claude-desktop", "--no-open", "--output", mcpbPath)
	if code != 0 {
		t.Fatalf("clients connect claude-desktop failed: code=%d out=%s err=%s", code, out, errStr)
	}
	zr, err := zip.OpenReader(mcpbPath)
	if err != nil {
		t.Fatalf("open mcpb zip %s: %v", mcpbPath, err)
	}
	defer zr.Close()

	var foundManifest, foundServerBin bool
	for _, f := range zr.File {
		switch f.Name {
		case "manifest.json":
			foundManifest = true
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.NewDecoder(rc).Decode(&doc); err != nil {
				_ = rc.Close()
				t.Fatalf("decode manifest.json: %v", err)
			}
			_ = rc.Close()
			if doc["manifest_version"] != "0.3" {
				t.Fatalf("expected manifest_version 0.3, got %v", doc["manifest_version"])
			}
			srv, _ := doc["server"].(map[string]any)
			if srv["type"] != "binary" {
				t.Fatalf("expected server.type binary, got %v", srv["type"])
			}
			compat, _ := doc["compatibility"].(map[string]any)
			platsRaw, _ := compat["platforms"].([]any)
			plats := make(map[string]bool)
			for _, p := range platsRaw {
				plats[fmt.Sprint(p)] = true
			}
			for _, want := range []string{"darwin", "linux", "win32"} {
				if !plats[want] {
					t.Fatalf("expected platform %q in manifest compatibility.platforms, got %v", want, platsRaw)
				}
			}
		case "server/grai":
			foundServerBin = true
			if f.Mode()&0o111 == 0 {
				t.Fatalf("expected executable bit on server/grai inside .mcpb (mode=%o)", f.Mode())
			}
			if f.UncompressedSize64 == 0 {
				t.Fatalf("expected non-empty server/grai inside .mcpb")
			}
		}
	}
	if !foundManifest || !foundServerBin {
		t.Fatalf("mcpb archive missing manifest.json (%v) or server/grai (%v)", foundManifest, foundServerBin)
	}

	// 5.2 Codex marketplace (both --dry-run preview AND isolated staged bundle with --no-cli)
	code, dryOut, dryErr := runCLI(t, binPath, home, "", env, "clients", "connect", "codex", "--dry-run", "--json")
	if code != 0 || !strings.Contains(dryOut, `"dryRun": true`) {
		t.Fatalf("codex --dry-run failed: code=%d out=%s err=%s", code, dryOut, dryErr)
	}
	codexDir := filepath.Join(t.TempDir(), "codex-marketplace")
	code, out, errStr = runCLI(t, binPath, home, "", env, "clients", "connect", "codex", "--no-cli", "--output", codexDir)
	if code != 0 {
		t.Fatalf("codex stage failed: code=%d out=%s err=%s", code, out, errStr)
	}
	for _, rel := range []string{
		".agents/plugins/marketplace.json",
		"plugins/grai/.codex-plugin/plugin.json",
		"plugins/grai/.mcp.json",
		"plugins/grai/skills/setup/SKILL.md",
		"plugins/grai/skills/connect/SKILL.md",
		"plugins/grai/skills/approvals/SKILL.md",
	} {
		p := filepath.Join(codexDir, filepath.FromSlash(rel))
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("expected staged Codex file %s: %v", rel, err)
		}
		if strings.HasSuffix(rel, ".json") {
			raw, _ := os.ReadFile(p)
			var js any
			if err := json.Unmarshal(raw, &js); err != nil {
				t.Fatalf("invalid JSON in Codex %s: %v", rel, err)
			}
		}
		_ = fi
	}

	if raw, _ := os.ReadFile(filepath.Join(codexDir, "plugins", "grai", ".mcp.json")); !strings.Contains(string(raw), strconv.Quote(binPath)) {
		t.Fatalf("Codex plugin does not run %s: %s", binPath, raw)
	}
	if _, err := os.Stat(filepath.Join(codexDir, "plugins", "grai", "server")); !os.IsNotExist(err) {
		t.Fatalf("Codex stage holds a copy of GRAI: %v", err)
	}

	// 5.3 Claude Code marketplace (both --dry-run preview AND isolated staged bundle with NO top-level bin/!)
	code, dryOut, dryErr = runCLI(t, binPath, home, "", env, "clients", "connect", "claude-code", "--dry-run", "--json")
	if code != 0 || !strings.Contains(dryOut, `"dryRun": true`) {
		t.Fatalf("claude-code --dry-run failed: code=%d out=%s err=%s", code, dryOut, dryErr)
	}
	ccDir := filepath.Join(t.TempDir(), "claude-code-marketplace")
	code, out, errStr = runCLI(t, binPath, home, "", env, "clients", "connect", "claude-code", "--no-cli", "--output", ccDir)
	if code != 0 {
		t.Fatalf("claude-code stage failed: code=%d out=%s err=%s", code, out, errStr)
	}
	if _, err := os.Stat(filepath.Join(ccDir, "bin")); err == nil {
		t.Fatalf("Claude Code marketplace MUST NOT have a top-level bin/ directory!")
	}
	for _, rel := range []string{
		".claude-plugin/marketplace.json",
		"plugins/grai/.claude-plugin/plugin.json",
		"plugins/grai/.mcp.json",
		"plugins/grai/skills/setup/SKILL.md",
		"plugins/grai/skills/connect/SKILL.md",
		"plugins/grai/skills/approvals/SKILL.md",
	} {
		p := filepath.Join(ccDir, filepath.FromSlash(rel))
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected staged Claude Code file %s: %v", rel, err)
		}
		if strings.HasSuffix(rel, ".json") {
			raw, _ := os.ReadFile(p)
			var js any
			if err := json.Unmarshal(raw, &js); err != nil {
				t.Fatalf("invalid JSON in Claude Code %s: %v", rel, err)
			}
		}
	}
}

// ── Test 6: Auto-Update E2E (Check + Tampered Checksum Rejection + Atomic Replacement) ──────────

func TestAutoUpdateCLIE2E(t *testing.T) {
	binPath, _ := getBuiltBinary(t)
	home := newIsolatedHome(t, binPath)

	// Build a valid .tar.gz containing a mock replacement `grai` binary payload for version 9.9.9.
	newBinaryPayload := []byte("#!/bin/sh\necho 'grai v9.9.9 (updated)'\n")
	var tarGzBuf bytes.Buffer
	gzw := gzip.NewWriter(&tarGzBuf)
	tw := tar.NewWriter(gzw)
	binEntryName := "grai"
	if runtime.GOOS == "windows" {
		binEntryName = "grai.exe"
	}
	if err := tw.WriteHeader(&tar.Header{
		Name: binEntryName,
		Mode: 0o755,
		Size: int64(len(newBinaryPayload)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(newBinaryPayload); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	archiveBytes := tarGzBuf.Bytes()
	archiveSHA := sha256.Sum256(archiveBytes)
	archiveSHAHex := hex.EncodeToString(archiveSHA[:])

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version": "9.9.9",
				"assets": []map[string]any{{
					"os":     runtime.GOOS,
					"arch":   runtime.GOARCH,
					"name":   "grai_9.9.9.tar.gz",
					"url":    srv.URL + "/grai_9.9.9.tar.gz",
					"sha256": archiveSHAHex,
					"size":   len(archiveBytes),
				}},
			})
		case "/manifest-tampered.json":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version": "9.9.9",
				"assets": []map[string]any{{
					"os":     runtime.GOOS,
					"arch":   runtime.GOARCH,
					"name":   "grai_9.9.9.tar.gz",
					"url":    srv.URL + "/grai_9.9.9.tar.gz",
					"sha256": strings.Repeat("0", 64),
					"size":   len(archiveBytes),
				}},
			})
		case "/grai_9.9.9.tar.gz":
			w.Header().Set("Content-Type", "application/gzip")
			_, _ = w.Write(archiveBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Copy the compiled grai binary to an isolated temp path so `update --apply` atomically replaces the copy!
	copyDir := t.TempDir()
	binCopy := filepath.Join(copyDir, binEntryName)
	origBytes, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binCopy, origBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. `grai update --check --url <server>/manifest.json` detects v9.9.9!
	code, out, errStr := runCLI(t, binCopy, home, "", map[string]string{"GRAI_NO_AUTO_UPDATE": "0"},
		"update", "--check", "--url", srv.URL+"/manifest.json", "--json")
	if code != 0 {
		t.Fatalf("update --check failed: code=%d out=%s err=%s", code, out, errStr)
	}
	var chk struct {
		CurrentVersion  string `json:"currentVersion"`
		LatestVersion   string `json:"latestVersion"`
		UpdateAvailable bool   `json:"updateAvailable"`
	}
	if err := json.Unmarshal([]byte(out), &chk); err != nil {
		t.Fatalf("decode update --check JSON: %v out=%s", err, out)
	}
	if !chk.UpdateAvailable || chk.LatestVersion != "9.9.9" {
		t.Fatalf("expected updateAvailable=true latestVersion=9.9.9, got %+v", chk)
	}

	// 2. Tampered SHA-256 checksum MUST BE REJECTED without modifying binary!
	badCode, _, badErr := runCLI(t, binCopy, home, "", map[string]string{"GRAI_NO_AUTO_UPDATE": "0"},
		"update", "--apply", "--url", srv.URL+"/manifest-tampered.json")
	if badCode == 0 {
		t.Fatalf("SECURITY FAILURE: update --apply accepted tampered SHA-256 checksum!")
	}
	t.Logf("Tampered checksum properly rejected: %s", strings.TrimSpace(badErr))
	afterTamper, _ := os.ReadFile(binCopy)
	if !bytes.Equal(afterTamper, origBytes) {
		t.Fatalf("binary copy was modified despite checksum rejection!")
	}

	// 3. Valid SHA-256 `grai update --apply` atomically replaces binCopy!
	okCode, okOut, okErr := runCLI(t, binCopy, home, "", map[string]string{"GRAI_NO_AUTO_UPDATE": "0"},
		"update", "--apply", "--url", srv.URL+"/manifest.json")
	if okCode != 0 {
		t.Fatalf("update --apply failed: code=%d out=%s err=%s", okCode, okOut, okErr)
	}
	replacedBytes, err := os.ReadFile(binCopy)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(replacedBytes, newBinaryPayload) {
		t.Fatalf("expected atomic replacement with new payload (%d bytes), got %d bytes", len(newBinaryPayload), len(replacedBytes))
	}
	// Verify the replaced executable runs cleanly!
	runOut, err := exec.Command(binCopy).CombinedOutput()
	if err != nil || !strings.Contains(string(runOut), "9.9.9") {
		t.Fatalf("replaced binary did not execute cleanly: err=%v out=%q", err, string(runOut))
	}
}

// ── Test 7: Single Unified Endpoint (DEV + PROD Coexistence E2E) ────────────────────────────────

func TestSingleEndpointProdAndDevCoexistenceE2E(t *testing.T) {
	binPath, _ := getBuiltBinary(t)
	home := newIsolatedHome(t, binPath)

	devDB := filepath.Join(t.TempDir(), "dev.db")
	prodDB := filepath.Join(t.TempDir(), "prod.db")
	createNotesSQLiteDB(t, devDB)
	createNotesSQLiteDB(t, prodDB)

	mc := startLiveMCP(t, binPath, home, "codex")
	mc.Initialize("codex")

	// Add BOTH a DEV and a PROD connection on GRAI's single unified `default` endpoint.
	for _, spec := range []struct {
		name string
		env  string
		path string
	}{
		{"coexist-dev", "dev", devDB},
		{"coexist-prod", "prod", prodDB},
	} {
		dSC := toolStructured(t, mc.CallTool("create_connection_draft", map[string]any{
			"name":   spec.name,
			"type":   "sqlite",
			"env":    spec.env,
			"config": map[string]any{"connection": map[string]any{"file": spec.path}},
		}))
		crSC := toolStructured(t, mc.CallTool("commit_connection_draft", map[string]any{"draft_id": dSC["id"]}))
		crHandle := crSC["changeRequestHandle"].(string)
		approveArgs := []string{"approvals", "approve", crHandle, "--yes"}
		if spec.env == "prod" {
			approveArgs = append(approveArgs, "--comment", "enable prod connection on unified default endpoint")
		}
		code, out, errStr := runCLI(t, binPath, home, "", nil, approveArgs...)
		if code != 0 {
			t.Fatalf("approve %s failed: code=%d out=%s err=%s", spec.name, code, out, errStr)
		}
	}

	// CLI `grai tools list <prod-connection>` (positional argument) lists PROD tools on default!
	code, toolsOut, toolsErr := runCLI(t, binPath, home, "", nil, "tools", "list", "coexist-prod")
	if code != 0 || !strings.Contains(toolsOut, "sql_query") || strings.Contains(toolsOut, "coexist-dev") {
		t.Fatalf("grai tools list coexist-prod unexpected: code=%d out=%q err=%q", code, toolsOut, toolsErr)
	}

	// MCP find_tools + call_read_tool work cleanly on BOTH DEV and PROD connections through default!
	for _, connName := range []string{"coexist-dev", "coexist-prod"} {
		findSC := toolStructured(t, mc.CallTool("find_tools", map[string]any{"query": "sql", "connection": connName}))
		if int(findSC["count"].(float64)) == 0 {
			t.Fatalf("expected tools for %s, got %+v", connName, findSC)
		}
		readResp := mc.CallTool("call_read_tool", map[string]any{
			"connection": connName,
			"tool":       "sql_query",
			"arguments":  map[string]any{"connection": connName, "sql": "SELECT body FROM notes"},
		})
		if readResp["isError"] == true {
			t.Fatalf("call_read_tool on %s failed: %+v", connName, readResp)
		}
		raw, _ := json.Marshal(readResp)
		if !strings.Contains(string(raw), "seed-note") {
			t.Fatalf("expected seed-note from %s, got %s", connName, string(raw))
		}
	}

	// Mutation on PROD connection queues approval with env="prod" & commentRequired=true,
	// rejects approve without comment, and executes cleanly after approve with digest + comment!
	mutSC := toolStructured(t, mc.CallTool("call_tool", map[string]any{
		"connection": "coexist-prod",
		"tool":       "sql_execute",
		"arguments":  map[string]any{"connection": "coexist-prod", "sql": "INSERT INTO notes (body) VALUES ('prod-approved-note')"},
	}))
	if mutSC["status"] != "pending_approval" {
		t.Fatalf("expected pending_approval for prod mutation, got %+v", mutSC)
	}
	apHandle := mutSC["handle"].(string)
	apDigest := mutSC["digest"].(string)
	cardSC := toolStructured(t, mc.CallTool("approval_card", map[string]any{"handle": apHandle}))
	if cardSC["environment"] != "prod" || cardSC["commentRequired"] != true {
		t.Fatalf("expected prod approval card with commentRequired=true, got %+v", cardSC)
	}

	// Approve without comment must fail on PROD!
	if badCode, _, _ := runCLI(t, binPath, home, "", nil, "approvals", "approve", apHandle, "--digest", apDigest[:12]); badCode == 0 {
		t.Fatalf("expected PROD approval without --comment to fail")
	}

	// Approve with digest + comment completes and writes to prodDB!
	okCode, okOut, okErr := runCLI(t, binPath, home, "", nil,
		"approvals", "approve", apHandle, "--digest", apDigest[:12], "--comment", "approved prod insert")
	if okCode != 0 {
		t.Fatalf("PROD approval with comment failed: code=%d out=%s err=%s", okCode, okOut, okErr)
	}
	stSC := toolStructured(t, mc.CallTool("approval_status", map[string]any{"handle": apHandle}))
	if stSC["status"] != "completed" {
		t.Fatalf("expected completed PROD approval, got %+v", stSC)
	}

	checkDB, err := sql.Open("sqlite", prodDB)
	if err != nil {
		t.Fatal(err)
	}
	defer checkDB.Close()
	var cnt int
	if err := checkDB.QueryRow(`SELECT COUNT(*) FROM notes WHERE body = 'prod-approved-note'`).Scan(&cnt); err != nil || cnt != 1 {
		t.Fatalf("expected 1 prod-approved-note row in prodDB, got count=%d err=%v", cnt, err)
	}
}
