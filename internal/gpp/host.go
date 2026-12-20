package gpp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// MinJavaMajor is the minimum JVM major version required to run plugin-host.jar.
	MinJavaMajor = 25

	// DefaultIdleTimeout is the default inactivity period before a HostManager stops an idle JVM host.
	DefaultIdleTimeout = 5 * time.Minute
)

// SandboxProfileMode chooses between strict third-party plugin confinement and
// trusted first-party connector module confinement. BOTH ALWAYS deny <graiHome>/vault.
type SandboxProfileMode string

const (
	SandboxStandard          SandboxProfileMode = "standard"
	SandboxTrustedFirstParty SandboxProfileMode = "trusted-first-party"
)

// HostSpec identifies one verified Go worker or a module loaded by the JVM host.
type HostSpec struct {
	Native         bool
	Prepare        func(context.Context, *HostSpec) error `json:"-"`
	ID             string
	Version        string
	JarPath        string
	SHA256         string // hex SHA-256; verified before launch when non-empty
	DataDir        string // defaults to <graiHome>/plugin-data/<ID>
	MaxHeapMB      int    // clamped to [64, 1024], default 256
	MaxMetaspaceMB int    // clamped to [64, 512], default 128
	MaxInFlight    int    // default 16
	SandboxMode    SandboxProfileMode
	ReadOnlyPaths  []string
	ReadWritePaths []string
	ExpectedHashes map[string]string            // optional tool -> definitionHash check
	TypeToolHashes map[string]map[string]string // optional type -> tool -> published definition hash
}

func (s HostSpec) Generation() string {
	if s.Version == "" {
		return s.ID
	}
	return s.ID + "@" + s.Version
}

// HostManagerConfig configures JVM runtime discovery and host process spawning.
type HostManagerConfig struct {
	GraiHome       string        // e.g. ~/.grai
	JavaPath       string        // optional explicit path to java executable
	PluginHostJar  string        // path to plugin-host.jar
	CoreVersion    string        // reported in host/hello (e.g. "0.1.0")
	LogLevel       string        // default "info"
	IdleTimeout    time.Duration // default 5m; <= 0 disables automatic idle shutdown
	CorePorts      func() []int  // dynamic list of GRAI core TCP listener ports to deny
	DisableSandbox bool          // for tests or platforms without sandbox-exec
	OnHostLog      func(specID string, lp LogParams)
	OnStderrLine   func(specID, line string)
	OnToolsChanged func(specID string)
}

var nextHostInstance atomic.Int64

// HostProcess wraps one live JVM plugin-host subprocess speaking GPP/1.
type HostProcess struct {
	Instance  int64
	Spec      HostSpec
	Hello     HelloResult
	Loaded    LoadedResult
	StartedAt time.Time
	Sandbox   string
	cmd       *exec.Cmd
	peer      *JsonRpcPeer

	mu         sync.Mutex
	active     int
	lastUsedAt time.Time
	stopped    bool
}

// Peer returns the underlying JsonRpcPeer.
func (h *HostProcess) Peer() *JsonRpcPeer { return h.peer }

// Alive reports whether the host process and its peer are still running.
func (h *HostProcess) Alive() bool {
	select {
	case <-h.peer.Closed():
		return false
	default:
		h.mu.Lock()
		defer h.mu.Unlock()
		return !h.stopped
	}
}

func (h *HostProcess) acquire() {
	h.mu.Lock()
	h.active++
	h.lastUsedAt = time.Now()
	h.mu.Unlock()
}

func (h *HostProcess) release() {
	h.mu.Lock()
	if h.active > 0 {
		h.active--
	}
	h.lastUsedAt = time.Now()
	h.mu.Unlock()
}

// Stop sends host/shutdown gracefully and kills the subprocess if it does not exit before ctx ends.
func (h *HostProcess) Stop(ctx context.Context) error {
	h.mu.Lock()
	if h.stopped {
		h.mu.Unlock()
		return nil
	}
	h.stopped = true
	h.mu.Unlock()

	shutCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	_, _ = h.peer.Call(shutCtx, MethodHostShutdown, nil)
	cancel()
	h.peer.Close()

	if h.cmd == nil || h.cmd.Process == nil {
		return nil
	}
	done := make(chan error, 1)
	go func() { done <- h.cmd.Wait() }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		_ = h.cmd.Process.Kill()
		<-done
		return ctx.Err()
	case <-time.After(3 * time.Second):
		_ = h.cmd.Process.Kill()
		<-done
		return nil
	}
}

// ── Typed GPP/1 RPC Wrappers ────────────────────────────────────────────────────────────────────

func (h *HostProcess) callJSON(ctx context.Context, method string, params any, out any) error {
	h.acquire()
	defer h.release()
	raw, err := h.peer.Call(ctx, method, params)
	if err != nil {
		return err
	}
	if out == nil || len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	return json.Unmarshal(raw, out)
}

func (h *HostProcess) Ping(ctx context.Context) error {
	return h.callJSON(ctx, MethodHostPing, nil, nil)
}

func (h *HostProcess) Tools(ctx context.Context, p ToolsParams) (ToolsResult, error) {
	var out ToolsResult
	err := h.callJSON(ctx, MethodConnectorTools, p, &out)
	return out, err
}

func (h *HostProcess) Test(ctx context.Context, p TestParams) (TestResult, error) {
	var out TestResult
	err := h.callJSON(ctx, MethodConnectorTest, p, &out)
	return out, err
}

func (h *HostProcess) DiscoverDatabases(ctx context.Context, p TestParams) (TestResult, error) {
	var out TestResult
	err := h.callJSON(ctx, MethodConnectorDiscoverDatabases, p, &out)
	return out, err
}

func (h *HostProcess) Suggest(ctx context.Context, p SuggestParams) (Suggestions, error) {
	var out Suggestions
	err := h.callJSON(ctx, MethodConnectorSuggest, p, &out)
	return out, err
}

func (h *HostProcess) Classify(ctx context.Context, p ClassifyParams) (Classification, error) {
	var out Classification
	err := h.callJSON(ctx, MethodConnectorClassify, p, &out)
	return out, err
}

func (h *HostProcess) DescribeAction(ctx context.Context, p DescribeActionParams) (ActionPreview, error) {
	var out ActionPreview
	err := h.callJSON(ctx, MethodConnectorDescribeAction, p, &out)
	return out, err
}

func (h *HostProcess) Prepare(ctx context.Context, p PrepareParams) (PreparedAction, error) {
	var out PreparedAction
	err := h.callJSON(ctx, MethodConnectorPrepare, p, &out)
	return out, err
}

func (h *HostProcess) Execute(ctx context.Context, p ExecuteParams) (ToolResult, error) {
	var out ToolResult
	err := h.callJSON(ctx, MethodConnectorExecute, p, &out)
	return out, err
}

func (h *HostProcess) DescribeConnection(ctx context.Context, p DescribeConnectionParams) (DescribeConnectionResult, error) {
	var out DescribeConnectionResult
	err := h.callJSON(ctx, MethodConnectorDescribe, p, &out)
	return out, err
}

func (h *HostProcess) SupportsTool(ctx context.Context, p SupportsToolParams) (SupportsToolResult, error) {
	var out SupportsToolResult
	err := h.callJSON(ctx, MethodConnectorSupportsTool, p, &out)
	return out, err
}

func (h *HostProcess) TemplateCompile(ctx context.Context, p TemplateParams) (CompileResult, error) {
	var out CompileResult
	err := h.callJSON(ctx, MethodTemplateCompile, p, &out)
	return out, err
}

func (h *HostProcess) TemplatePreview(ctx context.Context, p TemplateParams) (ActionPreview, error) {
	var out ActionPreview
	err := h.callJSON(ctx, MethodTemplatePreview, p, &out)
	return out, err
}

// Optional extension methods.
func (h *HostProcess) Health(ctx context.Context, p TestParams) (HealthResult, error) {
	var out HealthResult
	err := h.callJSON(ctx, MethodConnectorHealth, p, &out)
	return out, err
}

func (h *HostProcess) DiscoverProjects(ctx context.Context, p TestParams) (TestResult, error) {
	var out TestResult
	err := h.callJSON(ctx, MethodConnectorDiscoverProjects, p, &out)
	return out, err
}

func (h *HostProcess) BrowseFiles(ctx context.Context, p BrowseFilesParams) (TestResult, error) {
	var out TestResult
	err := h.callJSON(ctx, MethodConnectorBrowseFiles, p, &out)
	return out, err
}

func (h *HostProcess) Resources(ctx context.Context, p TestParams) (json.RawMessage, error) {
	var out json.RawMessage
	err := h.callJSON(ctx, MethodConnectorResources, p, &out)
	return out, err
}

func (h *HostProcess) ReadResource(ctx context.Context, p ReadResourceParams) (json.RawMessage, error) {
	var out json.RawMessage
	err := h.callJSON(ctx, MethodConnectorReadResource, p, &out)
	return out, err
}

func (h *HostProcess) InvalidateConnection(connectionID string) error {
	return h.peer.Notify(MethodConnectionInvalidate, InvalidateParams{ConnectionID: connectionID})
}

// ── Java 25+ Runtime Locator ────────────────────────────────────────────────────────────────────

// LocateJava searches for a Java 25+ executable in priority order:
//  1. explicitPath (if non-empty)
//  2. <graiHome>/runtime (e.g. ~/.grai/runtime)
//  3. /usr/libexec/java_home -v 25 (macOS)
//  4. ~/.gaterook/runtimes/java
//  5. JAVA_HOME
//  6. PATH
func LocateJava(explicitPath, graiHome string) (string, int, error) {
	userHome, _ := os.UserHomeDir()
	var candidates []string

	javaBin := "java"
	if runtime.GOOS == "windows" {
		javaBin = "java.exe"
	}

	addHome := func(dir string) {
		if dir == "" {
			return
		}
		candidates = append(candidates,
			filepath.Join(dir, "bin", javaBin),
			filepath.Join(dir, "Contents", "Home", "bin", javaBin),
		)
	}

	if explicitPath != "" {
		if fi, err := os.Stat(explicitPath); err == nil && fi.IsDir() {
			addHome(explicitPath)
		} else {
			candidates = append(candidates, explicitPath)
		}
	}
	if graiHome != "" {
		addHome(filepath.Join(graiHome, "runtime"))
		addHome(filepath.Join(graiHome, "runtime", "jre"))
	}
	if runtime.GOOS == "darwin" {
		if out, err := exec.Command("/usr/libexec/java_home", "-v", "25+").Output(); err == nil {
			addHome(strings.TrimSpace(string(out)))
		}
		if out, err := exec.Command("/usr/libexec/java_home", "-v", "25").Output(); err == nil {
			addHome(strings.TrimSpace(string(out)))
		}
	}
	if userHome != "" {
		gaterookJava := filepath.Join(userHome, ".gaterook", "runtimes", "java")
		addHome(gaterookJava)
		if entries, err := os.ReadDir(gaterookJava); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					addHome(filepath.Join(gaterookJava, e.Name()))
				}
			}
		}
	}
	if jh := os.Getenv("JAVA_HOME"); jh != "" {
		addHome(jh)
	}
	if p, err := exec.LookPath("java"); err == nil {
		candidates = append(candidates, p)
	}

	seen := make(map[string]struct{})
	var lastErr error
	for _, cand := range candidates {
		if cand == "" {
			continue
		}
		abs, err := filepath.Abs(cand)
		if err != nil {
			continue
		}
		if _, ok := seen[abs]; ok {
			continue
		}
		seen[abs] = struct{}{}
		fi, err := os.Stat(abs)
		if err != nil || fi.IsDir() {
			continue
		}
		if runtime.GOOS != "windows" && fi.Mode()&0o111 == 0 {
			continue
		}
		if runtime.GOOS == "darwin" {
			if stub, err := os.Stat("/usr/bin/java"); err == nil && os.SameFile(fi, stub) {
				continue
			}
		}
		major, err := probeJavaMajor(abs)
		if err != nil {
			lastErr = err
			continue
		}
		if major >= MinJavaMajor {
			return abs, major, nil
		}
		lastErr = fmt.Errorf("%s is Java %d (need Java %d+)", abs, major, MinJavaMajor)
	}
	if lastErr != nil {
		return "", 0, fmt.Errorf("gpp: no Java %d+ runtime found (%v)", MinJavaMajor, lastErr)
	}
	return "", 0, fmt.Errorf("gpp: no Java %d+ runtime found", MinJavaMajor)
}

var javaVersionRe = regexp.MustCompile(`version "(\d+)(?:\.(\d+))?`)

func probeJavaMajor(javaExe string) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, javaExe, "-version").CombinedOutput()
	if err != nil {
		return 0, err
	}
	m := javaVersionRe.FindSubmatch(out)
	if m == nil {
		return 0, fmt.Errorf("unrecognized java -version output: %s", strings.TrimSpace(string(out)))
	}
	major, err := strconv.Atoi(string(m[1]))
	if err != nil {
		return 0, err
	}
	if major == 1 && len(m) > 2 && len(m[2]) > 0 {
		return strconv.Atoi(string(m[2]))
	}
	return major, nil
}

// ── macOS sandbox-exec SBPL Profiles ────────────────────────────────────────────────────────────

var macStandardDeniedRel = []string{
	".gaterook", ".mcp-gateway", "Library/Application Support/GateRook", ".config/GateRook",
	".ssh", ".aws", ".config/gcloud", ".kube", "Library/Keychains", ".docker", ".netrc",
	".gnupg", ".config/gh", ".config/op", ".vault-token", ".pgpass", ".my.cnf", ".mylogin.cnf",
	".azure", ".oci", ".password-store", ".npmrc", ".pypirc", ".git-credentials",
	".config/git/credentials", ".cargo/credentials", ".cargo/credentials.toml", ".gem/credentials",
	".m2/settings.xml", ".m2/settings-security.xml", ".gradle/gradle.properties",
	".terraform.d/credentials.tfrc.json", ".cloudflared", ".config/ngrok", ".ngrok2",
	"Library/Application Support/ngrok", ".codex", ".cursor", ".gemini", ".claude", ".claude.json",
	".config/github-copilot", "Library/Application Support/Claude", ".config/Claude",
	"Library/Application Support/Cursor", ".config/Cursor", "Library/Application Support/Antigravity",
	".config/Antigravity", "Library/Application Support/Code", ".config/Code",
}

// BuildMacSandboxProfile builds a macOS sandbox-exec SBPL profile.
// Both standard and trusted-first-party profiles ALWAYS deny <graiHome>/vault,
// writes outside dataDir+/dev, pasteboard, Launch Services, Apple events,
// preference writes, signals to outside processes, and GRAI core TCP ports.
func BuildMacSandboxProfile(graiHome, userHome, dataDir string, spec HostSpec, corePorts []int) string {
	var b strings.Builder
	b.WriteString("(version 1)\n(allow default)\n")
	b.WriteString("(deny file-write* (subpath \"/\"))\n")
	b.WriteString("(allow file-write* (subpath \"/dev\"))\n")

	// Denied paths: ALWAYS deny <graiHome>/vault (even in trusted-first-party mode!).
	var denied []string
	vaultDir := filepath.Join(graiHome, "vault")
	if spec.SandboxMode == SandboxTrustedFirstParty {
		denied = append(denied, vaultDir)
		// Also deny GRAI database and client configs while letting first-party
		// connectors read explicit cloud/kube/ssh configs if needed.
		denied = append(denied, filepath.Join(graiHome, "grai.db"))
		if userHome != "" {
			for _, rel := range []string{
				"Library/Keychains", ".gnupg", ".password-store",
				".codex", ".cursor", ".claude", ".claude.json",
				"Library/Application Support/Claude", "Library/Application Support/Cursor",
			} {
				denied = append(denied, filepath.Join(userHome, rel))
			}
		}
	} else {
		denied = append(denied, graiHome, vaultDir, filepath.Join(graiHome, "mcp"))
		if userHome != "" {
			for _, rel := range macStandardDeniedRel {
				denied = append(denied, filepath.Join(userHome, rel))
			}
		}
	}

	b.WriteString("(deny file-read* file-write*\n")
	for _, p := range denied {
		for _, form := range pathForms(p) {
			b.WriteString("  (subpath ")
			b.WriteString(sbplQuote(form))
			b.WriteString(")\n")
		}
	}
	b.WriteString(")\n")

	// Allow plugin's own dataDir (rw) and jar parent + explicit readOnlyPaths (ro),
	// EXCEPT never allow reading or writing vaultDir.
	for _, form := range pathForms(dataDir) {
		b.WriteString("(allow file-read* file-write* (subpath ")
		b.WriteString(sbplQuote(form))
		b.WriteString("))\n")
	}
	if spec.JarPath != "" {
		for _, form := range pathForms(filepath.Dir(spec.JarPath)) {
			b.WriteString("(allow file-read* (subpath ")
			b.WriteString(sbplQuote(form))
			b.WriteString("))\n")
		}
	}
	for _, ro := range spec.ReadOnlyPaths {
		for _, form := range pathForms(ro) {
			b.WriteString("(allow file-read* (subpath ")
			b.WriteString(sbplQuote(form))
			b.WriteString("))\n")
		}
	}
	for _, rw := range spec.ReadWritePaths {
		for _, form := range pathForms(rw) {
			b.WriteString("(allow file-read* file-write* (subpath ")
			b.WriteString(sbplQuote(form))
			b.WriteString("))\n")
		}
	}

	// Re-assert vault and core SQLite DB denial AFTER all allows so later-wins SBPL rules ALWAYS keep GRAI internals closed!
	b.WriteString("(deny file-read* file-write*\n")
	for _, protected := range []string{
		vaultDir,
		filepath.Join(graiHome, "grai.db"),
		filepath.Join(graiHome, "grai.db-wal"),
		filepath.Join(graiHome, "grai.db-shm"),
		filepath.Join(graiHome, "grai.db-journal"),
	} {
		for _, form := range pathForms(protected) {
			b.WriteString("  (subpath ")
			b.WriteString(sbplQuote(form))
			b.WriteString(")\n")
		}
	}
	b.WriteString(")\n")

	// Deny side-channel escapes.
	b.WriteString("(deny lsopen appleevent-send user-preference-write)\n")
	b.WriteString("(deny mach-lookup (global-name \"com.apple.pasteboard.1\"))\n")
	b.WriteString("(deny signal)\n(allow signal (target same-sandbox))\n")
	b.WriteString("(deny network-outbound (remote unix-socket))\n")
	b.WriteString("(allow network-outbound (remote unix-socket (path-literal \"/private/var/run/mDNSResponder\"))")
	for _, form := range pathForms(dataDir) {
		b.WriteString(" (remote unix-socket (subpath ")
		b.WriteString(sbplQuote(form))
		b.WriteString("))")
	}
	b.WriteString(")\n")

	// Deny core TCP ports.
	ports := normalizePorts(corePorts)
	if len(ports) > 0 {
		b.WriteString("(deny network-outbound")
		for _, port := range ports {
			b.WriteString(fmt.Sprintf(" (remote ip \"*:%d\")", port))
		}
		b.WriteString(")\n(deny network-bind")
		for _, port := range ports {
			b.WriteString(fmt.Sprintf(" (local ip \"*:%d\")", port))
		}
		b.WriteString(")\n")
	}

	return b.String()
}

func pathForms(p string) []string {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	out := []string{abs}
	if real, err := filepath.EvalSymlinks(abs); err == nil && real != abs {
		out = append(out, real)
	} else if err != nil {
		// Resolve deepest existing ancestor (e.g. /var -> /private/var on macOS).
		cur := abs
		var missing []string
		for cur != "/" && cur != "." {
			if real, rerr := filepath.EvalSymlinks(cur); rerr == nil {
				for i := len(missing) - 1; i >= 0; i-- {
					real = filepath.Join(real, missing[i])
				}
				if real != abs {
					out = append(out, real)
				}
				break
			}
			missing = append(missing, filepath.Base(cur))
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}
	return out
}

func sbplQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func normalizePorts(ports []int) []int {
	seen := make(map[int]struct{})
	var out []int
	for _, p := range ports {
		if p > 0 && p <= 65535 {
			if _, ok := seen[p]; !ok {
				seen[p] = struct{}{}
				out = append(out, p)
			}
		}
	}
	sort.Ints(out)
	return out
}

// ── HostManager ─────────────────────────────────────────────────────────────────────────────────

// HostManager lazily launches, caches, and idle-reaps JVM plugin-host subprocesses.
type HostManager struct {
	cfg      HostManagerConfig
	registry *SecretCallbackRegistry

	mu       sync.Mutex
	hosts    map[string]*HostProcess
	starting map[string]chan struct{}
	stopCh   chan struct{}
	stopped  bool
}

// NewHostManager creates a HostManager with an optional idle shutdown reaper.
func NewHostManager(cfg HostManagerConfig, registry *SecretCallbackRegistry) *HostManager {
	if cfg.LogLevel == "" {
		cfg.LogLevel = "info"
	}
	if cfg.CoreVersion == "" {
		cfg.CoreVersion = "0.1.0"
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	if registry == nil {
		registry = NewSecretCallbackRegistry()
	}
	m := &HostManager{
		cfg:      cfg,
		registry: registry,
		hosts:    make(map[string]*HostProcess),
		starting: make(map[string]chan struct{}),
		stopCh:   make(chan struct{}),
	}
	if cfg.IdleTimeout > 0 {
		go m.reapLoop()
	}
	return m
}

// Registry returns the SecretCallbackRegistry shared by all managed hosts.
func (m *HostManager) Registry() *SecretCallbackRegistry { return m.registry }

// RunningHostIDs returns the IDs of currently alive JVM host subprocesses.
func (m *HostManager) RunningHostIDs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var ids []string
	for id, h := range m.hosts {
		if h.Alive() {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

// InvalidateConnection sends connection/invalidate notifications to all currently alive
// JVM hosts without starting any idle host.
func (m *HostManager) InvalidateConnection(connectionID string) {
	if m == nil || strings.TrimSpace(connectionID) == "" {
		return
	}
	m.mu.Lock()
	alive := make([]*HostProcess, 0, len(m.hosts))
	for _, h := range m.hosts {
		if h.Alive() {
			alive = append(alive, h)
		}
	}
	m.mu.Unlock()
	for _, h := range alive {
		_ = h.InvalidateConnection(connectionID)
	}
}

// GetOrStart returns a running HostProcess for spec, lazily launching it if needed.
// Concurrent callers targeting the same module spec.ID share one startup instead of racing.
func (m *HostManager) GetOrStart(ctx context.Context, spec HostSpec) (*HostProcess, error) {
	for {
		m.mu.Lock()
		if m.stopped {
			m.mu.Unlock()
			return nil, errors.New("gpp: host manager stopped")
		}
		if existing, ok := m.hosts[spec.ID]; ok && existing.Alive() && existing.Spec.Generation() == spec.Generation() && coversPaths(existing.Spec.ReadWritePaths, spec.ReadWritePaths) {
			existing.mu.Lock()
			existing.lastUsedAt = time.Now()
			existing.mu.Unlock()
			m.mu.Unlock()
			return existing, nil
		}
		if waitCh, busy := m.starting[spec.ID]; busy {
			m.mu.Unlock()
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if existing, ok := m.hosts[spec.ID]; ok && len(existing.Spec.ReadWritePaths) > 0 {
			spec.ReadWritePaths = unionPaths(existing.Spec.ReadWritePaths, spec.ReadWritePaths)
		}
		waitCh := make(chan struct{})
		m.starting[spec.ID] = waitCh
		m.mu.Unlock()

		host, err := m.startHost(ctx, spec)

		m.mu.Lock()
		delete(m.starting, spec.ID)
		close(waitCh)
		if err != nil {
			m.mu.Unlock()
			return nil, err
		}
		if m.stopped {
			m.mu.Unlock()
			_ = host.Stop(context.Background())
			return nil, errors.New("gpp: host manager stopped")
		}
		if prev, ok := m.hosts[spec.ID]; ok && prev != host {
			go func(old *HostProcess) { _ = old.Stop(context.Background()) }(prev)
		}
		m.hosts[spec.ID] = host
		m.mu.Unlock()
		return host, nil
	}
}

// ShutdownAll gracefully shuts down all running plugin hosts and stops the idle reaper.
func (m *HostManager) ShutdownAll(ctx context.Context) {
	m.mu.Lock()
	if !m.stopped {
		m.stopped = true
		close(m.stopCh)
	}
	all := make([]*HostProcess, 0, len(m.hosts))
	for k, h := range m.hosts {
		all = append(all, h)
		delete(m.hosts, k)
	}
	m.mu.Unlock()

	var wg sync.WaitGroup
	for _, h := range all {
		wg.Add(1)
		go func(hp *HostProcess) {
			defer wg.Done()
			_ = hp.Stop(ctx)
		}(h)
	}
	wg.Wait()
}

func (m *HostManager) reapLoop() {
	interval := m.cfg.IdleTimeout / 4
	if interval < time.Second {
		interval = time.Second
	}
	if interval > 30*time.Second {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.reapIdle(time.Now())
		}
	}
}

func (m *HostManager) reapIdle(now time.Time) {
	m.mu.Lock()
	var idle []*HostProcess
	for id, h := range m.hosts {
		if !h.Alive() {
			delete(m.hosts, id)
			continue
		}
		h.mu.Lock()
		isIdle := h.active == 0 && now.Sub(h.lastUsedAt) >= m.cfg.IdleTimeout
		h.mu.Unlock()
		if isIdle {
			idle = append(idle, h)
			delete(m.hosts, id)
		}
	}
	m.mu.Unlock()
	for _, h := range idle {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = h.Stop(ctx)
		cancel()
	}
}

func (m *HostManager) startHost(ctx context.Context, spec HostSpec) (*HostProcess, error) {
	if spec.ID == "" || spec.JarPath == "" {
		return nil, errors.New("gpp: HostSpec requires ID and JarPath")
	}
	if spec.Prepare != nil {
		if err := spec.Prepare(ctx, &spec); err != nil {
			return nil, fmt.Errorf("prepare %s: %w", spec.ID, err)
		}
		spec.Prepare = nil
	}
	if !spec.Native {
		if m.cfg.PluginHostJar == "" {
			return nil, errors.New("gpp: PluginHostJar is not configured")
		}
		if _, err := os.Stat(m.cfg.PluginHostJar); err != nil {
			return nil, fmt.Errorf("gpp: plugin-host.jar missing: %w", err)
		}
	}
	// Verify the payload once more at launch, regardless of where it came from.
	actualSHA, err := sha256File(spec.JarPath)
	if err != nil {
		return nil, fmt.Errorf("gpp: read plugin jar %s: %w", spec.JarPath, err)
	}
	if spec.SHA256 != "" && !strings.EqualFold(actualSHA, spec.SHA256) {
		return nil, fmt.Errorf("gpp: plugin jar sha256 mismatch: got %s, want %s", actualSHA, spec.SHA256)
	}
	if spec.SHA256 == "" {
		spec.SHA256 = actualSHA
	}

	executable := spec.JarPath
	if !spec.Native {
		executable, _, err = LocateJava(m.cfg.JavaPath, m.cfg.GraiHome)
		if err != nil {
			return nil, err
		}
	}

	dataDir := spec.DataDir
	if dataDir == "" {
		dataDir = filepath.Join(m.cfg.GraiHome, "plugin-data", spec.ID)
	}
	tmpDir := filepath.Join(dataDir, "tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return nil, fmt.Errorf("gpp: create plugin data dir: %w", err)
	}

	heap := clampInt(spec.MaxHeapMB, 64, 1024, 256)
	meta := clampInt(spec.MaxMetaspaceMB, 64, 512, 128)
	maxInFlight := spec.MaxInFlight
	if maxInFlight <= 0 {
		maxInFlight = 16
	}

	jvmArgs := []string{
		"-Xlog:disable",
		"-Xlog:all=warning:stderr",
		"-XX:+UseSerialGC",
		"-XX:TieredStopAtLevel=1",
		"-Xms8m",
		fmt.Sprintf("-Xmx%dm", heap),
		"-Xss512k",
		"-XX:ReservedCodeCacheSize=32m",
		fmt.Sprintf("-XX:MaxMetaspaceSize=%dm", meta),
		"-XX:-UsePerfData",
		"-XX:+DisableAttachMechanism",
		"-XX:+ExitOnOutOfMemoryError",
		"-XX:ErrorFile=" + filepath.Join(dataDir, "hs_err_%p.log"),
		"--enable-native-access=ALL-UNNAMED",
		"-Dfile.encoding=UTF-8",
		"-Dstdout.encoding=UTF-8",
		"-Djava.io.tmpdir=" + tmpDir,
		"-cp", m.cfg.PluginHostJar,
		"com.gaterook.pluginhost.Main",
		"--protocol", strconv.Itoa(ProtocolVersion),
	}

	if spec.Native {
		jvmArgs = nil
	}
	sandboxKind := ""
	var cmdName string
	var cmdArgs []string
	if !m.cfg.DisableSandbox && runtime.GOOS == "darwin" {
		if fi, err := os.Stat("/usr/bin/sandbox-exec"); err == nil && !fi.IsDir() {
			sandboxKind = "sandbox-exec"
			userHome, _ := os.UserHomeDir()
			var ports []int
			if m.cfg.CorePorts != nil {
				ports = m.cfg.CorePorts()
			}
			profile := BuildMacSandboxProfile(m.cfg.GraiHome, userHome, dataDir, spec, ports)
			cmdName = "/usr/bin/sandbox-exec"
			cmdArgs = append([]string{"-p", profile, executable}, jvmArgs...)
		}
	}
	if cmdName == "" {
		cmdName = executable
		cmdArgs = jvmArgs
	}

	cmd := exec.Command(cmdName, cmdArgs...)
	cmd.Dir = dataDir
	// Minimal cleared environment (preserving required Windows system vars so JVM/Winsock work).
	cmd.Env = minimalHostEnv(tmpDir, sandboxKind)
	if spec.Native && spec.ID == "go-duckdb" {
		if home, err := os.UserHomeDir(); err == nil && filepath.IsAbs(home) {
			key := "HOME"
			if runtime.GOOS == "windows" {
				key = "USERPROFILE"
			}
			cmd.Env = append(cmd.Env, key+"="+home)
		}
	}
	google := spec.ID == "go-gcp" || spec.ID == "go-logs"
	aws := spec.ID == "go-aws" || spec.ID == "go-aws-data" || spec.ID == "go-warehouses"
	if spec.Native && (google || aws || spec.ID == "go-kubernetes" || spec.ID == "go-azure" || spec.ID == "go-cassandra" || spec.ID == "go-ssh" || spec.ID == "go-search") {
		if home, err := os.UserHomeDir(); err == nil && filepath.IsAbs(home) {
			cmd.Env = append(cmd.Env, "GRAI_WORKER_USER_HOME="+home)
		}
	}
	if spec.Native && (google || spec.ID == "go-firebase-rtdb") {
		// Pass only the ADC filename to verified Google workers. Do not
		// forward the parent environment or any credential contents.
		name := os.Getenv("GOOGLE_APPLICATION_CREDENTIALS")
		if name == "" {
			if runtime.GOOS == "windows" && os.Getenv("APPDATA") != "" {
				name = filepath.Join(os.Getenv("APPDATA"), "gcloud", "application_default_credentials.json")
			} else if home, err := os.UserHomeDir(); err == nil {
				name = filepath.Join(home, ".config", "gcloud", "application_default_credentials.json")
			}
		}
		if filepath.IsAbs(name) {
			cmd.Env = append(cmd.Env, "GOOGLE_APPLICATION_CREDENTIALS="+name)
		}
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, err
	}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("gpp: spawn host process: %w", err)
	}

	instance := nextHostInstance.Add(1)
	go pumpStderr(spec.ID, stderr, m.cfg.OnStderrLine)

	handler := m.registry.HandlerForHost(instance,
		func(lp LogParams) {
			if m.cfg.OnHostLog != nil {
				m.cfg.OnHostLog(spec.ID, lp)
			}
		},
		func() {
			if m.cfg.OnToolsChanged != nil {
				m.cfg.OnToolsChanged(spec.ID)
			}
		},
	)

	peer := NewPeer(stdout, stdin, handler, PeerOptions{
		HostIDs:       false,
		MaxFrameBytes: MaxFrameBytes,
		MaxIncoming:   64,
		WriteTimeout:  10 * time.Second,
		OnStrayLine: func(line string) {
			if m.cfg.OnStderrLine != nil {
				m.cfg.OnStderrLine(spec.ID, "[stray stdout] "+line)
			}
		},
	}).Start()

	hp := &HostProcess{
		Instance:   instance,
		Spec:       spec,
		StartedAt:  time.Now(),
		Sandbox:    sandboxKind,
		cmd:        cmd,
		peer:       peer,
		lastUsedAt: time.Now(),
	}

	// Step 1: host/hello
	helloCtx, cancelHello := context.WithTimeout(ctx, 30*time.Second)
	defer cancelHello()
	var helloRes HelloResult
	err = hp.callJSON(helloCtx, MethodHostHello, HelloParams{
		Protocol: ProtocolVersion,
		Core: HelloCore{
			Version:      m.cfg.CoreVersion,
			ConnectorAPI: ConnectorAPIVersion,
			Native:       true,
		},
		Limits: HelloLimits{
			MaxFrameBytes: MaxFrameBytes,
			MaxInFlight:   maxInFlight,
		},
		LogLevel: m.cfg.LogLevel,
	}, &helloRes)
	if err != nil {
		_ = hp.Stop(context.Background())
		return nil, fmt.Errorf("gpp: host/hello failed: %w", err)
	}
	if helloRes.Protocol != ProtocolVersion {
		_ = hp.Stop(context.Background())
		return nil, fmt.Errorf("gpp: plugin runtime mismatch: protocol %d != %d", helloRes.Protocol, ProtocolVersion)
	}
	major, err := ParseMajorSemver(helloRes.Host.ConnectorAPI)
	if err != nil || major != ConnectorAPIMajor {
		_ = hp.Stop(context.Background())
		return nil, fmt.Errorf("gpp: plugin runtime mismatch: connectorApi %q (need major %d)", helloRes.Host.ConnectorAPI, ConnectorAPIMajor)
	}
	hp.Hello = helloRes

	// Step 2: plugin/load
	loadCtx, cancelLoad := context.WithTimeout(ctx, 30*time.Second)
	defer cancelLoad()
	var loaded LoadedResult
	roPaths := append([]string(nil), spec.ReadOnlyPaths...)
	err = hp.callJSON(loadCtx, MethodPluginLoad, LoadParams{
		Generation: spec.Generation(),
		Instance:   int(instance),
		Jar:        spec.JarPath,
		SHA256:     spec.SHA256,
		DataDir:    dataDir,
		Sandbox: SandboxSpec{
			Enabled:   sandboxKind != "",
			ReadOnly:  roPaths,
			ReadWrite: unionPaths([]string{dataDir}, spec.ReadWritePaths),
		},
	}, &loaded)
	if err != nil {
		_ = hp.Stop(context.Background())
		return nil, fmt.Errorf("gpp: plugin/load failed: %w", err)
	}
	if err := verifyLoadedTools(loaded, spec); err != nil {
		_ = hp.Stop(context.Background())
		return nil, err
	}
	hp.Loaded = loaded
	return hp, nil
}

func verifyLoadedTools(loaded LoadedResult, spec HostSpec) error {
	if len(spec.TypeToolHashes) > 0 {
		types := loaded.Types
		if len(types) == 0 && loaded.Type != "" {
			types = []TypeTools{{Type: loaded.Type, Tools: loaded.Tools}}
		}
		seen := make(map[string]struct{}, len(types))
		for _, tt := range types {
			declared, ok := spec.TypeToolHashes[tt.Type]
			if !ok {
				return fmt.Errorf("gpp: unexpected connector type %q", tt.Type)
			}
			if _, dup := seen[tt.Type]; dup {
				return fmt.Errorf("gpp: duplicate connector type %q", tt.Type)
			}
			seen[tt.Type] = struct{}{}
			if err := verifyToolList(tt.Tools, declared, PublishedDefinitionHash); err != nil {
				return err
			}
		}
		if len(seen) != len(spec.TypeToolHashes) {
			return fmt.Errorf("gpp: module reported %d connector types, manifest declares %d", len(seen), len(spec.TypeToolHashes))
		}
		return nil
	}
	if len(spec.ExpectedHashes) > 0 {
		return verifyToolList(loaded.Tools, spec.ExpectedHashes, DefinitionHash)
	}
	return nil
}

func verifyToolList(reported []ToolDefinition, declared map[string]string, hash func(ToolDefinition) (string, error)) error {
	if len(reported) != len(declared) {
		return fmt.Errorf("gpp: module reported %d tools, manifest declares %d", len(reported), len(declared))
	}
	seen := make(map[string]bool, len(reported))
	for _, t := range reported {
		if seen[t.Name] {
			return fmt.Errorf("gpp: duplicate tool %q", t.Name)
		}
		seen[t.Name] = true
		want, ok := declared[t.Name]
		if !ok {
			return fmt.Errorf("gpp: tool %q not declared in manifest", t.Name)
		}
		got, err := hash(t)
		if err != nil || got != want {
			return fmt.Errorf("gpp: tool %q definition hash mismatch", t.Name)
		}
	}
	return nil
}

// maxStderrLine bounds the lines of a host's standard error that reach
// OnStderrLine: a line of this many bytes or more reaches it as its first
// maxStderrLine bytes followed by stderrCutMark.
const maxStderrLine = 64 << 10

const stderrCutMark = " [cut]"

// pumpStderr reads a host's standard error until it ends. It never stops
// earlier: the host writes to a pipe, and once nobody reads the pipe, the
// host's next write blocks, and with it the call that wrote, such as a driver
// logging what a server sent. A line of any length is read to its end.
func pumpStderr(specID string, r io.Reader, cb func(specID, line string)) {
	if cb == nil {
		_, _ = io.Copy(io.Discard, r)
		return
	}
	br := bufio.NewReaderSize(r, maxStderrLine)
	cut := false
	for {
		line, err := br.ReadSlice('\n')
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			if !cut {
				cb(specID, string(line)+stderrCutMark)
				cut = true
			}
			continue
		case cut:
			// The end of a line that was passed on cut.
			cut = false
		case len(line) > 0:
			line = bytes.TrimSuffix(line, []byte{'\n'})
			cb(specID, string(bytes.TrimSuffix(line, []byte{'\r'})))
		}
		if err != nil {
			return
		}
	}
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func clampInt(val, minV, maxV, def int) int {
	if val == 0 {
		return def
	}
	if val < minV {
		return minV
	}
	if val > maxV {
		return maxV
	}
	return val
}

func minimalHostEnv(tmpDir, sandboxKind string) []string {
	if runtime.GOOS == "windows" {
		env := []string{
			"TEMP=" + tmpDir,
			"TMP=" + tmpDir,
		}
		for _, k := range []string{"SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"} {
			if v := os.Getenv(k); v != "" {
				env = append(env, k+"="+v)
			}
		}
		if sysRoot := os.Getenv("SYSTEMROOT"); sysRoot != "" {
			env = append(env, "PATH="+filepath.Join(sysRoot, "System32")+";"+sysRoot)
		}
		if sandboxKind != "" {
			env = append(env, "MCP_GATEWAY_SANDBOX="+sandboxKind)
		}
		return env
	}
	env := []string{
		"LANG=C.UTF-8",
		"PATH=/usr/bin:/bin",
		"TMPDIR=" + tmpDir,
	}
	if sandboxKind != "" {
		env = append(env, "MCP_GATEWAY_SANDBOX="+sandboxKind)
	}
	return env
}

func coversPaths(existing, needed []string) bool {
	if len(needed) == 0 {
		return true
	}
	set := make(map[string]struct{}, len(existing))
	for _, p := range existing {
		set[filepath.Clean(p)] = struct{}{}
	}
	for _, p := range needed {
		if _, ok := set[filepath.Clean(p)]; !ok {
			return false
		}
	}
	return true
}

func unionPaths(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	var out []string
	for _, list := range [][]string{a, b} {
		for _, p := range list {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			c := filepath.Clean(p)
			if _, ok := seen[c]; !ok {
				seen[c] = struct{}{}
				out = append(out, c)
			}
		}
	}
	sort.Strings(out)
	return out
}
