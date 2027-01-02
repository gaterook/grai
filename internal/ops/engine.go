// Package ops implements GRAI's unified typed operations engine shared by MCP,
// CLI, and the on-demand loopback Web UI.
package ops

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/approval"
	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/catalog"
	"github.com/gaterook/grai/internal/disclaim"
	"github.com/gaterook/grai/internal/extmcp"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/inspect"
	"github.com/gaterook/grai/internal/mask"
	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/policy"
	"github.com/gaterook/grai/internal/secretimport"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/vault"
	"github.com/gaterook/grai/internal/version"
	"github.com/gaterook/grai/ui"
)

var (
	ErrInvalidInput   = errors.New("ops: invalid input")
	ErrNotFound       = errors.New("ops: not found")
	ErrAccessDenied   = errors.New("ops: access denied")
	ErrSecretInConfig = errors.New("ops: secret values must not be passed in non-secret config; use grai secret import or the encrypted form widget")
	ErrCannotWeaken   = errors.New("ops: tighten_tool_mode only allows strictly tighter transitions (BYPASS -> READ_ONLY -> APPROVAL -> OFF); use request_policy_change to widen access")

	// ErrDraftAwaitingApproval refuses a change to a connection draft whose change
	// request waits for the person or is being carried out.
	ErrDraftAwaitingApproval = errors.New("ops: connection draft awaits a decision")

	connNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
)

// ErrNoEngineLock is returned by CheckEngineLock for an engine that holds no
// engine lock: a read-only engine that opened while another process held it.
var ErrNoEngineLock = errors.New("ops: this engine does not hold the home's engine lock")

// Config configures ops.Engine initialization.
type Config struct {
	HomeDir        string
	RuntimeDir     string
	JavaPath       string
	UpdateURL      string
	DisableSandbox bool
	CorePorts      func() []int
	OnHostLog      func(specID string, lp gpp.LogParams)

	// HomeLockWait is how long Open waits while another process holds the
	// home's engine lock (<home>/run/engine.lock). Zero tries once.
	HomeLockWait time.Duration
	// Instance and Role go into the lock's holder record: an instance id of 8
	// to 64 lowercase hex digits and a lowercase word such as "daemon" or
	// "doctor". Both may be empty.
	Instance string
	Role     string
	// OnHomeBusy, when set, is called once with the current holder when the
	// lock is busy and Open starts to wait for it (HomeLockWait > 0).
	OnHomeBusy func(platform.LockHolder)
	// ReadOnly opens the home without writing to it, for the offline doctor.
	// It checks the home instead of creating or repairing it, tries the
	// engine lock once whatever HomeLockWait says, opens the vault and
	// grai.db read-only (an earlier home is reported, never re-sealed) and
	// reconciles no approvals. When another process holds the lock, the
	// engine opens without it and HomeInUse names that process; otherwise it
	// holds the lock until Close.
	ReadOnly bool
}

// Engine is the single typed control-plane & execution engine behind MCP, CLI, and Web UI.
type Engine struct {
	sharing             sharingRuntime
	updatesOff          atomic.Value // string, see SetUpdatesOff
	callGate            atomic.Pointer[func() (func(), bool)]
	environmentSettings []string

	auditCheck  sync.WaitGroup
	quotas      serviceQuotas
	homeDir     string
	vault       *vault.Vault
	store       *store.Store
	policy      *policy.Engine
	approvals   *approval.Service
	masker      *mask.Masker
	runtime     *RuntimeDiscovery
	hosts       *gpp.HostManager
	extmcp      *extmcp.Manager
	updater     *updater.Updater
	javaPath    string
	javaMajor   int
	corePortsFn func() []int
	// approvalTimer makes the timer of a WaitApproval. Tests set it before any wait;
	// nil is time.NewTimer.
	approvalTimer func(time.Duration) *time.Timer
	// tickets are the connection form's one-time tickets, kept only in memory.
	tickets formTickets
	// lock is the home's engine lock: Open takes it before the vault opens
	// and Close releases it after the store and the vault are closed. A
	// read-only engine that opened while another process held the lock has
	// none; homeInUse then names that process.
	lock      *platform.EngineLock
	homeInUse *platform.HomeInUseError
	// beforeUnlock, when a test sets it, runs in Close right before the
	// engine lock is released.
	beforeUnlock func()

	mu             sync.RWMutex
	approvalsURLFn func() (string, error)
	onToolsChanged func()
	waiters        map[string][]chan struct{}
	lastUpdate     *updater.CheckResult
	connectionLogs []ConnectionLog

	healthMu         sync.RWMutex
	healthCache      map[string]ConnectionHealth
	draftHealthCache map[string]ConnectionHealth
}

// Open opens the engine of cfg.HomeDir, or of GRAI's home when it is empty;
// see OpenContext.
func Open(cfg Config) (*Engine, error) {
	return OpenContext(context.Background(), cfg)
}

// OpenContext initializes the Vault, SQLite store, ApprovalService, PolicyEngine, runtime
// module discovery, lazy JVM HostManager, external MCP manager, and self-updater.
//
// It takes the home's engine lock before it opens the vault and holds it until
// Close, so only one engine at a time has a home open: the one-time re-seal of
// an earlier home inside the store's open, and every later write, run under the
// lock. A busy lock gives the *platform.HomeInUseError that names the holder,
// once cfg.HomeLockWait has passed or ctx has ended. A read-only open of a busy
// home opens without the lock instead (see Config.ReadOnly).
func OpenContext(ctx context.Context, cfg Config) (*Engine, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	home := strings.TrimSpace(cfg.HomeDir)
	if home == "" {
		var err error
		home, err = platform.GraiHome()
		if err != nil {
			return nil, err
		}
	}
	if cfg.ReadOnly {
		if err := platform.CheckOwnerOnly(home, true); err != nil {
			return nil, fmt.Errorf("ops: check home dir: %w", err)
		}
	} else if err := platform.EnsureOwnerDir(home); err != nil {
		return nil, fmt.Errorf("ops: ensure home dir: %w", err)
	}
	lock, inUse, err := lockHome(ctx, home, cfg)
	if err != nil {
		return nil, err
	}
	eng, err := openHome(home, cfg)
	if err != nil {
		// openHome has closed the store and the vault it opened.
		if lock != nil {
			_ = lock.Close()
		}
		return nil, err
	}
	eng.lock = lock
	eng.homeInUse = inUse
	return eng, nil
}

// lockHome takes the home's engine lock. A read-only open tries once and, when
// another process holds the lock, goes on without it: inUse names that process.
func lockHome(ctx context.Context, home string, cfg Config) (lock *platform.EngineLock, inUse *platform.HomeInUseError, err error) {
	opts := platform.EngineLockOptions{
		Wait:     cfg.HomeLockWait,
		Instance: cfg.Instance,
		Role:     cfg.Role,
		OnBusy:   cfg.OnHomeBusy,
	}
	if cfg.ReadOnly {
		opts.Wait = 0
	}
	lock, err = platform.AcquireEngineLock(ctx, home, opts)
	switch {
	case err == nil:
		return lock, nil, nil
	case cfg.ReadOnly && ctx.Err() == nil && errors.As(err, &inUse):
		return nil, inUse, nil
	case errors.Is(err, platform.ErrHomeInUse):
		// Its text is the person's message and names the holder.
		return nil, nil, err
	default:
		return nil, nil, fmt.Errorf("ops: lock home: %w", err)
	}
}

// openHome opens the engine's parts once the engine lock is settled. On an
// error it closes what it opened.
func openHome(home string, cfg Config) (*Engine, error) {
	var (
		v   *vault.Vault
		err error
	)
	if cfg.ReadOnly {
		v, err = vault.OpenWithOptions(home, vault.OpenOptions{ReadOnly: true})
	} else {
		v, err = vault.Open(home)
	}
	if err != nil {
		return nil, fmt.Errorf("ops: open vault: %w", err)
	}

	st, err := store.OpenWithOptions(home, v, store.OpenOptions{ReadOnly: cfg.ReadOnly})
	if err != nil {
		v.Close()
		return nil, fmt.Errorf("ops: open store: %w", err)
	}

	var disc *RuntimeDiscovery
	var javaExe string
	var resolveJava func(context.Context, string) (string, int, error)
	var javaMajor int
	if index := packages.Release(); len(index.Assets) > 0 && cfg.RuntimeDir == "" {
		disc, err = packagedRuntime(home, index)
		if err != nil {
			st.Close()
			v.Close()
			return nil, err
		}
		if cfg.JavaPath != "" {
			// The JVM contract tests supply a development JDK explicitly.
			javaExe, javaMajor, _ = gpp.LocateJava(cfg.JavaPath, home)
		}
		if javaExe == "" {
			// A usable installation at prefetch time can disappear while
			// the daemon runs. Resolve again for each new JDBC worker.
			resolveJava = func(ctx context.Context, module string) (string, int, error) {
				return packages.ResolveJava(ctx, home, module)
			}
		}
	} else {
		disc = DiscoverRuntime(home, cfg.RuntimeDir)
		javaExe, javaMajor, _ = gpp.LocateJava(cfg.JavaPath, home)
	}

	httpOrigins, sshEnvs := os.Getenv("GRAI_HTTP_ALLOWED_BASE_URLS"), os.Getenv("GRAI_SSH_EXEC_ENVS")
	source, err := connectorPolicies(disc, httpOrigins, sshEnvs)
	if err != nil {
		st.Close()
		v.Close()
		return nil, err
	}
	pol := policy.NewEngine(source)
	appSvc := approval.NewService(st, pol)

	// Reconcile any orphaned RUNNING approvals from a prior crash/stop. A
	// read-only engine leaves them to the engine that writes.
	if !cfg.ReadOnly {
		_, _ = appSvc.ReconcileOnStartup(context.Background())
	}

	reg := gpp.NewSecretCallbackRegistry()
	hm := gpp.NewHostManager(gpp.HostManagerConfig{
		GraiHome:       home,
		JavaPath:       javaExe,
		JavaResolver:   resolveJava,
		PluginHostJar:  disc.PluginHostJar,
		CoreVersion:    version.Version,
		LogLevel:       "warn",
		IdleTimeout:    gpp.DefaultIdleTimeout,
		CorePorts:      cfg.CorePorts,
		DisableSandbox: cfg.DisableSandbox,
		OnHostLog:      cfg.OnHostLog,
	}, reg)

	upd := updater.New(updater.Options{
		CurrentVersion: version.Version,
		GraiHome:       home,
		ManifestURL:    cfg.UpdateURL,
	})

	eng := &Engine{
		homeDir:          home,
		vault:            v,
		store:            st,
		policy:           pol,
		approvals:        appSvc,
		masker:           mask.Standard(),
		runtime:          disc,
		hosts:            hm,
		extmcp:           extmcp.NewManager(),
		updater:          upd,
		javaPath:         javaExe,
		javaMajor:        javaMajor,
		corePortsFn:      cfg.CorePorts,
		waiters:          make(map[string][]chan struct{}),
		healthCache:      make(map[string]ConnectionHealth),
		draftHealthCache: make(map[string]ConnectionHealth),
	}
	// Record only the names that shaped this engine's policy. Never
	// expose the configured URLs or re-read a changed environment.
	if httpOrigins != "" {
		eng.environmentSettings = append(eng.environmentSettings, "GRAI_HTTP_ALLOWED_BASE_URLS")
	}
	if sshEnvs != "" {
		eng.environmentSettings = append(eng.environmentSettings, "GRAI_SSH_EXEC_ENVS")
	}
	eng.seedSecretFingerprints(context.Background())
	if !cfg.ReadOnly && cfg.Role == "daemon" {
		eng.restoreSharing()
	}
	if !cfg.ReadOnly {
		eng.auditCheck.Go(func() { _, _ = st.CheckAuditChain(context.Background()) })
	}
	return eng, nil
}

// seedSecretFingerprints loads keyed 64-bit hashes (zero plaintext retained) of all stored
// vault secrets into mask.ProcessFingerprints() so secret redaction holds across restarts
// and across connectors that do not pull secrets via secret/get.
func (e *Engine) seedSecretFingerprints(ctx context.Context) {
	conns, err := e.store.ListConnections(ctx)
	if err != nil {
		return
	}
	for _, c := range conns {
		fields, err := e.store.ListSecretFields(ctx, c.ID)
		if err != nil {
			continue
		}
		for _, f := range fields {
			if pt, _, err := e.store.GetSecret(ctx, c, f); err == nil {
				learnConnectionSecret(c.Name, c.Type, c.ConfigJSON, pt)
				vault.ZeroBytes(pt)
			}
		}
	}
}

func learnConnectionSecret(connName, connType string, configJSON json.RawMessage, pt []byte) {
	if len(pt) == 0 {
		return
	}
	if utf8.Valid(pt) {
		val := string(pt)
		if isNonSecretConfigIdentifier(val, extractNonSecretIdentifiers(connName, connType, configJSON)) {
			return
		}
		mask.ProcessFingerprints().LearnValue(val)
	} else {
		mask.ProcessFingerprints().LearnBytes(pt)
	}
}

func isNonSecretConfigIdentifier(val string, ids map[string]struct{}) bool {
	if len(ids) == 0 {
		return false
	}
	norm := strings.ToLower(strings.TrimSpace(val))
	if norm == "" {
		return false
	}
	_, ok := ids[norm]
	return ok
}

// extractNonSecretIdentifiers collects non-secret identifier values from a connection's
// own configuration (name, type, host, database, databases[], user, username, schema/namespace
// allowlists) so weak local dev passwords equal to a database or user name (e.g. "provenbase"
// or "postgres") never poison process-wide SecretFingerprints and corrupt other connections'
// configs or approval previews.
func extractNonSecretIdentifiers(connName, connType string, configJSON json.RawMessage) map[string]struct{} {
	ids := make(map[string]struct{})
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			ids[s] = struct{}{}
		}
	}
	add(connName)
	add(connType)

	if len(configJSON) == 0 {
		return ids
	}
	var root map[string]any
	if err := json.Unmarshal(configJSON, &root); err != nil || root == nil {
		return ids
	}

	collectFromMap := func(m map[string]any) {
		if m == nil {
			return
		}
		for _, k := range []string{"host", "database", "schema", "user", "username"} {
			if s, ok := m[k].(string); ok {
				add(s)
			}
		}
		for _, k := range []string{"databases", "schemas", "schemaAllowlist", "namespaceAllowlist"} {
			if arr, ok := m[k].([]any); ok {
				for _, item := range arr {
					if s, ok := item.(string); ok {
						add(s)
						if trimmed := strings.TrimSuffix(strings.TrimSpace(s), ".*"); trimmed != "" && trimmed != s {
							add(trimmed)
						}
					}
				}
			}
		}
		for _, k := range []string{"url", "endpoint", "baseUrl"} {
			if rawU, ok := m[k].(string); ok && strings.TrimSpace(rawU) != "" {
				if u, err := url.Parse(strings.TrimSpace(rawU)); err == nil && u.Hostname() != "" {
					add(u.Hostname())
				}
			}
		}
	}

	collectFromMap(root)
	for _, section := range []string{"connection", "credentials", "auth", "advanced", "sshTunnel", "jump"} {
		if sub, ok := root[section].(map[string]any); ok {
			collectFromMap(sub)
			if nestedCred, ok := sub["credentials"].(map[string]any); ok {
				collectFromMap(nestedCred)
			}
			if nestedDocker, ok := sub["docker"].(map[string]any); ok {
				if netName, ok := nestedDocker["network"].(string); ok {
					add(netName)
				}
			}
		}
	}
	return ids
}

func (e *Engine) corePorts() []int {
	if e == nil || e.corePortsFn == nil {
		return []int{}
	}
	ports := e.corePortsFn()
	if ports == nil {
		return []int{}
	}
	return ports
}

// Close gracefully stops JVM hosts, external MCP sessions, SQLite store, and zeroes Vault keys.
func (e *Engine) Close(ctx context.Context) error {
	if e == nil {
		return nil
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
	}
	e.sharing.stop()
	if e.hosts != nil {
		e.hosts.ShutdownAll(ctx)
	}
	if e.extmcp != nil {
		e.extmcp.ShutdownAll()
	}
	e.auditCheck.Wait()
	var err error
	if e.store != nil {
		err = e.store.Close()
	}
	if e.vault != nil {
		e.vault.Close()
	}
	// The engine lock goes last: no other engine may open the home before
	// this one has closed its store and its vault.
	if e.lock != nil {
		if e.beforeUnlock != nil {
			e.beforeUnlock()
		}
		if lerr := e.lock.Close(); lerr != nil && err == nil {
			err = fmt.Errorf("ops: release home lock: %w", lerr)
		}
	}
	return err
}

// CheckEngineLock reports whether this engine still holds the home's engine
// lock on the file that run/engine.lock names. When that file was removed or
// replaced it returns platform.ErrEngineLockMoved: another process could then
// lock the new file and open a second engine, so a long-running holder such as
// the daemon must stop. A read-only engine that opened without the lock gets
// ErrNoEngineLock, and a closed engine an error.
func (e *Engine) CheckEngineLock() error {
	if e == nil || e.lock == nil {
		return ErrNoEngineLock
	}
	return e.lock.CheckPath()
}

// HomeInUse names the process that held the home's engine lock when this
// read-only engine opened without it. It is nil when the engine holds the lock.
func (e *Engine) HomeInUse() *platform.HomeInUseError {
	if e == nil || e.homeInUse == nil {
		return nil
	}
	inUse := *e.homeInUse
	return &inUse
}

func (e *Engine) HomeDir() string              { return e.homeDir }
func (e *Engine) Store() *store.Store          { return e.store }
func (e *Engine) Vault() *vault.Vault          { return e.vault }
func (e *Engine) Approvals() *approval.Service { return e.approvals }
func (e *Engine) Runtime() *RuntimeDiscovery   { return e.runtime }
func (e *Engine) Updater() *updater.Updater    { return e.updater }

// SetApprovalsURLFunc registers the callback that returns the unified /approvals queue URL.
func (e *Engine) SetApprovalsURLFunc(fn func() (string, error)) {
	e.mu.Lock()
	e.approvalsURLFn = fn
	e.mu.Unlock()
}

// ApprovalsURL returns the address of the pending approvals queue. It carries no
// credentials: the page opens only in a browser that GRAI has signed in.
func (e *Engine) ApprovalsURL() string {
	e.mu.RLock()
	fn := e.approvalsURLFn
	e.mu.RUnlock()
	if fn == nil {
		return ""
	}
	u, err := fn()
	if err != nil {
		return ""
	}
	return u
}

// PendingApprovalCount returns the number of currently PENDING approvals in SQLite.
func (e *Engine) PendingApprovalCount(ctx context.Context) int {
	rows, err := e.store.ListApprovals(ctx, store.ApprovalStatusPending, 500)
	if err != nil {
		return 0
	}
	return len(rows)
}

// SetToolsChangedCallback registers a callback invoked whenever connections or tool lists change.
func (e *Engine) SetToolsChangedCallback(fn func()) {
	e.mu.Lock()
	e.onToolsChanged = fn
	e.mu.Unlock()
}

func (e *Engine) emitToolsChanged() {
	e.mu.RLock()
	fn := e.onToolsChanged
	e.mu.RUnlock()
	if fn != nil {
		fn()
	}
}

// ── Background Maintenance ──────────────────────────────────────────────────────────────────────

// ExpirePendingApprovals expires overdue pending approvals and wakes any long-pollers.
func (e *Engine) ExpirePendingApprovals(ctx context.Context) (int, error) {
	due, _ := e.store.ListExpiredPendingApprovals(ctx, e.store.Now().UnixMilli())
	n, err := e.approvals.ExpireDue(ctx)
	_, _ = e.approvals.ForgetExpiredResults(ctx)
	e.tickets.purge(e.ticketNow())
	if purged, perr := e.store.PurgeExpiredConnectionDrafts(ctx); perr == nil {
		for _, id := range purged {
			e.takeDraftHealth(id)
		}
	}
	for _, row := range due {
		e.notifyApproval(row.ID, row.Handle)
	}
	return n, err
}

// AnchorAuditHead checks GRAI's integrity record on the daemon's maintenance tick.
func (e *Engine) AnchorAuditHead(ctx context.Context) error {
	_, err := e.store.CheckIntegrity(ctx)
	return err
}

// CheckUpdate checks for newer GRAI releases (respecting GRAI_NO_AUTO_UPDATE and 6h cache unless force=true).
func (e *Engine) CheckUpdate(ctx context.Context, force bool) (updater.CheckResult, error) {
	var (
		res updater.CheckResult
		err error
	)
	if force {
		res, err = e.updater.ForceCheck(ctx)
	} else {
		res, err = e.updater.Check(ctx)
	}
	if err == nil {
		cp := res
		e.mu.Lock()
		e.lastUpdate = &cp
		e.mu.Unlock()
	}
	return res, err
}

// ── Read Operations ─────────────────────────────────────────────────────────────────────────────

func (e *Engine) javaRuntime() (string, int) {
	if e.hosts != nil {
		if path, major := e.hosts.LastJava(); path != "" {
			return path, major
		}
	}
	return e.javaPath, e.javaMajor
}

func (e *Engine) Status(ctx context.Context) (StatusReport, error) {
	conns, err := e.store.ListConnections(ctx)
	if err != nil {
		return StatusReport{}, err
	}
	pending, err := e.store.ListApprovals(ctx, store.ApprovalStatusPending, 500)
	if err != nil {
		return StatusReport{}, err
	}
	grants, err := e.store.ListClientGrants(ctx, "")
	if err != nil {
		return StatusReport{}, err
	}
	activeClients := 0
	for _, g := range grants {
		if g.Status == "active" && g.RevokedAt == nil {
			activeClients++
		}
	}

	runningHosts, goWorkers := []string{}, []string{}
	for _, id := range e.hosts.RunningHostIDs() {
		if asset, ok := e.runtime.index.Find(id); ok && asset.Platform != "" {
			goWorkers = append(goWorkers, id)
		} else {
			runningHosts = append(runningHosts, id)
		}
	}
	modules := e.runtime.JarCount
	if e.runtime.managed() {
		modules = 0
		for _, asset := range e.runtime.index.Assets {
			if asset.ID != "plugin-host" && packages.Active(e.homeDir, asset) {
				modules++
			}
		}
	}
	jvmStatus := "Idle (starts on first connector call)"
	if len(runningHosts) > 0 {
		jvmStatus = fmt.Sprintf("%d module host(s) running (%s)", len(runningHosts), strings.Join(runningHosts, ", "))
	} else if e.runtime.managed() {
		jvmStatus = "Idle (starts on first DuckDB, H2 or Microsoft Access call)"
	} else if e.javaPath == "" || e.runtime.PluginHostJar == "" {
		jvmStatus = "JVM runtime unavailable (external MCP connectors still active)"
	}

	kr := e.vault.Keyring()
	e.mu.RLock()
	upd := e.lastUpdate
	e.mu.RUnlock()

	automatic, err := e.AutomaticUpdates(ctx)
	if err != nil {
		return StatusReport{}, err
	}
	javaPath, javaMajor := e.javaRuntime()
	rep := StatusReport{
		AutomaticUpdates:    &automatic,
		EnvironmentSettings: append([]string(nil), e.environmentSettings...),
		Integrity:           e.store.IntegrityStatus(),
		Running:             true,
		PID:                 os.Getpid(),
		Version:             version.Version,
		ProtocolVersion:     version.ProtocolVersion,
		HomeDir:             e.homeDir,
		SocketPath:          platform.DaemonAddress(e.homeDir),
		VaultStatus:         e.vault.StatusDescription(),
		VaultProtection:     e.vault.Protection(),
		VaultFallbackReason: e.vault.FallbackReason(),
		VaultID:             kr.VaultID,
		VaultGeneration:     kr.Generation,
		JavaPath:            javaPath,
		JavaMajor:           javaMajor,
		PluginHostJar:       e.runtime.PluginHostJar,
		ModulesDiscovered:   modules,
		ModuleTypesLoaded:   len(e.runtime.ByType),
		RunningJVMHosts:     runningHosts,
		RunningGoWorkers:    goWorkers,
		JVMHostStatus:       jvmStatus,
		ConnectionCount:     len(conns),
		PendingApprovals:    len(pending),
		ActiveClients:       activeClients,
		Update:              upd,
	}
	connSums := make([]ConnectionSummary, 0, len(conns))
	for _, c := range conns {
		connSums = append(connSums, e.summarizeConnection(c, nil, 0, false))
	}
	rep.QuickActions = BuildStatusQuickActions(rep, connSums, e.ApprovalsURL())
	return rep, nil
}

func (e *Engine) Doctor(ctx context.Context) (DoctorReport, error) {
	rep := DoctorReport{OK: true}
	add := func(name string, ok bool, detail, fix string) {
		if !ok {
			rep.OK = false
		}
		rep.Checks = append(rep.Checks, DoctorCheck{Name: name, OK: ok, Detail: detail, Fix: fix})
	}

	// 1. Home directory & vault permissions.
	if err := platform.CheckOwnerOnly(e.homeDir, true); err != nil {
		add("home_permissions", false, err.Error(), "chmod 700 "+e.homeDir)
	} else {
		add("home_permissions", true, "Owner-only directory: "+e.homeDir, "")
	}

	kr := e.vault.Keyring()
	vaultDetail := fmt.Sprintf("%s (protection=%s, id=%s, gen=%d)", e.vault.StatusDescription(), e.vault.Protection(), kr.VaultID, kr.Generation)
	add("vault", kr.VaultID != "", vaultDetail, "")

	if warning := disclaim.Warning(); warning != "" {
		add("macos_permissions", true, warning, "")
	}
	if len(e.environmentSettings) > 0 {
		add("environment_settings", true, "These environment variables affect connector access: "+strings.Join(e.environmentSettings, ", "), "")
	}
	integrity, ierr := e.store.CheckIntegrity(ctx)
	const reviewFix = "Open GRAI and review the problems under Integrity. Accept the reviewed records or restore grai.db from a backup."
	if writeFailure(ierr) != nil {
		add("integrity", false, ierr.Error(), reviewFix)
	} else if problem := integrityProblem(integrity); problem != "" {
		add("integrity", false, problem, reviewFix)
	} else {
		add("integrity", true, "Outside record in "+integrity.Record.Where, "")
	}

	// 2. Audit hash chain integrity.
	auditRep, err := e.store.VerifyAuditChain(ctx)
	if err != nil {
		add("audit_chain", false, err.Error(), "")
	} else if !auditRep.OK {
		problems := append(auditRep.Problems, auditRep.Alarms...)
		if auditRep.Hold != "" {
			problems = append(problems, auditRep.Hold)
		}
		add("audit_chain", false, strings.Join(problems, ". "), reviewFix)
	} else {
		add("audit_chain", true, fmt.Sprintf("Verified (%d tool calls, %d setup changes)", auditRep.ToolCallsChecked, auditRep.SetupChangesChecked), "")
	}

	// 3. Java 25+ runtime.
	javaPath, javaMajor := e.javaRuntime()
	if e.runtime.managed() && javaPath == "" {
		add("java_runtime", true, "GRAI checks for Java 25+ on each JDBC worker start and provisions a private runtime if needed", "")
	} else if javaPath != "" && javaMajor >= gpp.MinJavaMajor {
		add("java_runtime", true, fmt.Sprintf("Java %d at %s", javaMajor, javaPath), "")
	} else {
		add("java_runtime", false, "No working Java 25+ runtime found", "Run the current GRAI installer with runtime setup enabled to download Java automatically")
	}

	// 4. plugin-host.jar & connector module JARs.
	if e.runtime.managed() {
		add("plugin_host", true, "Verified package activated on demand", "")
	} else if e.runtime.PluginHostJar != "" {
		add("plugin_host", true, e.runtime.PluginHostJar, "")
	} else {
		add("plugin_host", false, "plugin-host.jar not found", "Run scripts/build.sh or set GRAI_RUNTIME_DIR")
	}
	if e.runtime.managed() {
		add("connector_modules", true, fmt.Sprintf("%d types in the embedded package index (+ native mcp-server)", len(e.runtime.ByType)), "")
	} else if len(e.runtime.ByType) > 0 {
		add("connector_modules", true, fmt.Sprintf("%d module JARs covering %d JVM connector types (+ native mcp-server)", e.runtime.JarCount, len(e.runtime.ByType)), "")
	} else {
		add("connector_modules", false, "No JVM connector module JARs discovered", "Run scripts/build.sh or place module JARs in ~/.grai/runtime/modules/")
	}

	// 5. Update status (non-blocking cached check).
	e.mu.RLock()
	upd := e.lastUpdate
	e.mu.RUnlock()
	if upd != nil && upd.UpdateAvailable {
		add("version", true, fmt.Sprintf("v%s (update available: v%s)", version.Version, upd.LatestVersion), "Run: grai update --apply")
	} else {
		add("version", true, fmt.Sprintf("v%s (protocol v%d)", version.Version, version.ProtocolVersion), "")
	}

	return rep, nil
}

func (e *Engine) ListConnections(ctx context.Context) ([]ConnectionSummary, error) {
	conns, err := e.store.ListConnections(ctx)
	if err != nil {
		return nil, err
	}
	toolCounts, err := e.store.ToolCounts(ctx, store.DefaultEndpointID)
	if err != nil {
		return nil, err
	}

	out := make([]ConnectionSummary, 0, len(conns))
	for _, c := range conns {
		fields, _ := e.store.ListSecretFields(ctx, c.ID)
		if fields == nil {
			fields = []string{}
		}
		out = append(out, e.summarizeConnection(c, fields, toolCounts[c.ID], false))
	}
	return out, nil
}

func (e *Engine) DescribeConnection(ctx context.Context, idOrName string) (ConnectionDetail, error) {
	detail, err := e.ConnectionInfo(ctx, idOrName)
	if err != nil {
		return ConnectionDetail{}, err
	}
	detail.Tools, err = e.ListTools(ctx, store.DefaultEndpointSlug, detail.Name)
	detail.ToolCount = len(detail.Tools)
	return detail, err
}

// ConnectionInfo returns connection metadata without loading the administrative tool list.
// The MCP server attaches only the tools visible to its client.
func (e *Engine) ConnectionInfo(ctx context.Context, idOrName string) (ConnectionDetail, error) {
	conn, err := e.resolveConnection(ctx, idOrName)
	if err != nil {
		return ConnectionDetail{}, err
	}
	fields, _ := e.store.ListSecretFields(ctx, conn.ID)
	if fields == nil {
		fields = []string{}
	}
	metas := make([]store.SecretMeta, 0, len(fields))
	for _, f := range fields {
		if m, err := e.store.GetSecretMeta(ctx, conn.ID, f); err == nil {
			metas = append(metas, m)
		}
	}
	var cfgMap map[string]any
	_ = json.Unmarshal(conn.ConfigJSON, &cfgMap)
	if cfgMap == nil {
		cfgMap = map[string]any{}
	}
	// Extra defense-in-depth: mask config map before returning.
	maskedCfg := e.masker.Tree(cfgMap, nil, mask.SecretsOnly).Tree
	if m, ok := maskedCfg.(map[string]any); ok {
		cfgMap = m
	}

	sum := e.summarizeConnection(conn, fields, 0, false)
	return ConnectionDetail{
		ConnectionSummary: sum,
		Config:            cfgMap,
		SecretMetas:       metas,
	}, nil
}

func (e *Engine) ListConnectorTypes(query string) ([]ConnectorTypeSummary, []catalog.Card) {
	cards := catalog.SearchCards(query)
	for i := range cards {
		markKey := cards[i].Mark
		if markKey == "" {
			markKey = cards[i].Variant
		}
		fn, _, _, _ := ui.IconForType(cards[i].Type, markKey)
		if fn != "" {
			if cards[i].Mark == "" {
				cards[i].Mark = fn
			}
			cards[i].IconURL = "/assets/integrations/" + fn
		}
	}
	baseTypes := catalog.ListConnectorTypes()
	q := strings.ToLower(strings.TrimSpace(query))

	var out []ConnectorTypeSummary
	for _, ct := range baseTypes {
		if q != "" {
			hay := strings.ToLower(ct.Type + " " + ct.Name + " " + ct.Group + " " + ct.Description + " " + ct.Search)
			matched := true
			for _, term := range strings.Fields(q) {
				if !strings.Contains(hay, term) {
					matched = false
					break
				}
			}
			if !matched {
				continue
			}
		}
		avail := ct.Type == "mcp-server"
		toolCount := 0
		var secretPtrs []string
		if mod, ok := e.runtime.ByType[ct.Type]; ok {
			avail = true
			toolCount = len(mod.ToolDefs)
			secretPtrs = mod.SecretPointers
		} else if ct.Type == "mcp-server" {
			secretPtrs = ExtractSecretPointers(MCPServerConfigSchema())
		}
		fn, _, _, _ := ui.IconForType(ct.Type, "")
		iconURL := ""
		if fn != "" {
			iconURL = "/assets/integrations/" + fn
		}
		out = append(out, ConnectorTypeSummary{
			Type:           ct.Type,
			Name:           ct.Name,
			Group:          ct.Group,
			Description:    ct.Description,
			Delivery:       ct.Delivery,
			Kind:           ct.Kind,
			Icon:           ct.Icon,
			Mark:           fn,
			IconURL:        iconURL,
			Available:      avail,
			ToolCount:      toolCount,
			SecretPointers: secretPtrs,
		})
	}
	return out, cards
}

func (e *Engine) GetConnectorSchema(connectorType string) (ConnectorSchemaResponse, error) {
	ctID := strings.ToLower(strings.TrimSpace(connectorType))
	if ctID == "" {
		return ConnectorSchemaResponse{}, fmt.Errorf("%w: connector type is required", ErrInvalidInput)
	}
	// Resolve compatible card key like "postgres:supabase" -> base type "postgres".
	if card, ok := catalog.FindCard(ctID); ok {
		ctID = card.Type
	}
	ct, found := catalog.FindConnectorType(ctID)
	if !found {
		return ConnectorSchemaResponse{}, fmt.Errorf("%w: unknown connector type %q", ErrNotFound, connectorType)
	}

	resp := ConnectorSchemaResponse{
		Type:         ct.Type,
		Name:         ct.Name,
		Description:  ct.Description,
		SecretFields: []string{},
	}

	for _, c := range catalog.ListAllCards() {
		if c.Type == ct.Type && c.Variant != "" {
			markKey := c.Mark
			if markKey == "" {
				markKey = c.Variant
			}
			c.IconURL = ui.IconURL(c.Type, markKey)
			resp.CompatibleCards = append(resp.CompatibleCards, c)
		}
	}

	if ct.Type == "mcp-server" {
		resp.Available = true
		resp.Schema = MCPServerConfigSchema()
		resp.SecretFields = ExtractSecretPointers(resp.Schema)
		return resp, nil
	}

	if mod, ok := e.runtime.ByType[ct.Type]; ok {
		resp.Available = true
		resp.Schema = mod.ConfigSchema
		resp.PolicySchema = mod.PolicySchema
		resp.SecretFields = mod.SecretPointers
		resp.Capabilities = mod.Capabilities
		for _, td := range mod.ToolDefs {
			resp.Tools = append(resp.Tools, td.Name)
		}
		return resp, nil
	}

	resp.Available = false
	resp.Schema = map[string]any{"type": "object", "properties": map[string]any{}}
	return resp, nil
}

func (e *Engine) ListApprovals(ctx context.Context, status store.ApprovalStatus, limit int) ([]store.Approval, error) {
	return e.store.ListApprovals(ctx, status, limit)
}

// ListApprovalsForClient lists the approvals one client asked for. A model's session
// reads only these: another client's approvals and their results are not its to read.
func (e *Engine) ListApprovalsForClient(ctx context.Context, clientName string, status store.ApprovalStatus, limit int) ([]store.Approval, error) {
	rows, err := e.store.ListApprovalsForClient(ctx, clientLabel(clientName), status, limit)
	if err != nil {
		return nil, err
	}
	own := rows[:0]
	for _, a := range rows {
		if sameClient(a.ClientLabel, clientName) {
			own = append(own, a)
		}
	}
	return own, nil
}

// clientLabel is the name a client's grant and approvals carry for clientName.
func clientLabel(clientName string) string {
	return NormalizeClientLabel(clientName)
}

// sameClient reports whether label names the client clientName, matched as client grants
// match names: normalized, then without regard to case.
func sameClient(label, clientName string) bool {
	return sameLabel(label, clientName)
}

// GetApprovalForClient returns an approval the client asked for, and ErrNotFound for any
// other, so a session cannot tell another client's approvals from missing ones.
func (e *Engine) GetApprovalForClient(ctx context.Context, idOrHandle, clientName string) (store.Approval, error) {
	ap, err := e.GetApproval(ctx, idOrHandle)
	if err != nil {
		return store.Approval{}, err
	}
	if !sameClient(ap.ClientLabel, clientName) {
		return store.Approval{}, ErrNotFound
	}
	return ap, nil
}

// PendingApprovalCountForClient counts the pending approvals one client asked for.
func (e *Engine) PendingApprovalCountForClient(ctx context.Context, clientName string) int {
	rows, err := e.ListApprovalsForClient(ctx, clientName, store.ApprovalStatusPending, 500)
	if err != nil {
		return 0
	}
	return len(rows)
}

func (e *Engine) GetApproval(ctx context.Context, idOrHandle string) (store.Approval, error) {
	key := strings.TrimSpace(idOrHandle)
	if key == "" {
		return store.Approval{}, fmt.Errorf("%w: empty approval id/handle", ErrInvalidInput)
	}
	if a, err := e.store.GetApproval(ctx, key); err == nil {
		return a, nil
	}
	if a, err := e.store.GetApprovalByHandle(ctx, key); err == nil {
		return a, nil
	}
	return store.Approval{}, ErrNotFound
}

// Approval texts. The card the model, AI hosts and the CLI receive carries the first
// approvalCardTextBytes of the action, or of the version a connector wrote for the model
// (ActionPreview.ModelText); the person's lists in GRAI's page carry the first
// approvalCardTextBytes of the action; GRAI's page shows the person all of the action, up
// to approvalReviewBytes, and only what it shows in full can be approved. The CLI proves
// no person, so it reads what the model reads.
const (
	approvalCardTextBytes = 20000
	approvalReviewBytes   = 1 << 20
	// approvalCardSegments matches MAX_SEGMENTS in ui/screens/approval-card.js; past it
	// the page inspects the text itself.
	approvalCardSegments = 12000
)

// blankRunPattern finds blank space long enough to push part of an action out of view:
// three or more blank lines, or 64 spaces or tabs in a row. ui/screens/transport.js
// marks the same runs.
var blankRunPattern = regexp.MustCompile(`(?:[ \t\r]*\n){4,}|[ \t]{64,}`)

// cardReader is who an approval card is built for.
type cardReader int

const (
	// modelReader is the model: every MCP tool, the answers of call_tool and
	// call_read_tool, and a client's console. The CLI reads this card too.
	modelReader cardReader = iota
	// personListReader is the person's lists: GRAI's queue and console.
	personListReader
	// personReviewReader is the person reviewing one request in GRAI's page.
	personReviewReader
)

// BuildApprovalCard projects a store.Approval into the schema ui/screens/approval-card.js
// validates. It returns the card for the model and AI hosts: the action masked for the
// model channel and cut to approvalCardTextBytes. When the connector wrote a version for
// the model (ActionPreview.ModelText), because the action holds data read from the
// backend that the model may not see without approval, the card shows that version
// instead. A cut card, or one made from the model's version, cannot be approved: the
// person approves on the card BuildApprovalCardInFull returns.
func (e *Engine) BuildApprovalCard(ctx context.Context, a store.Approval) ApprovalCardView {
	return e.buildApprovalCard(ctx, a, modelReader)
}

// BuildApprovalCardForPerson returns the card the person's lists in GRAI's page show: the
// queue and the console. Like the model's card it masks what looks like a secret and is
// cut to approvalCardTextBytes, but it shows the action itself, never the model's version,
// with the digest the person approves by. Only GRAI's own signed-in page reads it: the
// CLI reads BuildApprovalCard.
func (e *Engine) BuildApprovalCardForPerson(ctx context.Context, a store.Approval) ApprovalCardView {
	return e.buildApprovalCard(ctx, a, personListReader)
}

// BuildApprovalCardInFull returns the card the person reviews in GRAI's page: all of the
// action up to approvalReviewBytes, with only the secrets GRAI holds masked, so nothing
// the model wrote can hide behind ‹masked›. The one exception is the text of
// ssh_write_file, where the connector hides what the policy hides, and says so above the
// diff. Only GRAI's own signed-in page reads it.
func (e *Engine) BuildApprovalCardInFull(ctx context.Context, a store.Approval) ApprovalCardView {
	return e.buildApprovalCard(ctx, a, personReviewReader)
}

// approvalActionText returns the text an approval asks the person to confirm.
func approvalActionText(a store.Approval, preview gpp.ActionPreview) (string, string) {
	if preview.Text != "" {
		return preview.Text, normalizeCardLanguage(preview.Language)
	}
	if len(a.CallJSON) > 0 && string(a.CallJSON) != "{}" {
		return string(a.CallJSON), "json"
	}
	return preview.Summary, "text"
}

// modelActionText returns the text of an approval's action that the model may see, and
// whether it is the connector's version for the model rather than the action itself.
func modelActionText(a store.Approval, preview gpp.ActionPreview) (string, bool) {
	if preview.ModelText != "" {
		return preview.ModelText, true
	}
	text, _ := approvalActionText(a, preview)
	return text, false
}

// approvalReviewText returns the action as the person reviews it: only the secrets GRAI
// holds are masked.
func (e *Engine) approvalReviewText(a store.Approval, preview gpp.ActionPreview) (mask.MaskedText, string) {
	text, lang := approvalActionText(a, preview)
	return e.masker.KnownSecrets(text, nil), lang
}

// cutUTF8 returns the longest prefix of s within limit bytes that ends on a character
// boundary, and whether it is shorter than s.
func cutUTF8(s string, limit int) (string, bool) {
	if len(s) <= limit {
		return s, false
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit], true
}

func maskedParts(o mask.Outcome) int {
	n := 0
	for _, c := range o.ByRule {
		n += c
	}
	if n == 0 && o.Masked() {
		n = 1
	}
	return n
}

const integrityHoldRule = "core.integrity-hold"
const holdMessage = "GRAI asks about every action because its records changed outside GRAI. Review the problem under Integrity in GRAI."

const changedRequest = "This request was changed outside GRAI. GRAI won't run it."

func (e *Engine) buildApprovalCard(ctx context.Context, a store.Approval, reader cardReader) ApprovalCardView {
	if err := approval.VerifyContent(e.vault, a); err != nil {
		// Even the preview, client label, change list and digest may be forged.
		// Leave just enough to let the person clear a pending request.
		pending := a.Status == store.ApprovalStatusPending
		message := changedRequest
		if pending {
			message += " Decline it."
		}
		return ApprovalCardView{
			Kind: "grai.approval-card", Version: 1, Tampered: true, Handle: a.ID,
			Status: strings.ToLower(string(a.Status)), CanDecline: pending,
			Summary: message, WhatToConfirm: message, UserInstructions: message, ErrorText: message,
			Changes: []ApprovalCardChangeItem{}, ApprovalsURL: e.ApprovalsURL(),
		}
	}
	var preview gpp.ActionPreview
	_ = json.Unmarshal(a.ActionPreviewJSON, &preview)

	review, lang := e.approvalReviewText(a, preview)
	reviewable := len(review.Text) <= approvalReviewBytes
	masked, limit := review, approvalReviewBytes
	modelVersion := false
	if reader != personReviewReader {
		// Cards for lists and for the model mask what looks like a secret, but not by
		// entropy, which hid paths, payloads and URLs as if they were secrets.
		text, _ := approvalActionText(a, preview)
		if reader == modelReader {
			text, modelVersion = modelActionText(a, preview)
		}
		masked = e.masker.Text(text, nil, mask.MaskPolicy{})
		limit = approvalCardTextBytes
	}
	if modelVersion {
		// Whether the action fits what a person can review would tell the model how long
		// the action is, which for a write says whether it changes the file and how long
		// the old text is. The model's card can't tell; GRAI's page tells the person.
		reviewable = true
	}
	preview.Summary = e.masker.Text(preview.Summary, nil, mask.MaskPolicy{}).Text
	shown, truncated := cutUTF8(masked.Text, limit)
	// The model's version leaves out part of the action, so it never shows it in full.
	shownInFull := !modelVersion && !truncated && shown == review.Text
	// The digest binds the whole action, with the data the connector kept from the
	// model, so the model could test guesses of that data against it. The model's card
	// leaves it out when the connector kept any data from the model, in its version of
	// the action or in payload values hidden from it; the person's cards show it.
	digest := a.Digest
	if modelVersion || reader == modelReader && len(preview.ModelHidden) > 0 {
		digest = ""
	}
	// Warnings count what the whole text of the card holds, up to what a person can
	// review: the action on the person's cards, what the model may see on the model's.
	inspected, _ := cutUTF8(masked.Text, approvalReviewBytes)
	whole := inspect.Inspect(inspected, lang)
	insp := whole
	if truncated {
		insp = inspect.Inspect(shown, lang)
	}
	if len(insp.Segments) > approvalCardSegments {
		insp.Segments = nil
	}

	reqKind := "tool_approval"
	changeType := ""
	connType := ""
	var changes []ApprovalCardChangeItem
	if a.Kind == store.ApprovalKindChangeRequest {
		reqKind = "change_request"
		if cr, err := approval.ChangeRequestOf(a); err == nil {
			if ct, ok := cr["changeType"].(string); ok {
				changeType = ct
			}
			if t, ok := cr["type"].(string); ok && strings.TrimSpace(t) != "" {
				connType = strings.TrimSpace(t)
			}
			if items, ok := cr["changes"].([]any); ok {
				for _, item := range items {
					if m, ok := item.(map[string]any); ok {
						field, _ := m["field"].(string)
						if field == "" {
							continue
						}
						changes = append(changes, ApprovalCardChangeItem{
							Field: field,
							From:  fmtAny(m["from"]),
							To:    fmtAny(m["to"]),
						})
					}
				}
			}
		}
		if changeType == "" {
			changeType = "policy_change"
		}
	}
	if changes == nil {
		changes = []ApprovalCardChangeItem{}
	}

	if connType == "" && a.ConnectionID != "" {
		if c, cerr := e.store.GetConnection(ctx, a.ConnectionID); cerr == nil {
			connType = c.Type
		}
	}
	if connType == "" && a.ConnectionName != "" {
		if c, cerr := e.store.GetConnectionByName(ctx, a.ConnectionName); cerr == nil {
			connType = c.Type
		}
	}
	iconURL := ""
	iconDataURI := ""
	if connType != "" {
		iconURL = ui.IconURL(connType, "")
		iconDataURI = ui.IconDataURI(connType, "")
	}

	toolLabel := a.ToolName
	if toolLabel == "" {
		if a.Kind == store.ApprovalKindChangeRequest {
			toolLabel = changeType
		} else {
			toolLabel = "action"
		}
	}
	connLabel := a.ConnectionName
	if connLabel == "" {
		connLabel = a.EndpointSlug
		if connLabel == "" {
			connLabel = "grai"
		}
	}
	envStr := strings.ToLower(strings.TrimSpace(a.Env))
	if envStr != "dev" && envStr != "stage" && envStr != "prod" {
		envStr = "dev"
	}

	statusLower := strings.ToLower(string(a.Status))
	now := e.store.Now().UTC()
	reviewURL := ""
	approvalsURL := e.ApprovalsURL()
	pendingCount := e.PendingApprovalCount(ctx)
	if a.Status == store.ApprovalStatusPending && approvalsURL != "" {
		// The page's address only: it carries no credentials and opens in a browser
		// that GRAI has signed in.
		reviewURL = approvalsURL + "?id=" + url.QueryEscape(a.ID)
	}

	whatToConfirm := formatWhatToConfirm(a, preview, changeType, toolLabel, connLabel, envStr)
	if a.Status == store.ApprovalStatusPending && e.store.IntegrityHold() != nil {
		whatToConfirm += ". " + holdMessage
	}
	userInstructions := ""
	if a.Status == store.ApprovalStatusPending {
		userInstructions = FormatInlineApprovalInstructions(a.ID, whatToConfirm, reviewURL, approvalsURL, pendingCount)
	}

	var whatNow []QuickAction
	if a.Kind == store.ApprovalKindChangeRequest && changeType == "new_connection" && a.Status == store.ApprovalStatusCompleted {
		whatNow = WhatYouCanDoNowForConnector(connType, connLabel)
	}

	return ApprovalCardView{
		Kind:           "grai.approval-card",
		Version:        1,
		RequestKind:    reqKind,
		ChangeType:     changeType,
		Summary:        preview.Summary,
		WhatToConfirm:  whatToConfirm,
		ActionRequired: a.Status == store.ApprovalStatusPending,
		Handle:         a.ID, // Matches HANDLE_RE /^(?:ap|cr)_/ in approval-card.js!
		ApprovalHandle: a.Handle,
		Tool:           toolLabel,
		Connection:     connLabel,
		ConnectorType:  connType,
		IconURL:        iconURL,
		IconDataURI:    iconDataURI,
		Environment:    envStr,
		Endpoint:       a.EndpointSlug,
		Client:         cardClientLabel(a.ClientLabel),
		Status:         statusLower,
		Digest:         digest,
		ExpiresAt:      time.UnixMilli(a.ExpiresAt).UTC().Format(time.RFC3339),
		ServerTime:     now.Format(time.RFC3339),
		Request: ApprovalCardRequestView{
			Language:    lang,
			Text:        shown,
			Truncated:   truncated,
			Reviewable:  reviewable,
			ShownInFull: shownInFull,
			Masked:      maskedParts(masked.Outcome),
			BlankRuns:   len(blankRunPattern.FindAllStringIndex(inspected, -1)),
			Segments:    insp.Segments,
			HiddenChars: whole.HiddenChars,
			Confusables: whole.Confusables,
		},
		Changes:         changes,
		CommentRequired: a.CommentPolicy == "required",
		// Only a card that shows the person all of the action can approve it.
		CanApprove:        a.Status == store.ApprovalStatusPending && reviewable && shownInFull,
		CanDecline:        a.Status == store.ApprovalStatusPending,
		ReviewURL:         reviewURL,
		FallbackReviewURL: reviewURL,
		ApprovalsURL:      approvalsURL,
		PendingCount:      pendingCount,
		UserInstructions:  userInstructions,
		Result:            a.ResultJSON,
		ErrorText:         e.maskedErrorText(a.ErrorText),
		WhatYouCanDoNow:   whatNow,
	}
}

// FormatInlineApprovalInstructions returns unmistakable widget-first confirmation guidance
// instructing AI hosts to immediately invoke approval_card(handle) INLINE IN CHAT, keeping
// loopback browser URLs strictly as secondary fallbacks for non-widget CLI hosts or batch setup.
func FormatInlineApprovalInstructions(handle, whatToConfirm, reviewURL, approvalsURL string, pendingCount int) string {
	h := strings.TrimSpace(handle)
	if h == "" {
		h = "<ap_...>"
	}
	var b strings.Builder
	fmt.Fprintf(&b, `IMMEDIATELY call the MCP tool approval_card(handle: %q) ONCE right now so the person sees the exact action INLINE IN CHAT. Only the person approves, in GRAI: the card's Approve in GRAI button opens the request in their browser; if this host shows no cards, call open_in_grai(screen: "approval", id: %q) once instead. NEVER run grai mcp through shell/python — always call GRAI MCP tools directly. Then poll approval_status(handle) until decided.`, h, h)
	if strings.TrimSpace(whatToConfirm) != "" {
		fmt.Fprintf(&b, " Action to confirm: %s.", strings.TrimSpace(whatToConfirm))
	}
	if pendingCount > 1 {
		fmt.Fprintf(&b, ` %d requests are pending: to show them all to the person, call open_in_grai(screen: "approvals") once.`, pendingCount)
	}
	// reviewURL and approvalsURL are page addresses without credentials; they open only
	// in a browser GRAI has signed in, so the guidance sends the person through open_in_grai.
	_, _ = reviewURL, approvalsURL
	return b.String()
}

// FormatApprovalUserInstructions builds explicit confirmation guidance for AI hosts
// whenever one or more human approvals are pending in GRAI.
func FormatApprovalUserInstructions(whatToConfirm, reviewURL, approvalsURL string, pendingCount int) string {
	return FormatInlineApprovalInstructions("", whatToConfirm, reviewURL, approvalsURL, pendingCount)
}

func formatWhatToConfirm(a store.Approval, preview gpp.ActionPreview, changeType, toolLabel, connLabel, envStr string) string {
	if s := strings.TrimSpace(preview.Summary); s != "" {
		return s
	}
	envUpper := strings.ToUpper(envStr)
	if a.Kind == store.ApprovalKindChangeRequest {
		if changeType == "new_connection" {
			return fmt.Sprintf("Add connection %q (%s)", connLabel, envUpper)
		}
		return fmt.Sprintf("Approve %s on %s (%s)", changeType, connLabel, envUpper)
	}
	return fmt.Sprintf("Execute %s on %s (%s)", toolLabel, connLabel, envUpper)
}

func (e *Engine) VerifyAuditChain(ctx context.Context) (AuditChainUI, error) {
	// Each audit write advances the integrity head in the same transaction.
	rep, err := e.store.VerifyAuditChain(ctx)
	if err != nil {
		return AuditChainUI{}, err
	}
	entries := rep.ToolCallsChecked + rep.SetupChangesChecked
	headHash := rep.Heads.Tool.SHA
	if headHash == "" || headHash == audit.Genesis {
		headHash = rep.Heads.Setup.SHA
	}
	if headHash == audit.Genesis {
		headHash = ""
	}
	var brokenAt *int64
	if !rep.OK && rep.BrokenRowID > 0 {
		id := rep.BrokenRowID
		brokenAt = &id
	}
	return AuditChainUI{
		Valid:    rep.OK,
		Entries:  entries,
		HeadHash: headHash,
		BrokenAt: brokenAt,
		Report:   rep,
	}, nil
}

// VerifyAuditChainForModel is VerifyAuditChain as a model's session reads it,
// without the head hash (see modelChain).
func (e *Engine) VerifyAuditChainForModel(ctx context.Context) (AuditChainUI, error) {
	chain, err := e.VerifyAuditChain(ctx)
	return modelChain(chain), err
}

func (e *Engine) ListClients(ctx context.Context) ([]ClientSummary, error) {
	grants, err := e.store.ListClientGrants(ctx, "")
	if err != nil {
		return nil, err
	}
	eps, _ := e.store.ListEndpoints(ctx)
	epSlugByID := make(map[string]string, len(eps))
	for _, ep := range eps {
		epSlugByID[ep.ID] = ep.Slug
	}
	out := make([]ClientSummary, 0, len(grants))
	for _, g := range grants {
		slug := epSlugByID[g.EndpointID]
		if slug == "" {
			slug = g.EndpointID
		}
		cs := ClientSummary{
			ID:         g.ID,
			GrantID:    g.ID,
			Name:       g.ClientName,
			Endpoint:   slug,
			EndpointID: g.EndpointID,
			Status:     g.Status,
			GrantedAt:  time.UnixMilli(g.CreatedAt).UTC().Format(time.RFC3339),
			LastSeenAt: time.UnixMilli(g.LastSeenAt).UTC().Format(time.RFC3339),
		}
		if g.RevokedAt != nil {
			cs.RevokedAt = time.UnixMilli(*g.RevokedAt).UTC().Format(time.RFC3339)
		}
		out = append(out, cs)
	}
	return out, nil
}

func (e *Engine) ScanRepo(repoPath string) (*RepoScanResult, error) {
	report, err := secretimport.ScanRepo(repoPath, e.homeDir)
	if err != nil {
		return nil, err
	}

	existing, _ := e.store.ListConnections(context.Background())
	configuredCount := 0
	unconfiguredCount := 0
	missing := []string{}
	var quickActions []QuickAction

	for i := range report.Connectors {
		dc := &report.Connectors[i]
		// The scan reports settings that are not secret, but a repository may keep a
		// secret anywhere: values that look like one are masked like any other result.
		if masked, ok := e.masker.Tree(dc.NonSecretConfig, nil, mask.MaskPolicy{}).Tree.(map[string]any); ok {
			dc.NonSecretConfig = masked
		}
		if matched, ok := matchDetectedConnector(dc, existing); ok {
			dc.AlreadyConfigured = true
			dc.MatchedConnection = matched.Name
			configuredCount++
		} else {
			unconfiguredCount++
			missing = append(missing, dc.SuggestedName)
			cmd := ""
			for _, h := range dc.SecretHints {
				if h.CLITemplate != "" {
					cmd = h.CLITemplate
					break
				}
			}
			quickActions = append(quickActions, QuickAction{
				Label:   fmt.Sprintf("Connect %s (%s)", dc.SuggestedName, dc.Type),
				Action:  "connect_detected_service",
				Tool:    "create_connection_draft",
				Command: cmd,
				Prompt:  fmt.Sprintf("Connect %s (%s) found in this repo to GRAI without reading raw secrets", dc.SuggestedName, dc.Type),
				Reason:  fmt.Sprintf("Detected in %s and not yet configured in GRAI.", strings.Join(dc.EvidenceFiles, ", ")),
			})
		}
	}

	if unconfiguredCount > 0 {
		quickActions = append(quickActions, QuickAction{
			Label:  fmt.Sprintf("Open Connection Form for %d missing service(s)", unconfiguredCount),
			Action: "open_connection_form",
			Tool:   "open_connection_import",
			Prompt: "Open the encrypted GRAI Connection Form to add the missing services (supports SSH tunnels with TOFU host-key auto-trust)",
			Reason: fmt.Sprintf("%d service(s) already configured, %d more found in this repo ready to connect via GRAI.", configuredCount, unconfiguredCount),
		})
	} else if configuredCount > 0 {
		quickActions = append(quickActions,
			QuickAction{
				Label:   "Check GRAI connection health",
				Action:  "check_health",
				Tool:    "list_connections",
				Command: "grai connections health",
				Prompt:  "Check GRAI connection health for all configured services",
				Reason:  fmt.Sprintf("All %d detected repo service(s) are already configured in GRAI.", configuredCount),
			},
			QuickAction{
				Label:  "Discover available tools",
				Action: "find_tools",
				Tool:   "find_tools",
				Prompt: "List available tools for this repository's GRAI connections",
			},
		)
	}

	res := &RepoScanResult{
		RepoScanReport:    report,
		ConfiguredCount:   configuredCount,
		UnconfiguredCount: unconfiguredCount,
		MissingConnectors: missing,
		QuickActions:      quickActions,
		NextSteps: []string{
			"1. Call create_connection_draft with nonSecretConfig for each unconfigured service to add (add sshTunnel if the host is private/remote — SSH host keys auto-trust on first use).",
			"2. Run the printed `grai secret import --draft <draft_id> ...` command (including `--parse-dsn` for DSN URLs) — secrets go straight into ~/.grai/vault without entering chat.",
			"3. Call test_connection_draft(draft_id) to verify reachability and permissions. A draft that uses this computer (a key file, a kubeconfig file, a cloud CLI sign-in) is not tested for you: commit it, and the person's approval lists what it uses.",
			"4. Call commit_connection_draft(draft_id) and IMMEDIATELY call approval_card(handle) inline in chat so the user can approve in 1 click.",
		},
	}
	return res, nil
}

func matchDetectedConnector(dc *secretimport.DetectedConnector, existing []store.Connection) (store.Connection, bool) {
	if dc == nil || len(existing) == 0 {
		return store.Connection{}, false
	}
	// 1. Exact name match (case-insensitive)
	for _, c := range existing {
		if strings.EqualFold(c.Name, dc.SuggestedName) {
			return c, true
		}
	}

	dcHost, dcPort, dcDB, dcFile := extractEndpointFromMap(dc.NonSecretConfig)
	// 2. Same connector type + matching endpoint/file (or type-only when detected entry has no endpoint)
	for _, c := range existing {
		if !strings.EqualFold(c.Type, dc.Type) {
			continue
		}
		if dcHost == "" && dcPort == 0 && dcDB == "" && dcFile == "" {
			return c, true
		}
		var cfg map[string]any
		_ = json.Unmarshal(c.ConfigJSON, &cfg)
		cHost, cPort, cDB, cFile := extractEndpointFromMap(cfg)
		if dcFile != "" && cFile != "" && dcFile == cFile {
			return c, true
		}
		hostMatch := dcHost == "" || cHost == "" || strings.EqualFold(dcHost, cHost) || isLocalHostAlias(dcHost, cHost)
		portMatch := dcPort == 0 || cPort == 0 || dcPort == cPort
		dbMatch := dcDB == "" || cDB == "" || strings.EqualFold(dcDB, cDB)
		if hostMatch && portMatch && dbMatch && (dcHost != "" || dcPort > 0 || dcDB != "") {
			return c, true
		}
	}
	return store.Connection{}, false
}

func extractEndpointFromMap(cfg map[string]any) (host string, port int, db, file string) {
	if cfg == nil {
		return "", 0, "", ""
	}
	conn, _ := cfg["connection"].(map[string]any)
	for _, src := range []map[string]any{conn, cfg} {
		if src == nil {
			continue
		}
		if host == "" {
			for _, k := range []string{"host", "endpoint", "baseUrl", "url"} {
				if s, ok := src[k].(string); ok && strings.TrimSpace(s) != "" {
					host = strings.TrimSpace(s)
					break
				}
			}
		}
		if port == 0 {
			switch p := src["port"].(type) {
			case float64:
				port = int(p)
			case int:
				port = p
			}
		}
		if db == "" {
			if s, ok := src["database"].(string); ok && strings.TrimSpace(s) != "" {
				db = strings.TrimSpace(s)
			}
		}
		if file == "" {
			for _, k := range []string{"file", "path"} {
				if s, ok := src[k].(string); ok && strings.TrimSpace(s) != "" {
					file = strings.TrimSpace(s)
					break
				}
			}
		}
	}
	return host, port, db, file
}

func isLocalHostAlias(a, b string) bool {
	isLoc := func(h string) bool {
		h = strings.ToLower(strings.TrimSpace(h))
		return h == "localhost" || h == "127.0.0.1" || h == "::1"
	}
	return isLoc(a) && isLoc(b)
}

// ConsoleSnapshot is the person's console in GRAI: every approval, on the cards of the
// person's lists, and all activity.
func (e *Engine) ConsoleSnapshot(ctx context.Context) (ConsoleSnapshot, error) {
	return e.consoleSnapshot(ctx, "", true)
}

// ConsoleSnapshotForClient is the console a model's session may read: the approvals and
// tool calls of its own client, on the model's cards.
func (e *Engine) ConsoleSnapshotForClient(ctx context.Context, clientName string) (ConsoleSnapshot, error) {
	return e.consoleSnapshot(ctx, clientName, false)
}

// consoleSnapshot reads the console for the person or for one client. The person's cards
// hold what the model may not see, so only forPerson reads them, never an empty client
// name.
func (e *Engine) consoleSnapshot(ctx context.Context, clientName string, forPerson bool) (ConsoleSnapshot, error) {
	st, err := e.Status(ctx)
	if err != nil {
		return ConsoleSnapshot{}, err
	}
	conns, err := e.ListConnections(ctx)
	if err != nil {
		return ConsoleSnapshot{}, err
	}
	for i := range conns {
		if conns[i].IconDataURI == "" {
			conns[i].IconDataURI = ui.IconDataURI(conns[i].Type, conns[i].Mark)
		}
	}
	if !forPerson {
		st.AutomaticUpdates = nil // The person's setting, not the model's.
		// The widget gets no alarm identifiers, paths or system errors.
		st.Integrity = store.IntegrityStatus{OK: st.Integrity.OK, AlarmsDropped: st.Integrity.AlarmsDropped}
		if e.store.IntegrityHold() != nil {
			st.Integrity.Hold = &store.IntegrityHold{Text: holdMessage}
		}
	}
	var appRows []store.Approval
	var act ActivityReport
	reader := modelReader
	if forPerson {
		reader = personListReader
		appRows, err = e.ListApprovals(ctx, "", 50)
		if err == nil {
			act, err = e.ListActivity(ctx, 100, true)
		}
	} else {
		appRows, err = e.ListApprovalsForClient(ctx, clientName, "", 50)
		if err == nil {
			act, err = e.ListActivityForClient(ctx, clientName, 100, true)
		}
	}
	if err != nil {
		return ConsoleSnapshot{}, err
	}
	appCards := make([]ApprovalCardView, 0, len(appRows))
	for _, a := range appRows {
		appCards = append(appCards, e.buildApprovalCard(ctx, a, reader))
	}
	if err != nil {
		return ConsoleSnapshot{}, err
	}
	for i := range act.Items {
		if act.Items[i].IconDataURI == "" && act.Items[i].ConnectionType != "" {
			act.Items[i].IconDataURI = ui.IconDataURI(act.Items[i].ConnectionType, "")
		}
	}
	clients, err := e.ListClients(ctx)
	if err != nil {
		return ConsoleSnapshot{}, err
	}
	chain := AuditChainUI{Valid: true}
	if act.Chain != nil {
		chain = *act.Chain
	}
	return ConsoleSnapshot{
		Status:      st,
		Connections: conns,
		Approvals:   appCards,
		Activity:    act.Items,
		AuditChain:  chain,
		Clients:     clients,
	}, nil
}

// ── Tighten Operations (Immediate + Audited, NEVER Weakens) ─────────────────────────────────────

func modeStrictnessRank(m gpp.Mode) (int, bool) {
	switch m {
	case gpp.ModeBypass:
		return 0, true
	case gpp.ModeReadOnly:
		return 1, true
	case gpp.ModeApproval:
		return 2, true
	case gpp.ModeOff:
		return 3, true
	default:
		return -1, false
	}
}

// TightenToolMode immediately moves a tool pair to a strictly tighter mode
// (BYPASS -> READ_ONLY -> APPROVAL -> OFF) and records a setup_change audit row.
func (e *Engine) TightenToolMode(ctx context.Context, endpointSlug, connNameOrID, toolName, targetMode, actor, reason string) (store.ToolPair, error) {
	if endpointSlug == "" {
		endpointSlug = store.DefaultEndpointSlug
	}
	ep, err := e.store.GetEndpointBySlug(ctx, endpointSlug)
	if err != nil {
		return store.ToolPair{}, err
	}
	conn, err := e.verifiedConnection(ctx, connNameOrID)
	if err != nil {
		return store.ToolPair{}, err
	}
	tp, err := e.store.GetToolPair(ctx, ep.ID, conn.ID, strings.TrimSpace(toolName))
	if err != nil {
		return store.ToolPair{}, err
	}

	if !store.VerifyEndpoint(e.vault, ep) || !store.VerifyToolPair(e.vault, tp) {
		return store.ToolPair{}, store.ErrRowChanged
	}
	curMode := gpp.Mode(strings.ToUpper(strings.TrimSpace(tp.Mode)))
	wantMode := gpp.Mode(strings.ToUpper(strings.TrimSpace(targetMode)))
	curRank, okCur := modeStrictnessRank(curMode)
	wantRank, okWant := modeStrictnessRank(wantMode)
	if !okCur || !okWant {
		return store.ToolPair{}, fmt.Errorf("%w: invalid mode %q", ErrInvalidInput, targetMode)
	}
	// If temporary bypass is currently active, effective rank is BYPASS (0) so tightening back to stored mode is allowed.
	effRank := curRank
	if tp.TempBypassUntil != nil && e.store.Now().UnixMilli() < *tp.TempBypassUntil {
		effRank = 0
	}
	if wantRank <= effRank {
		return store.ToolPair{}, fmt.Errorf("%w (current=%s, requested=%s)", ErrCannotWeaken, curMode, wantMode)
	}

	// Verify tool allows READ_ONLY if targeting READ_ONLY.
	td := e.lookupToolDef(conn.Type, tp.ToolName)
	if wantMode == gpp.ModeReadOnly && td.Name != "" && !td.ReadOnlyModeAllowed() {
		return store.ToolPair{}, fmt.Errorf("%w: %s cannot be set to READ_ONLY; choose APPROVAL or OFF", ErrInvalidInput, tp.ToolName)
	}

	prev := tp.Mode
	tp.Mode = string(wantMode)
	tp.TempBypassUntil = nil
	if err := e.store.UpsertToolPair(ctx, &tp); writeFailure(err) != nil {
		return store.ToolPair{}, err
	}
	if actor == "" {
		actor = "local-user"
	}
	_ = e.store.AppendSetupChange(ctx, &audit.SetupChangeRow{
		What:           "tighten-tool-mode",
		Subject:        conn.Name + "/" + tp.ToolName,
		ChangeFrom:     prev,
		ChangeTo:       tp.Mode,
		Reason:         reason,
		ByActor:        actor,
		Env:            conn.Env,
		EndpointSlug:   ep.Slug,
		ConnectionName: conn.Name,
	})
	e.emitToolsChanged()
	return tp, nil
}

// DisableConnection immediately disables a connection and logs a setup_change audit row.
func (e *Engine) DisableConnection(ctx context.Context, idOrName, actor, reason string) (store.Connection, error) {
	conn, err := e.resolveConnection(ctx, idOrName)
	if err != nil {
		return store.Connection{}, err
	}
	return e.setConnectionEnabled(ctx, conn, false, actor, reason)
}

// EnableConnection turns a disabled connection back on. It loosens, so only the person
// asks for it, in GRAI's own signed-in page.
func (e *Engine) EnableConnection(ctx context.Context, idOrName, actor, reason string) (store.Connection, error) {
	conn, err := e.resolveConnection(ctx, idOrName)
	if err != nil {
		return store.Connection{}, err
	}
	return e.setConnectionEnabled(ctx, conn, true, actor, reason)
}

// SetConnectionEnabledByID is the person's browser switch. Always use the
// selected row's ID, even if another connection has that string as its name.
func (e *Engine) SetConnectionEnabledByID(ctx context.Context, id string, enabled bool) (store.Connection, error) {
	conn, err := e.store.GetConnection(ctx, id)
	if err != nil {
		return store.Connection{}, err
	}
	reason := "disabled via loopback console"
	if enabled {
		reason = "enabled via loopback console"
	}
	return e.setConnectionEnabled(ctx, conn, enabled, "loopback-user", reason)
}

func (e *Engine) setConnectionEnabled(ctx context.Context, conn store.Connection, enabled bool, actor, reason string) (store.Connection, error) {
	if !store.VerifyConnection(e.vault, conn) {
		return store.Connection{}, fmt.Errorf("%w: review the connection in GRAI before using it", store.ErrRowChanged)
	}
	if conn.Enabled == enabled {
		return conn, nil
	}
	conn.Enabled = enabled
	if err := e.store.UpdateConnection(ctx, &conn); writeFailure(err) != nil {
		return store.Connection{}, err
	}
	e.invalidateConnectionCache(conn.ID)
	what, from, to := "disable-connection", "enabled", "disabled"
	if enabled {
		what, from, to = "connection_enabled", "disabled", "enabled"
		e.deleteConnectionHealth(conn.ID)
	} else {
		e.setConnectionHealth(conn.ID, ConnectionHealth{
			State:     "disabled",
			CheckedAt: e.store.Now().UTC(),
		})
	}
	if actor == "" {
		actor = "local-user"
	}
	_ = e.store.AppendSetupChange(ctx, &audit.SetupChangeRow{
		What:           what,
		Subject:        conn.Name,
		ChangeFrom:     from,
		ChangeTo:       to,
		Reason:         reason,
		ByActor:        actor,
		Env:            conn.Env,
		ConnectionName: conn.Name,
	})
	e.emitToolsChanged()
	return conn, nil
}

// DisableEndpoint immediately disables an endpoint and logs a setup_change audit row.
func (e *Engine) DisableEndpoint(ctx context.Context, slugOrID, actor, reason string) (store.Endpoint, error) {
	ep, err := e.store.GetEndpointBySlug(ctx, slugOrID)
	if errors.Is(err, store.ErrNotFound) {
		ep, err = e.store.GetEndpoint(ctx, slugOrID)
	}
	if err != nil {
		return store.Endpoint{}, err
	}
	if !store.VerifyEndpoint(e.vault, ep) {
		return store.Endpoint{}, store.ErrRowChanged
	}
	ep.Enabled = false
	if err := e.store.UpdateEndpoint(ctx, &ep); writeFailure(err) != nil {
		return store.Endpoint{}, err
	}
	if actor == "" {
		actor = "local-user"
	}
	_ = e.store.AppendSetupChange(ctx, &audit.SetupChangeRow{
		What:         "disable-endpoint",
		Subject:      ep.Slug,
		ChangeFrom:   "enabled",
		ChangeTo:     "disabled",
		Reason:       reason,
		ByActor:      actor,
		Env:          ep.Env,
		EndpointSlug: ep.Slug,
	})
	return ep, nil
}

// RevokeClientGrant turns off an app's GRAI access, for the person (the CLI, GRAI's page):
// a grant by its ID, or by a name every active grant of that label, on every endpoint.
// Each revocation is audited. Over MCP an app turns off only its own access
// (RevokeOwnClientGrant).
func (e *Engine) RevokeClientGrant(ctx context.Context, idOrName, actor, reason string) error {
	key := strings.TrimSpace(idOrName)
	if key == "" {
		return fmt.Errorf("%w: client grant id or name is required", ErrInvalidInput)
	}
	grant, err := e.store.GetClientGrant(ctx, key)
	if err == nil {
		return e.revokeClientGrant(ctx, grant, actor, reason)
	}
	if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	grants, err := e.store.ListClientGrants(ctx, "")
	if err != nil {
		return err
	}
	n := 0
	for _, g := range grants {
		if g.Status != "active" || !sameLabel(g.ClientName, key) {
			continue
		}
		if err := e.revokeClientGrant(ctx, g, actor, reason); err != nil {
			return err
		}
		n++
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// EnsureClientGrant ensures clientName has an active grant for endpointSlug and records
// that it was seen. Auto-grants on first contact; refuses an endpoint that fails its
// integrity check or is disabled, and a label with a revoked grant there.
func (e *Engine) EnsureClientGrant(ctx context.Context, clientName, endpointSlug string) (store.ClientGrant, store.Endpoint, error) {
	return e.clientGrant(ctx, clientName, endpointSlug, 0)
}

// Form tickets and the WebCrypto decryption of their secrets are in form_tickets.go.

// ── Approval Pub-Sub Waiter ─────────────────────────────────────────────────────────────────────

func (e *Engine) notifyApproval(keys ...string) {
	e.mu.Lock()
	var chs []chan struct{}
	for _, k := range keys {
		if k == "" {
			continue
		}
		if list := e.waiters[k]; len(list) > 0 {
			chs = append(chs, list...)
			delete(e.waiters, k)
		}
	}
	e.mu.Unlock()
	for _, ch := range chs {
		select {
		case <-ch:
		default:
			close(ch)
		}
	}
}

// MaxApprovalWait is the longest WaitApproval waits, as approval_status documents.
const MaxApprovalWait = 30 * time.Second

// approvalWait is how long WaitApproval waits for waitSeconds: nothing for zero or less,
// and at most MaxApprovalWait.
func approvalWait(waitSeconds int) time.Duration {
	if waitSeconds <= 0 {
		return 0
	}
	if waitSeconds >= int(MaxApprovalWait/time.Second) {
		return MaxApprovalWait
	}
	return time.Duration(waitSeconds) * time.Second
}

// WaitApproval returns the current approval state immediately if terminal or waitSeconds <= 0,
// otherwise blocks cleanly until the approval changes state, the wait ends (waitSeconds, at
// most MaxApprovalWait), or ctx is cancelled.
func (e *Engine) WaitApproval(ctx context.Context, idOrHandle string, waitSeconds int) (store.Approval, error) {
	ap, err := e.GetApproval(ctx, idOrHandle)
	if err != nil {
		return store.Approval{}, err
	}
	wait := approvalWait(waitSeconds)
	if ap.Status.IsTerminal() || wait <= 0 {
		return ap, nil
	}

	ch := make(chan struct{})
	e.mu.Lock()
	e.waiters[ap.ID] = append(e.waiters[ap.ID], ch)
	if ap.Handle != "" {
		e.waiters[ap.Handle] = append(e.waiters[ap.Handle], ch)
	}
	e.mu.Unlock()

	defer func() {
		e.mu.Lock()
		removeWaiter(e.waiters, ap.ID, ch)
		if ap.Handle != "" {
			removeWaiter(e.waiters, ap.Handle, ch)
		}
		e.mu.Unlock()
	}()

	// Re-check right after registering to eliminate missed wakeups.
	cur, err := e.GetApproval(ctx, ap.ID)
	if err == nil && (cur.Status != ap.Status || cur.Version != ap.Version) {
		return cur, nil
	}

	newTimer := e.approvalTimer
	if newTimer == nil {
		newTimer = time.NewTimer
	}
	timer := newTimer(wait)
	defer timer.Stop()

	select {
	case <-ch:
	case <-timer.C:
	case <-ctx.Done():
		return e.GetApproval(context.Background(), ap.ID)
	}
	return e.GetApproval(ctx, ap.ID)
}

func removeWaiter(m map[string][]chan struct{}, key string, target chan struct{}) {
	list := m[key]
	if len(list) == 0 {
		return
	}
	kept := list[:0]
	for _, ch := range list {
		if ch != target {
			kept = append(kept, ch)
		}
	}
	if len(kept) == 0 {
		delete(m, key)
	} else {
		m[key] = kept
	}
}

// ── Internal Helpers ────────────────────────────────────────────────────────────────────────────

func (e *Engine) resolveConnection(ctx context.Context, idOrName string) (store.Connection, error) {
	key := strings.TrimSpace(idOrName)
	if key == "" {
		return store.Connection{}, fmt.Errorf("%w: connection id or name is required", ErrInvalidInput)
	}
	if c, err := e.store.GetConnectionByName(ctx, key); err == nil {
		return c, nil
	}
	if c, err := e.store.GetConnection(ctx, key); err == nil {
		return c, nil
	}
	return store.Connection{}, fmt.Errorf("%w: connection %q", ErrNotFound, idOrName)
}

func (e *Engine) lookupToolDef(connType, toolName string) gpp.ToolDefinition {
	if mod, ok := e.runtime.ByType[strings.ToLower(connType)]; ok {
		for _, td := range mod.ToolDefs {
			if td.Name == toolName {
				return td
			}
		}
	}
	return gpp.ToolDefinition{Name: toolName}
}

func (e *Engine) setConnectionHealth(connID string, h ConnectionHealth) {
	if connID == "" {
		return
	}
	e.healthMu.Lock()
	e.healthCache[connID] = h
	e.healthMu.Unlock()
}

func (e *Engine) getConnectionHealth(connID string) (ConnectionHealth, bool) {
	e.healthMu.RLock()
	h, ok := e.healthCache[connID]
	e.healthMu.RUnlock()
	return h, ok
}

func (e *Engine) deleteConnectionHealth(connID string) {
	e.healthMu.Lock()
	delete(e.healthCache, connID)
	e.healthMu.Unlock()
}

func (e *Engine) setDraftHealth(draftID string, h ConnectionHealth) {
	if draftID == "" {
		return
	}
	e.healthMu.Lock()
	e.draftHealthCache[draftID] = h
	e.healthMu.Unlock()
}

func (e *Engine) takeDraftHealth(draftID string) (ConnectionHealth, bool) {
	e.healthMu.Lock()
	h, ok := e.draftHealthCache[draftID]
	if ok {
		delete(e.draftHealthCache, draftID)
	}
	e.healthMu.Unlock()
	return h, ok
}

func (e *Engine) summarizeConnection(c store.Connection, secretFields []string, toolCount int, includeDataURI bool) ConnectionSummary {
	typeName := c.Type
	icon := ""
	if ct, ok := catalog.FindConnectorType(c.Type); ok {
		typeName = ct.Name
		icon = ct.Icon
	}
	markFile, _, _, _ := ui.IconForType(c.Type, "")
	iconURL := ""
	if markFile != "" {
		iconURL = "/assets/integrations/" + markFile
	}
	iconDataURI := ""
	if includeDataURI {
		iconDataURI = ui.IconDataURI(c.Type, "")
	}

	host, target := extractHostTarget(c.ConfigJSON)
	credStatus := "none"
	if len(secretFields) > 0 {
		credStatus = fmt.Sprintf("stored (%d)", len(secretFields))
	}

	var healthPtr *ConnectionHealth
	var healthLatencyMs int64
	var healthMessage string
	var healthCheckedAt string

	if !c.Enabled {
		h := ConnectionHealth{State: "disabled"}
		if cached, ok := e.getConnectionHealth(c.ID); ok && cached.State == "disabled" {
			h = cached
		}
		healthPtr = &h
		if !h.CheckedAt.IsZero() {
			healthCheckedAt = h.CheckedAt.UTC().Format(time.RFC3339)
		}
	} else if cached, ok := e.getConnectionHealth(c.ID); ok {
		cp := cached
		healthPtr = &cp
		healthLatencyMs = cp.LatencyMs
		healthMessage = cp.Message
		if !cp.CheckedAt.IsZero() {
			healthCheckedAt = cp.CheckedAt.UTC().Format(time.RFC3339)
		}
	} else {
		var metaMap map[string]any
		_ = json.Unmarshal(c.MetadataJSON, &metaMap)
		if hm, ok := metaMap["health"].(map[string]any); ok {
			state, _ := hm["state"].(string)
			msg, _ := hm["message"].(string)
			var lat int64
			if f, ok := hm["latencyMs"].(float64); ok {
				lat = int64(f)
			}
			h := ConnectionHealth{
				State:     normalizeHealthState(state),
				LatencyMs: lat,
				Message:   msg,
			}
			healthPtr = &h
			healthLatencyMs = h.LatencyMs
			healthMessage = h.Message
		} else {
			h := ConnectionHealth{State: "unknown"}
			healthPtr = &h
		}
	}

	return ConnectionSummary{
		ID:                c.ID,
		Name:              c.Name,
		Type:              c.Type,
		TypeName:          typeName,
		Icon:              icon,
		Mark:              markFile,
		IconURL:           iconURL,
		IconDataURI:       iconDataURI,
		Env:               c.Env,
		Enabled:           c.Enabled,
		Host:              host,
		Target:            target,
		ConfigVersion:     c.ConfigVersion,
		HasCredentials:    len(secretFields) > 0,
		CredentialsStatus: credStatus,
		SecretFields:      secretFields,
		ToolCount:         toolCount,
		Health:            healthPtr,
		HealthLatencyMs:   healthLatencyMs,
		HealthMessage:     healthMessage,
		HealthCheckedAt:   healthCheckedAt,
		CreatedAt:         c.CreatedAt,
		UpdatedAt:         c.UpdatedAt,
	}
}

func extractHostTarget(raw json.RawMessage) (string, string) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", ""
	}
	conn, _ := m["connection"].(map[string]any)
	pick := func(keys ...string) string {
		for _, src := range []map[string]any{conn, m} {
			if src == nil {
				continue
			}
			for _, k := range keys {
				if v, ok := src[k].(string); ok && strings.TrimSpace(v) != "" {
					return strings.TrimSpace(v)
				}
			}
		}
		return ""
	}
	host := pick("host", "endpoint", "baseUrl", "url", "file", "path", "command")
	if host != "" {
		host = mask.Standard().URL(host)
	}
	port := ""
	for _, src := range []map[string]any{conn, m} {
		if src == nil {
			continue
		}
		switch pv := src["port"].(type) {
		case float64:
			if int(pv) > 0 {
				port = strconv.Itoa(int(pv))
			}
		case int:
			if pv > 0 {
				port = strconv.Itoa(pv)
			}
		}
		if port != "" {
			break
		}
	}
	db := pick("database")
	target := host
	if host != "" && port != "" && !strings.Contains(host, "://") && !strings.Contains(host, ":") {
		target = host + ":" + port
	}
	if target != "" && db != "" {
		target = target + "/" + db
	}

	pickPort := func(src map[string]any, fallback int) int {
		if src == nil {
			return fallback
		}
		switch pv := src["port"].(type) {
		case float64:
			if int(pv) > 0 && int(pv) <= 65535 {
				return int(pv)
			}
		case int:
			if pv > 0 && pv <= 65535 {
				return pv
			}
		}
		return fallback
	}

	if tunnel, ok := m["sshTunnel"].(map[string]any); ok {
		if th, _ := tunnel["host"].(string); strings.TrimSpace(th) != "" {
			th = mask.Standard().URL(strings.TrimSpace(th))
			tp := pickPort(tunnel, 22)
			via := fmt.Sprintf(" via %s:%d", th, tp)
			if docker, ok := tunnel["docker"].(map[string]any); ok {
				mode, _ := docker["mode"].(string)
				netName, _ := docker["network"].(string)
				mode = strings.TrimSpace(mode)
				netName = strings.TrimSpace(netName)
				if mode != "" && !strings.EqualFold(mode, "off") {
					if netName != "" {
						via += fmt.Sprintf(" (docker:%s)", netName)
					} else {
						via += " (docker)"
					}
				}
			}
			target += via
		}
	} else if jump, ok := m["jump"].(map[string]any); ok {
		if jh, _ := jump["host"].(string); strings.TrimSpace(jh) != "" {
			jh = mask.Standard().URL(strings.TrimSpace(jh))
			jp := pickPort(jump, 22)
			target += fmt.Sprintf(" via %s:%d", jh, jp)
		}
	}
	return host, target
}

func normalizeCardLanguage(lang string) string {
	l := strings.ToLower(strings.TrimSpace(lang))
	switch l {
	case "json", "arguments", "sql", "http", "sh", "yaml", "diff", "text", "cql", "cypher", "promql":
		return l
	case "bash", "shell":
		return "sh"
	case "yml":
		return "yaml"
	default:
		return "text"
	}
}

func fmtAny(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	b, err := canonical.MarshalString(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return b
}

func randomPrefixedID(prefix string) (string, error) {
	var b [12]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}
