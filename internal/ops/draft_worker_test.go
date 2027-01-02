package ops

import (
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
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/worker"
)

// fakeWorkerName names the copy of this test binary that runs as the native
// worker of a packaged module "go-fake", which serves the prometheus type. The
// core starts workers with a minimal environment, so the copy knows its role
// by its name.
const fakeWorkerName = "grai-ops-fake-worker"

// fakeWorkerTools are the tools of the fake worker and of its manifest.
const fakeWorkerTools = `[{"name":"fake_read","description":"Searches the fake records.","nature":"READ","inputSchema":{"type":"object"}},{"name":"fake_write","description":"Writes nothing.","nature":"MUTATION","inputSchema":{"type":"object"}}]`

// fakeWorkerTypes is the fake worker's type list.
const fakeWorkerTypes = `[{"id":"prometheus","capabilities":["prepare"],"tools":` + fakeWorkerTools + `}]`

// fakeRecords is what fake_read searches. The secret is put together here, so that no
// scanner takes it for a key.
const (
	fakeSecret  = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
	fakeRecords = `[{"customer":"anna@shop.example","buyer":"Anna Berg"},{"note":"key ` + fakeSecret + `"},{"note":"done"}]`
)

var fakeWorkerCopy struct {
	once sync.Once
	dir  string
	path string
	err  error
}

// fakeWedged is set in a fake worker whose call went "wedged".
var fakeWedged atomic.Bool

func TestMain(m *testing.M) {
	if strings.HasPrefix(filepath.Base(os.Args[0]), fakeWorkerName) {
		worker.Serve(fakeWorkerTypes, map[string]worker.Driver{"prometheus": fakeDriver()})
		if fakeWedged.Load() {
			// A worker wedged in its driver does not end with its input.
			time.Sleep(time.Hour)
		}
		os.Exit(0)
	}
	code := m.Run()
	if fakeWorkerCopy.dir != "" {
		_ = os.RemoveAll(fakeWorkerCopy.dir)
	}
	os.Exit(code)
}

// fakeDriver answers every call with the worker's process ID, after doing
// what the configuration's "mode" says: "panic" crashes as a driver goroutine
// that panics, "cap" ends as a worker at its memory cap, "oom" as the Go
// runtime out of memory, "stuck" never answers, and "wedged" never answers
// and outlives the end of its input. In the mode "mask" it answers with the
// records as the daemon masks them instead. fake_read returns the masked records
// that hold its "query", and fake_write shows the person the masked records.
func fakeDriver() worker.Driver {
	pid := "pid" + strconv.Itoa(os.Getpid())
	act := func(raw json.RawMessage) {
		var cfg struct{ Mode string }
		_ = json.Unmarshal(raw, &cfg)
		switch cfg.Mode {
		case "panic":
			go func() { panic("fake driver crash") }()
			time.Sleep(time.Hour)
		case "cap":
			_, _ = os.Stderr.WriteString(gpp.WorkerMemoryCapLine + " the worker held more than 512 MiB and stopped.\n")
			os.Exit(gpp.WorkerMemoryCapExitCode)
		case "oom":
			var dump bytes.Buffer
			dump.WriteString("fatal error: out of memory\n\n")
			for i := 1; dump.Len() < 300<<10; i++ {
				fmt.Fprintf(&dump, "goroutine %d [running]:\nexample.com/driver.read()\n\t/src/driver.go:%d +0x1f4\n\n", i, i)
			}
			_, _ = os.Stderr.Write(dump.Bytes())
			os.Exit(2)
		case "stuck":
			time.Sleep(time.Hour)
		case "wedged":
			fakeWedged.Store(true)
			time.Sleep(time.Hour)
		}
	}
	details := func(key string, v any) json.RawMessage {
		raw, _ := json.Marshal(map[string]any{key: v, "discoveryComplete": true})
		return raw
	}
	masked := func(ctx context.Context, s worker.Session) []json.RawMessage {
		var records []json.RawMessage
		tree, err := s.Mask(ctx, json.RawMessage(fakeRecords))
		if err != nil || json.Unmarshal(tree, &records) != nil {
			return []json.RawMessage{json.RawMessage(`"not masked"`)}
		}
		return records
	}
	answer := func(ctx context.Context, s worker.Session, c gpp.ConnectionConfig) string {
		act(c.Config)
		if strings.Contains(string(c.Config), `"mask"`) {
			all, _ := json.Marshal(masked(ctx, s))
			return string(all)
		}
		return pid
	}
	return worker.Driver{
		Tools: []string{"fake_read", "fake_write"},
		Classify: func(p gpp.ClassifyParams) gpp.Classification {
			if p.Call.Tool == "fake_write" {
				return gpp.Classification{Kind: gpp.ClassificationMutation}
			}
			return gpp.Classification{Kind: gpp.ClassificationRead}
		},
		Preview: func(gpp.DescribeActionParams) gpp.ActionPreview { return gpp.ActionPreview{} },
		Prepare: func(ctx context.Context, s worker.Session, p gpp.PrepareParams) (gpp.PreparedAction, error) {
			return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &gpp.ActionPreview{Kind: "TEXT", Text: answer(ctx, s, p.Connection), Payload: json.RawMessage(`{}`)}}, nil
		},
		Execute: func(ctx context.Context, s worker.Session, p gpp.ExecuteParams) (gpp.ToolResult, error) {
			var args struct{ Query string }
			_ = json.Unmarshal(p.Arguments, &args)
			found := []string{}
			for _, record := range masked(ctx, s) {
				if strings.Contains(string(record), args.Query) {
					found = append(found, string(record))
				}
			}
			out, err := json.Marshal(map[string]any{"records": found})
			return gpp.ToolResult{StructuredContent: out}, err
		},
		Test: func(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.TestResult {
			return gpp.TestResult{OK: true, Identity: answer(ctx, s, p.Connection)}
		},
		Health: func(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.HealthResult {
			return gpp.HealthResult{State: "healthy", Message: answer(ctx, s, p.Connection)}
		},
		Suggest: func(ctx context.Context, s worker.Session, p gpp.SuggestParams) gpp.Suggestions {
			return gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}, Notes: []string{answer(ctx, s, p.Connection)}}
		},
		DiscoverDatabases: func(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.TestResult {
			return gpp.TestResult{OK: true, Details: details("databases", []string{answer(ctx, s, p.Connection)})}
		},
		DiscoverProjects: func(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.TestResult {
			return gpp.TestResult{OK: true, Details: details("projects", []string{answer(ctx, s, p.Connection)})}
		},
		BrowseFiles: func(ctx context.Context, s worker.Session, p gpp.BrowseFilesParams) gpp.TestResult {
			return gpp.TestResult{OK: true, Details: details("entries", []map[string]any{{"name": answer(ctx, s, p.Connection), "type": "file"}})}
		},
	}
}

// newFakeWorkerEngine opens an engine whose packaged runtime holds only the
// native module "go-fake" for the prometheus type, already activated.
func newFakeWorkerEngine(t *testing.T) *Engine {
	t.Helper()
	fakeWorkerCopy.once.Do(func() {
		self, err := os.Executable()
		if err == nil {
			fakeWorkerCopy.dir, err = os.MkdirTemp("", "grai-ops-worker-")
		}
		if err != nil {
			fakeWorkerCopy.err = err
			return
		}
		name := fakeWorkerName
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		fakeWorkerCopy.path = filepath.Join(fakeWorkerCopy.dir, name)
		fakeWorkerCopy.err = copyFile(self, fakeWorkerCopy.path)
	})
	if fakeWorkerCopy.err != nil {
		t.Fatal(fakeWorkerCopy.err)
	}
	raw, err := os.ReadFile(fakeWorkerCopy.path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	manifest, _ := json.Marshal(map[string]any{
		"manifestVersion": 1, "id": "go-fake", "version": "1.0.0", "name": "Fake",
		"types": []map[string]any{{
			"id": "prometheus", "name": "Prometheus", "capabilities": []string{"prepare"},
			"configSchema": map[string]any{"type": "object", "properties": map[string]any{"mode": map[string]any{"type": "string"}}},
			"tools":        json.RawMessage(fakeWorkerTools),
		}},
	})
	fake := packages.Asset{
		ID: "go-fake", File: "go-fake.gz", Name: filepath.Base(fakeWorkerCopy.path),
		SHA256: digest, RawSHA256: digest, Size: 1, RawSize: int64(len(raw)),
		Platform: runtime.GOOS + "-" + runtime.GOARCH, Manifest: manifest,
	}
	unused := strings.Repeat("0", 64)
	host := packages.Asset{ID: "plugin-host", File: "plugin-host.jar.gz", Name: "plugin-host.jar", SHA256: unused, RawSHA256: unused, Size: 1, RawSize: 1}

	e := newTestEngine(t)
	active := packages.ActivePath(e.homeDir, fake)
	if err := os.MkdirAll(filepath.Dir(active), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(filepath.Dir(active)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := copyFile(fakeWorkerCopy.path, active); err != nil {
		t.Fatal(err)
	}
	rt, err := packagedRuntime(e.homeDir, packages.Index{Assets: []packages.Asset{host, fake}})
	if err != nil {
		t.Fatal(err)
	}
	e.runtime = rt
	return e
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// useLifetime gives the engine a host manager whose disposable workers live
// at most d.
func useLifetime(t *testing.T, e *Engine, d time.Duration) {
	t.Helper()
	old := e.hosts
	old.ShutdownAll(context.Background())
	e.hosts = gpp.NewHostManager(gpp.HostManagerConfig{GraiHome: e.homeDir, DisableSandbox: true, LogLevel: "warn", DisposableLifetime: d}, old.Registry())
}

func fakeDraft(t *testing.T, e *Engine, name, mode string) string {
	t.Helper()
	d, err := e.CreateDraft(t.Context(), CreateDraftRequest{Name: name, Type: "prometheus", Env: "dev", Config: map[string]any{"mode": mode}})
	if err != nil {
		t.Fatal(err)
	}
	return d.ID
}

func fakeConnection(t *testing.T, e *Engine, name, mode string) string {
	t.Helper()
	res, err := e.CommitDraft(t.Context(), CommitDraftRequest{DraftID: fakeDraft(t, e, name, mode), DirectHuman: true, Actor: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return res.Connection.ID
}

// processRuns reports whether a process runs. On Windows, finding a process
// that ended fails.
func processRuns(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		_ = p.Release()
		return true
	}
	return p.Signal(syscall.Signal(0)) == nil
}

// pidAlive reports whether a worker's process still runs.
func pidAlive(t *testing.T, pid string) bool {
	t.Helper()
	n, err := strconv.Atoi(strings.TrimPrefix(pid, "pid"))
	if err != nil {
		t.Fatalf("not a worker's process ID: %q", pid)
	}
	return processRuns(n)
}

// TestDraftCallsRunOnDisposableWorkers runs every kind of call on unsaved
// settings, by a model and by a person, next to a saved connection's tests and
// health checks: each draft call has a worker process of its own that is gone
// once the call returns, and the saved connection keeps one shared worker.
func TestDraftCallsRunOnDisposableWorkers(t *testing.T) {
	e := newFakeWorkerEngine(t)
	ctx := t.Context()
	connID := fakeConnection(t, e, "saved-fake", "ok")

	saved, err := e.TestConnection(ctx, connID)
	if err != nil || !saved.OK {
		t.Fatalf("saved test: %+v %v", saved, err)
	}
	shared := saved.Identity
	if h, err := e.CheckConnectionHealth(ctx, connID); err != nil || h.State != "healthy" || h.Message != shared {
		t.Fatalf("health check: %+v %v, want the shared worker %s", h, err, shared)
	}

	seen := map[string]string{shared: "shared"}
	disposable := func(what, pid string) {
		t.Helper()
		if !strings.HasPrefix(pid, "pid") {
			t.Fatalf("%s: no answer from a worker: %q", what, pid)
		}
		if prev, dup := seen[pid]; dup {
			t.Fatalf("%s ran in the process of %s", what, prev)
		}
		seen[pid] = what
		if pidAlive(t, pid) {
			t.Fatalf("%s: worker %s still runs", what, pid)
		}
		if got := e.hosts.RunningHostIDs(); len(got) != 1 || got[0] != "go-fake" {
			t.Fatalf("%s: running hosts %v", what, got)
		}
	}

	draftID := fakeDraft(t, e, "draft-fake", "ok")
	res, err := e.TestDraftWithOptions(ctx, draftID, DraftTestOptions{})
	if err != nil || !res.OK {
		t.Fatalf("model's draft test: %+v %v", res, err)
	}
	disposable("the model's draft test", res.Identity)
	if res, err = e.TestDraft(ctx, draftID); err != nil || !res.OK {
		t.Fatalf("person's draft test: %+v %v", res, err)
	}
	disposable("the person's draft test", res.Identity)
	for _, person := range []bool{false, true} {
		res, _, err = e.TestDirectSubmission(ctx, DirectConnectionSubmission{Name: "form-fake", Type: "prometheus", Env: "dev", Config: map[string]any{"mode": "ok"}}, person)
		if err != nil || !res.OK {
			t.Fatalf("form submission test (person %v): %+v %v", person, res, err)
		}
		disposable(fmt.Sprintf("a form submission's test (person %v)", person), res.Identity)
	}
	if res, err = e.TestConnectionEdit(ctx, connID, TestConnectionEditRequest{Config: map[string]any{"mode": "ok"}}); err != nil || !res.OK {
		t.Fatalf("edit test: %+v %v", res, err)
	}
	disposable("the edit form's test", res.Identity)

	req := HelperRequest{Type: "prometheus", Config: map[string]any{"mode": "ok"}, StartConnector: true}
	sugg, err := e.SuggestConnection(ctx, req)
	if err != nil || sugg.Skipped || len(sugg.Notes) != 1 {
		t.Fatalf("suggestions: %+v %v", sugg, err)
	}
	disposable("suggestions", sugg.Notes[0])
	dbs, err := e.DiscoverDatabases(ctx, req)
	if err != nil || dbs.Error != nil || len(dbs.Databases) != 1 {
		t.Fatalf("database discovery: %+v %v", dbs, err)
	}
	disposable("database discovery", dbs.Databases[0])
	projects, err := e.DiscoverProjects(ctx, req)
	if err != nil || projects.Error != nil || len(projects.Projects) != 1 {
		t.Fatalf("project discovery: %+v %v", projects, err)
	}
	disposable("project discovery", projects.Projects[0].ProjectID)
	req.Path = "/"
	files, err := e.BrowseRemoteFiles(ctx, req)
	if err != nil || files.Error != nil || len(files.Entries) != 1 {
		t.Fatalf("file browsing: %+v %v", files, err)
	}
	disposable("file browsing", files.Entries[0].Name)
	existing, err := e.BrowseFiles(ctx, connID, "/")
	if err != nil || !strings.Contains(string(existing), `"name":"pid`) {
		t.Fatalf("file browsing of a saved connection: %s %v", existing, err)
	}
	var browsed BrowseFilesResult
	_ = json.Unmarshal(existing, &browsed)
	disposable("file browsing of a saved connection", browsed.Entries[0].Name)

	if res, err = e.TestConnection(ctx, connID); err != nil || res.Identity != shared {
		t.Fatalf("saved test after the drafts: %+v %v, want the shared worker %s", res, err, shared)
	}
	if !pidAlive(t, shared) {
		t.Fatal("the shared worker stopped")
	}
}

// TestDraftWorkerCrashesReadAsFixedResults ends disposable workers in each
// way a hostile server could make them end, and checks the fixed result of
// each. The shared worker of the saved connection keeps serving throughout.
func TestDraftWorkerCrashesReadAsFixedResults(t *testing.T) {
	e := newFakeWorkerEngine(t)
	useLifetime(t, e, time.Second)
	ctx := t.Context()
	connID := fakeConnection(t, e, "saved-fake", "ok")
	saved, err := e.TestConnection(ctx, connID)
	if err != nil || !saved.OK {
		t.Fatalf("saved test: %+v %v", saved, err)
	}

	const unaffected = " Saved connections were not affected."
	for _, tc := range []struct{ mode, code, message string }{
		{"cap", "WORKER_MEMORY_CAP", "The connector used more than 512 MiB while testing this draft and was stopped. The server probably sent an oversized or malformed answer." + unaffected},
		{"oom", "WORKER_MEMORY_CAP", "The connector used more than 512 MiB while testing this draft and was stopped. The server probably sent an oversized or malformed answer." + unaffected},
		{"panic", "WORKER_STOPPED", "The connector stopped while testing this draft, probably on a malformed answer from the server." + unaffected},
		{"stuck", "WORKER_TIMEOUT", "The connector did not finish testing this draft in time and was stopped." + unaffected},
	} {
		draftID := fakeDraft(t, e, "draft-"+tc.mode, tc.mode)
		res, err := e.TestDraftWithOptions(ctx, draftID, DraftTestOptions{})
		if err != nil || res.OK || res.Error == nil || res.Error.Code != tc.code || res.Error.Message != tc.message || res.Error.Technical != "" {
			t.Fatalf("%s: %+v %v", tc.mode, res.Error, err)
		}
		if res, err := e.TestConnection(ctx, connID); err != nil || res.Identity != saved.Identity {
			t.Fatalf("%s: the saved connection's test got %+v %v", tc.mode, res, err)
		}
	}

	dbs, err := e.DiscoverDatabases(ctx, HelperRequest{Type: "prometheus", Config: map[string]any{"mode": "cap"}})
	want := "The connector used more than 512 MiB while listing databases and was stopped. The server probably sent an oversized or malformed answer." + unaffected
	if err != nil || dbs.Error == nil || dbs.Error.Code != "WORKER_MEMORY_CAP" || dbs.Error.Message != want {
		t.Fatalf("database discovery: %+v %v", dbs.Error, err)
	}
	sugg, err := e.SuggestConnection(ctx, HelperRequest{Type: "prometheus", Config: map[string]any{"mode": "panic"}, StartConnector: true})
	want = "The connector stopped while suggesting settings, probably on a malformed answer from the server." + unaffected
	if err != nil || len(sugg.Notes) != 1 || sugg.Notes[0] != want {
		t.Fatalf("suggestions: %+v %v", sugg, err)
	}

	// A saved connection whose server exhausts the shared worker: the worker
	// is restarted for the next call.
	hostile := fakeConnection(t, e, "saved-hostile", "cap")
	res, err := e.TestConnection(ctx, hostile)
	want = "The connector used more than 4 GiB of memory and was restarted. The server probably sent an oversized or malformed answer."
	if err != nil || res.Error == nil || res.Error.Code != "TEST_ERROR" || res.Error.Message != want {
		t.Fatalf("saved test on an exhausted shared worker: %+v %v", res.Error, err)
	}
	if res, err := e.TestConnection(ctx, connID); err != nil || !res.OK || res.Identity == saved.Identity {
		t.Fatalf("after the shared worker ended: %+v %v", res, err)
	}
}

// TestDraftTestDeadlineStopsStuckWorker tests a draft whose worker never
// answers, ignores its own deadline and outlives the end of its input: the
// core gives up at the worker's deadline plus the grace, long before the
// worker's lifetime ends, and no process of the worker is left.
func TestDraftTestDeadlineStopsStuckWorker(t *testing.T) {
	timeout, grace := connectorTestTimeout, draftCallGrace
	t.Cleanup(func() { connectorTestTimeout, draftCallGrace = timeout, grace })
	connectorTestTimeout, draftCallGrace = 300*time.Millisecond, 300*time.Millisecond
	e := newFakeWorkerEngine(t)
	draftID := fakeDraft(t, e, "draft-stuck", "wedged")
	start := time.Now()
	res, err := e.TestDraft(t.Context(), draftID)
	want := "The connector did not finish testing this draft in time and was stopped. Saved connections were not affected."
	if err != nil || res.Error == nil || res.Error.Code != "WORKER_TIMEOUT" || res.Error.Message != want {
		t.Fatalf("a stuck draft test: %+v %v", res.Error, err)
	}
	if took := time.Since(start); took < 600*time.Millisecond || took > 10*time.Second {
		t.Fatalf("the stuck draft test ended after %v", took)
	}
	if runtime.GOOS != "windows" {
		if left := workerProcesses(t, e); len(left) > 0 {
			t.Fatalf("worker processes still run after the timeout: %q", left)
		}
	}
}

// workerProcesses lists, from the operating system's process list, the
// processes that run a worker of the engine.
func workerProcesses(t *testing.T, e *Engine) []string {
	t.Helper()
	out, err := exec.Command("ps", "-A", "-o", "pid=", "-o", "args=").Output()
	if err != nil {
		t.Fatalf("ps: %v", err)
	}
	var found []string
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, e.homeDir) {
			found = append(found, strings.TrimSpace(line))
		}
	}
	return found
}

// TestDraftWorkerSlots fills the model's share of the slots with draft tests
// that never answer: the model's next draft test waits until its context ends
// and gets DRAFT_TESTS_BUSY, while the person's draft test still runs.
func TestDraftWorkerSlots(t *testing.T) {
	e := newFakeWorkerEngine(t)
	useLifetime(t, e, 3*time.Second)
	ctx := t.Context()
	stuck := fakeDraft(t, e, "draft-stuck", "stuck")
	results := make(chan gpp.TestResult, 2)
	for range 2 {
		go func() {
			res, _ := e.TestDraftWithOptions(ctx, stuck, DraftTestOptions{})
			results <- res
		}()
	}
	time.Sleep(time.Second)

	ok := fakeDraft(t, e, "draft-ok", "ok")
	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	res, err := e.TestDraftWithOptions(short, ok, DraftTestOptions{})
	if err != nil || res.Error == nil || res.Error.Code != "DRAFT_TESTS_BUSY" || res.Error.Message != draftBusyMessage {
		t.Fatalf("a third draft test of the model: %+v %v", res.Error, err)
	}
	if res, err := e.TestDraft(ctx, ok); err != nil || !res.OK {
		t.Fatalf("the person's draft test: %+v %v", res, err)
	}
	for range 2 {
		if res := <-results; res.Error == nil || res.Error.Code != "WORKER_TIMEOUT" {
			t.Fatalf("a stuck draft test: %+v", res.Error)
		}
	}
	if res, err := e.TestDraftWithOptions(ctx, ok, DraftTestOptions{}); err != nil || !res.OK {
		t.Fatalf("the model's draft test after the slots freed: %+v %v", res, err)
	}
}

// TestDraftHelpersReportBusySlots fills every slot with the person's draft
// tests that never answer: a form lookup that finds no slot free in time says
// so, in a note of the suggestions or as DRAFT_TESTS_BUSY of a discovery.
func TestDraftHelpersReportBusySlots(t *testing.T) {
	e := newFakeWorkerEngine(t)
	useLifetime(t, e, 3*time.Second)
	ctx := t.Context()
	stuck := fakeDraft(t, e, "draft-stuck", "stuck")
	done := make(chan struct{}, gpp.DefaultMaxDisposable)
	for range gpp.DefaultMaxDisposable {
		go func() {
			_, _ = e.TestDraft(ctx, stuck)
			done <- struct{}{}
		}()
	}
	if runtime.GOOS == "windows" {
		time.Sleep(time.Second)
	} else {
		for deadline := time.Now().Add(10 * time.Second); len(workerProcesses(t, e)) < gpp.DefaultMaxDisposable; {
			if time.Now().After(deadline) {
				t.Fatal("the stuck draft tests did not start")
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	sugg, err := e.SuggestConnection(short, HelperRequest{Type: "prometheus", Config: map[string]any{"mode": "ok"}, StartConnector: true})
	if err != nil || !slices.Contains(sugg.Notes, draftBusyMessage) {
		t.Fatalf("suggestions with every slot taken: %+v %v", sugg, err)
	}
	short, cancel = context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	dbs, err := e.DiscoverDatabases(short, HelperRequest{Type: "prometheus", Config: map[string]any{"mode": "ok"}})
	if err != nil || dbs.Error == nil || dbs.Error.Code != "DRAFT_TESTS_BUSY" || dbs.Error.Message != draftBusyMessage {
		t.Fatalf("database discovery with every slot taken: %+v %v", dbs.Error, err)
	}
	for range gpp.DefaultMaxDisposable {
		<-done
	}
}

// TestDraftTestStartsAutomaticChecks checks inactivePackage: automatic checks
// and helpers skip a module nobody started, and run once a person's draft
// test ran its worker.
func TestDraftTestStartsAutomaticChecks(t *testing.T) {
	e := newFakeWorkerEngine(t)
	ctx := t.Context()
	connID := fakeConnection(t, e, "saved-fake", "ok")
	auto := HelperRequest{Type: "prometheus", Config: map[string]any{"mode": "ok"}, Automatic: true}
	if !e.inactivePackage("prometheus") {
		t.Fatal("a module nobody started counts as started")
	}
	if h := e.CheckActiveConnectionsHealth(ctx)[connID]; h.State != "idle" {
		t.Fatalf("automatic health check before any draft test: %+v", h)
	}
	if dbs, err := e.DiscoverDatabases(ctx, auto); err != nil || !dbs.Skipped {
		t.Fatalf("automatic discovery before any draft test: %+v %v", dbs, err)
	}

	if res, err := e.TestDraft(ctx, fakeDraft(t, e, "draft-fake", "ok")); err != nil || !res.OK {
		t.Fatalf("draft test: %+v %v", res, err)
	}
	if len(e.hosts.RunningHostIDs()) != 0 || e.inactivePackage("prometheus") {
		t.Fatal("after a draft test the module does not count as started")
	}
	if dbs, err := e.DiscoverDatabases(ctx, auto); err != nil || dbs.Skipped || len(dbs.Databases) != 1 {
		t.Fatalf("automatic discovery after a draft test: %+v %v", dbs, err)
	}
	if h := e.CheckActiveConnectionsHealth(ctx)[connID]; h.State != "healthy" {
		t.Fatalf("automatic health check after a draft test: %+v", h)
	}
}

func TestDraftWorkerFailure(t *testing.T) {
	ctx := t.Context()
	expired, cancel := context.WithTimeout(ctx, -time.Second)
	defer cancel()
	if got := draftWorkerFailure(ctx, expired, nil, context.DeadlineExceeded, "testing this draft"); got == nil || got.Code != "WORKER_TIMEOUT" {
		t.Fatalf("a call past its deadline: %+v", got)
	}
	gone, cancelGone := context.WithCancel(ctx)
	cancelGone()
	if got := draftWorkerFailure(gone, gone, nil, context.Canceled, "testing this draft"); got != nil {
		t.Fatalf("a caller that went away: %+v", got)
	}
	answered := &gpp.RPCError{Code: gpp.ErrCodeConnectorError, Message: "Access denied."}
	if got := draftWorkerFailure(ctx, ctx, nil, fmt.Errorf("call: %w", answered), "testing this draft"); got != nil {
		t.Fatalf("an error the worker answered: %+v", got)
	}
	if got := draftStartFailure(fmt.Errorf("start: %w", gpp.ErrDisposableBusy)); got.Code != "DRAFT_TESTS_BUSY" {
		t.Fatalf("busy slots: %+v", got)
	}
	if got := draftStartFailure(errors.New("no worker")); got.Code != "RUNTIME_UNAVAILABLE" {
		t.Fatalf("no worker: %+v", got)
	}
}

// GRAI's page must not give up before the core knows how a test ended.
func TestPageWaitsLongerThanAConnectorTest(t *testing.T) {
	js, err := os.ReadFile("../../ui/screens/transport.js")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^export const TEST_TIMEOUT_MS = ([0-9_]+);$`).FindSubmatch(js)
	if m == nil {
		t.Fatal("TEST_TIMEOUT_MS is missing")
	}
	ms, err := strconv.Atoi(strings.ReplaceAll(string(m[1]), "_", ""))
	if page, core := time.Duration(ms)*time.Millisecond, connectorTestTimeout+draftCallGrace; err != nil || page <= core {
		t.Fatalf("the page waits %s for a test that may take %s", page, core)
	}
}
