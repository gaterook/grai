package ops

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/store"
)

// settingsChange is how the Go driver of a connector changed its connection
// settings on purpose; the JVM reference keeps its own.
type settingsChange struct {
	why string
	// moved maps a JSON pointer into the JVM reference's settings to where the
	// Go settings keep the same definition. The Go settings name the field at
	// the old place with true, so the form shows it for one sign-in mode only.
	moved map[string]string
	// changed lists the JSON pointers whose values the Go settings changed,
	// added or removed.
	changed []string
}

// settingsDivergence lists the connectors whose connection settings the Go
// drivers changed on purpose. Only those parts leave the comparison with the
// JVM reference: the rest of the settings and of each connector is still
// compared, and cmd/grai-pack/testdata/contract.json pins the Go settings.
// docs/go-connector-matrix.md describes each difference.
var settingsDivergence = map[string]settingsChange{
	"kubernetes": {
		why: "with a kubeconfig, only the kubeconfig decides the CA and TLS verification, and only the person sets the proxy",
		moved: map[string]string{
			"/properties/caCert":                "/allOf/0/then/properties/caCert",
			"/properties/insecureSkipTlsVerify": "/allOf/0/then/properties/insecureSkipTlsVerify",
		},
		changed: []string{
			"/properties/proxy/description",
			"/properties/proxy/x-person-only",
			"/allOf/2/then/properties/pinnedCluster/description",
			"/allOf/2/then/properties/pinnedCluster/properties/proxy",
		},
	},
	"s3": {
		why:     "bucket entries may name the account that owns them",
		changed: []string{"/properties/buckets/description", "/properties/buckets/items/pattern"},
	},
	"ssh-logs": {
		why:     "the Go driver reads the files over SFTP and runs no commands on the server",
		changed: []string{"/x-card/description"},
	},
}

// logToolTexts turns the texts of the JVM reference's log tools into those of
// the Go driver. The reference filters with commands on the server, so it may
// not know how many records they left out. The Go driver reads every record.
var logToolTexts = strings.NewReplacer(
	"GateRook selects server-side grep/head/tail commands, including for tail and level filters.", "Secrets are masked before the search, so a query cannot match them.",
	"Advanced optional source-work limit, independent of response size and SSH transfer volume. Omit for normal queries: GateRook chooses server-side commands and scans up to 64 MiB per call.", "Advanced optional limit on how much of the logs a call reads from the server, independent of response size. Omit for normal queries: a call reads up to 64 MiB.",
	" Diagnostic counts may be unknown when server-side filtering is used.", "",
	"False when server-side filtering omits records from diagnostic accounting; skippedLines and unparsedLines are then null, never evidence of zero excluded records.", "Always true: skippedLines and unparsedLines count every record that this page scanned.",
	", or null when server-side filtering prevents a complete count. Zero without a time filter when diagnosticCountsComplete is true.", ". Zero without a time filter.",
	", or null when server-side filtering prevents a complete count.", ".",
)

// withoutSettingsChanges returns copies of the JVM reference's settings and the
// Go settings without the parts change names, and what is wrong with those
// parts: one the two settings agree on again, which should leave the list, or a
// definition that changed when it moved.
func withoutSettingsChanges(change settingsChange, want, got map[string]any) (map[string]any, map[string]any, []string) {
	want, got = copyJSON(want), copyJSON(got)
	var problems []string
	for _, from := range slices.Sorted(maps.Keys(change.moved)) {
		to := change.moved[from]
		w, _ := takeJSONPointer(want, from)
		g, _ := takeJSONPointer(got, from)
		moved, _ := takeJSONPointer(got, to)
		switch {
		case reflect.DeepEqual(w, g):
			problems = append(problems, from+" matches the JVM reference again; remove it from settingsDivergence")
		case g != true || !reflect.DeepEqual(w, moved):
			problems = append(problems, fmt.Sprintf("%s is not the JVM reference's definition moved to %s", from, to))
		}
	}
	for _, at := range change.changed {
		w, inWant := takeJSONPointer(want, at)
		g, inGot := takeJSONPointer(got, at)
		if inWant == inGot && reflect.DeepEqual(w, g) {
			problems = append(problems, at+" matches the JVM reference again; remove it from settingsDivergence")
		}
	}
	return want, got, problems
}

// copyJSON returns a deep copy of a decoded JSON object, so that removing parts
// of it leaves the runtime's own schema alone.
func copyJSON(doc map[string]any) map[string]any {
	b, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return out
}

// takeJSONPointer removes the member a JSON pointer (RFC 6901) names from doc
// and returns it. Arrays are only passed through: removing an element would
// shift the ones after it.
func takeJSONPointer(doc any, pointer string) (any, bool) {
	parts := strings.Split(pointer, "/")[1:]
	for i, part := range parts {
		part = strings.NewReplacer("~1", "/", "~0", "~").Replace(part)
		switch node := doc.(type) {
		case map[string]any:
			v, ok := node[part]
			if !ok {
				return nil, false
			}
			if i == len(parts)-1 {
				delete(node, part)
				return v, true
			}
			doc = v
		case []any:
			n, err := strconv.Atoi(part)
			if err != nil || n < 0 || n >= len(node) {
				return nil, false
			}
			doc = node[n]
		default:
			return nil, false
		}
	}
	return nil, false
}

// jsonDifferences lists up to eight JSON pointers at which two decoded JSON
// documents differ.
func jsonDifferences(a, b any) []string {
	var out []string
	var walk func(a, b any, at string)
	walk = func(a, b any, at string) {
		if len(out) == 8 || reflect.DeepEqual(a, b) {
			return
		}
		am, aMap := a.(map[string]any)
		bm, bMap := b.(map[string]any)
		al, aList := a.([]any)
		bl, bList := b.([]any)
		switch {
		case aMap && bMap:
			keys := maps.Clone(am)
			maps.Copy(keys, bm)
			for _, k := range slices.Sorted(maps.Keys(keys)) {
				walk(am[k], bm[k], at+"/"+strings.NewReplacer("~", "~0", "/", "~1").Replace(k))
			}
		case aList && bList && len(al) == len(bl):
			for i := range al {
				walk(al[i], bl[i], at+"/"+strconv.Itoa(i))
			}
		default:
			out = append(out, at)
		}
	}
	walk(a, b, "")
	return out
}

// TestPackageParity compares the full release against the original 22-module
// test runtime. The mirror is shut down before any JVM starts. No database,
// cloud credentials, connection records or service endpoints are required.
func TestPackageParity(t *testing.T) {
	root := os.Getenv("GRAI_TEST_PACKAGE_DIR")
	if root == "" {
		t.Skip("set GRAI_TEST_PACKAGE_DIR and use -overlay from scripts/build.sh")
	}
	root, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	idx := packages.Release()
	if len(idx.Assets) == 0 {
		t.Fatal("missing release overlay")
	}
	const modules, types, tools = 22, 52, 469
	home := t.TempDir()
	t.Chdir(t.TempDir()) // No fallback to JARs under a development checkout.
	t.Setenv("GRAI_HOME", home)
	t.Setenv("GRAI_RUNTIME_DIR", "")
	t.Setenv("GRAI_NO_AUTO_UPDATE", "1")
	java, _, err := gpp.LocateJava("", home)
	if err != nil {
		t.Fatalf("package parity requires a local Java 25+ runtime: %v", err)
	}

	// Stage an independent legacy installation. In particular the macOS
	// sandbox can intentionally deny a worker access to the source checkout.
	legacy := t.TempDir()
	ref := os.Getenv("GRAI_TEST_REFERENCE_DIR")
	if ref == "" {
		t.Fatal("set GRAI_TEST_REFERENCE_DIR to the full reference runtime (scripts/check-go-connectors.sh)")
	}
	if err := os.CopyFS(legacy, os.DirFS(ref)); err != nil {
		t.Fatal(err)
	}
	local, err := Open(Config{HomeDir: t.TempDir(), RuntimeDir: legacy, JavaPath: java})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close(context.Background())
	if d := local.Runtime(); d.managed() || d.JarCount != modules || len(d.ByType) != types || len(d.Warnings) > 0 {
		t.Fatalf("unexpected source runtime: %d JARs, %d types, warnings %v", d.JarCount, len(d.ByType), d.Warnings)
	}

	var mu sync.Mutex
	gotRequests := map[string]int{}
	files := http.FileServer(http.Dir(root))
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotRequests[r.URL.Path]++
		mu.Unlock()
		files.ServeHTTP(w, r)
	}))
	defer mirror.Close()
	t.Setenv("GRAI_BASE_URL", mirror.URL)
	t.Setenv("GRAI_JAVA_BASE_URL", mirror.URL+"/unexpected-java")
	e, err := Open(Config{HomeDir: home, JavaPath: java})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(context.Background())
	discovery := e.Runtime()
	if !discovery.managed() || discovery.JarCount != 0 || len(discovery.ByType) != types {
		t.Fatalf("unexpected packaged runtime: %d active JARs and %d declared types", discovery.JarCount, len(discovery.ByType))
	}
	host, ok := idx.Find("plugin-host")
	hostHash, err := fileSHA256Hex(local.Runtime().PluginHostJar)
	if err != nil || !ok || hostHash != host.RawSHA256 || discovery.PluginHostJar != packages.ActivePath(home, host) {
		t.Fatalf("plugin host mismatch: %v", err)
	}
	requests := map[string]int{"/" + host.File: 1}
	byModule := map[string][]string{}
	nativeTypes, nativeTools := 0, 0
	nativeModules := map[string]bool{}
	total := 0
	for _, kind := range slices.Sorted(maps.Keys(local.Runtime().ByType)) {
		want := local.Runtime().ByType[kind]
		got, ok := discovery.ByType[kind]
		a, exists := idx.Driver(kind)
		jdbc := kind == "duckdb" || kind == "h2" || kind == "msaccess"
		if !exists || (a.Platform == "") != jdbc {
			t.Fatalf("wrong runtime for %s", kind)
		}
		if !jdbc {
			nativeModules[a.ID] = true
			nativeTypes++
			nativeTools += len(want.ToolDefs)
			want.ModuleID = a.ID
			want.SHA256 = a.RawSHA256
			want.Version = idx.Version
			want.Generation = a.ID + "@" + idx.Version
			want.Resources = ModuleResources{}
		}
		if !ok || got.JARPath != packages.ActivePath(home, a) || got.SHA256 != want.SHA256 ||
			got.ModuleID != want.ModuleID || got.Generation != want.Generation || got.Version != want.Version || got.Resources != want.Resources {
			t.Fatalf("incorrect artifact or generation for %s", kind)
		}
		wantSchema, err := local.GetConnectorSchema(kind)
		if err != nil {
			t.Fatal(err)
		}
		// Includes config and policy schemas, secret pointers, capabilities,
		// variants and the complete ordered list of tool names.
		gotSchema, err := e.GetConnectorSchema(kind)
		if change, ok := settingsDivergence[kind]; ok && err == nil {
			var problems []string
			wantSchema.Schema, gotSchema.Schema, problems = withoutSettingsChanges(change, wantSchema.Schema, gotSchema.Schema)
			for _, p := range problems {
				t.Errorf("%s: settings: %s", kind, p)
			}
		}
		if err != nil || !gotSchema.Available || !reflect.DeepEqual(wantSchema, gotSchema) {
			t.Errorf("%s: packaged schema differs from runtime JAR: %v; settings differ at %v", kind, err, jsonDifferences(wantSchema.Schema, gotSchema.Schema))
		}
		comparePackageTools(t, "index/"+kind, want.ToolDefs, got.ToolDefs)
		total += len(want.ToolDefs)
		byModule[want.ModuleID] = append(byModule[want.ModuleID], kind)
		requests["/"+a.File] = 1
	}

	if len(idx.Assets) != 27 || len(nativeModules) != 23 || nativeTypes != 49 || nativeTools != 457 {
		t.Fatalf("release has %d assets, %d native modules with %d types and %d tools", len(idx.Assets), len(nativeModules), nativeTypes, nativeTools)
	}
	archives, err := filepath.Glob(filepath.Join(root, "grai-runtime-*.gz"))
	if err != nil || len(archives) != len(idx.Assets) {
		t.Fatalf("found %d archives for %d assets: %v", len(archives), len(idx.Assets), err)
	}
	for _, f := range archives {
		if requests["/"+filepath.Base(f)] != 1 {
			t.Errorf("unexpected runtime payload %s", filepath.Base(f))
		}
	}
	t.Logf("%d native types serving %d type/tool pairs", nativeTypes, nativeTools)
	if total != tools || len(byModule) != len(idx.Assets)-1 {
		t.Fatalf("unexpected source totals: %d tools in %d modules", total, len(byModule))
	}
	mu.Lock()
	before := len(gotRequests)
	mu.Unlock()
	if before != 0 {
		t.Fatalf("inspection contacted %d mirror paths", before)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	if err := idx.Prime(ctx, home, "", io.Discard); err != nil {
		t.Fatal(err)
	}
	mirror.Close()
	if !maps.Equal(requests, gotRequests) {
		t.Fatalf("mirror requests %v, expected %v", gotRequests, requests)
	}
	if _, err := os.Stat(filepath.Join(home, "packages", "active")); !os.IsNotExist(err) || len(e.hosts.RunningHostIDs()) != 0 {
		t.Fatalf("prefetch unexpectedly activated a payload or host: %v", err)
	}

	loadedTypes, loadedTools := 0, 0
	for _, id := range slices.Sorted(maps.Keys(byModule)) {
		t.Run(id, func(t *testing.T) {
			kinds := byModule[id]
			mod, hp, err := e.getConnectorHost(ctx, kinds[0])
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := hp.Stop(context.Background()); err != nil {
					t.Errorf("stop %s: %v", id, err)
				}
			}()
			asset, _ := idx.Find(id)
			if hp.Spec.Native != (asset.Platform != "") || hp.Spec.JarPath != mod.JARPath || hp.Loaded.Generation != mod.Generation {
				t.Fatalf("loaded unexpected worker %s for %s", hp.Loaded.Generation, mod.Generation)
			}
			_, reference, err := local.getConnectorHost(ctx, kinds[0])
			if err != nil {
				t.Fatal(err)
			}
			defer reference.Stop(context.Background())
			loaded := hp.Loaded.Types
			// GPP/1 omits types for single-connector modules.
			if len(loaded) == 0 {
				loaded = []gpp.TypeTools{{Type: hp.Loaded.Type, Tools: hp.Loaded.Tools}}
			}
			seen := map[string]bool{}
			for _, typ := range loaded {
				if seen[typ.Type] || !slices.Contains(kinds, typ.Type) {
					t.Fatalf("unexpected or duplicate loaded type %q, expected %v", typ.Type, kinds)
				}
				seen[typ.Type] = true
				comparePackageTools(t, "plugin/load/"+typ.Type, local.Runtime().ByType[typ.Type].ToolDefs, typ.Tools)
				live, err := e.FetchLiveConnectorTools(ctx, "", typ.Type)
				if err != nil {
					t.Fatalf("connector/tools for %s: %v", typ.Type, err)
				}
				// An endpoint may specialize an input schema, e.g. ssh_run
				// publishes the available runbooks. Compare like endpoints.
				baseline, err := local.FetchLiveConnectorTools(ctx, "", typ.Type)
				if err != nil {
					t.Fatal(err)
				}
				if len(baseline) != len(typ.Tools) {
					t.Fatalf("unexpected tool count for %s on an empty endpoint: %d", typ.Type, len(baseline))
				}
				comparePackageTools(t, "connector/tools/"+typ.Type, baseline, live)
				compareConfiguredTools(t, ctx, typ.Type, local, e, baseline)
				loadedTools += len(typ.Tools)
			}
			if len(seen) != len(kinds) {
				t.Errorf("got %v, expected %v", seen, kinds)
			}
			loadedTypes += len(seen)
		})
	}
	if loadedTypes != types || loadedTools != tools || len(e.hosts.RunningHostIDs()) != 0 {
		t.Fatalf("loaded %d types with %d tools, remaining hosts %v", loadedTypes, loadedTools, e.hosts.RunningHostIDs())
	}
	t.Logf("offline parity for %d packages, %d types and %d tools", len(byModule), loadedTypes, loadedTools)
}

func comparePackageTools(t *testing.T, source string, want, got []gpp.ToolDefinition) {
	t.Helper()
	expected := make(map[string]gpp.ToolDefinition, len(want))
	for _, td := range want {
		if _, ok := expected[td.Name]; ok || td.Name == "" {
			t.Fatalf("%s: invalid source tool %q", source, td.Name)
		}
		if strings.HasPrefix(td.Name, "ssh_logs_") {
			b, err := json.Marshal(td)
			if err != nil {
				t.Fatal(err)
			}
			td = gpp.ToolDefinition{}
			if err := json.Unmarshal([]byte(logToolTexts.Replace(string(b))), &td); err != nil {
				t.Fatal(err)
			}
		}
		expected[td.Name] = td
	}
	for _, td := range got {
		ref, ok := expected[td.Name]
		if !ok {
			t.Errorf("%s: unexpected or duplicate tool %q", source, td.Name)
			continue
		}
		delete(expected, td.Name)
		gotHash, err := gpp.DefinitionHash(td)
		if err != nil {
			t.Fatal(err)
		}
		wantHash, err := gpp.DefinitionHash(ref)
		if err != nil {
			t.Fatal(err)
		}
		if gotHash != wantHash {
			t.Errorf("%s/%s: definition hash %s, want %s", source, td.Name, gotHash, wantHash)
		}
		// DefinitionHash intentionally omits the two default modes, risk and
		// meta. Check the policy fields directly for useful failure messages.
		if td.DefaultMode != ref.DefaultMode || td.ProdDefaultMode != ref.ProdDefaultMode || td.Risk != ref.Risk {
			t.Errorf("%s/%s: modes or risk %s %s %+v, want %s %s %+v", source, td.Name, td.DefaultMode, td.ProdDefaultMode, td.Risk, ref.DefaultMode, ref.ProdDefaultMode, ref.Risk)
		}
		if len(td.Meta) != 0 || len(ref.Meta) != 0 {
			published, err := gpp.PublishedDefinitionHash(td)
			if err != nil {
				t.Fatal(err)
			}
			wantPublished, err := gpp.PublishedDefinitionHash(ref)
			if err != nil {
				t.Fatal(err)
			}
			if published != wantPublished {
				t.Errorf("%s/%s: published definition including metadata differs", source, td.Name)
			}
		}
	}
	for name := range expected {
		t.Errorf("%s: missing tool %q", source, name)
	}
}

// Several drivers add subscription, region, project or zone details to tool
// descriptions and argument schemas. Use synthetic saved connections in both
// installations without making a single network or credential request.
func compareConfiguredTools(t *testing.T, ctx context.Context, kind string, legacy, packaged *Engine, empty []gpp.ToolDefinition) {
	t.Helper()
	var configs []string
	switch kind {
	case "aws":
		configs = []string{
			`{"regions":["eu-west-1","eu-central-1"],"credentials":{"source":"accessKey","accessKeyId":"AKIA1234567890123456"}}`,
			`{"regions":["us-east-1","eu-west-1"],"credentials":{"source":"accessKey","accessKeyId":"AKIA1234567890123456"}}`}
	case "azure":
		configs = []string{
			`{"tenantId":"11111111-1111-1111-1111-111111111111","credentials":{"source":"clientSecret","clientId":"11111111-1111-1111-1111-111111111111"},"subscriptions":["22222222-2222-2222-2222-222222222222"]}`,
			`{"tenantId":"11111111-1111-1111-1111-111111111111","credentials":{"source":"clientSecret","clientId":"11111111-1111-1111-1111-111111111111"},"subscriptions":["33333333-3333-3333-3333-333333333333"]}`}
	case "cloudflare":
		configs = []string{
			`{"accountId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","zones":["example.com"],"credentials":{}}`,
			`{"accountId":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","zones":["example.org"],"credentials":{}}`}
	case "gcp":
		configs = []string{
			`{"scopes":["projects/sample-project","folders/123"],"liveGet":false,"credentials":{"source":"adc"}}`,
			`{"scopes":["organizations/456"],"metricsProjects":["metrics-project"],"credentials":{"source":"adc"}}`}
	default:
		return
	}
	for i, data := range configs {
		name := kind + []string{"-zeta", "-alpha"}[i]
		for _, engine := range []*Engine{legacy, packaged} {
			c := store.Connection{ID: "cn_" + name, Name: name, Type: kind, Env: "dev", ConfigJSON: []byte(data), Enabled: true}
			if err := engine.store.CreateConnection(ctx, &c); err != nil {
				t.Fatal(err)
			}
		}
	}
	want, err := legacy.FetchLiveConnectorTools(ctx, "", kind)
	if err != nil {
		t.Fatal(err)
	}
	got, err := packaged.FetchLiveConnectorTools(ctx, "", kind)
	if err != nil {
		t.Fatal(err)
	}
	changed := false
	for _, def := range want {
		for _, orig := range empty {
			if def.Name == orig.Name && orig.Description != def.Description {
				changed = true
			}
		}
	}
	if !changed {
		t.Fatalf("%s fixtures did not trigger the reference endpoint customizations", kind)
	}
	comparePackageTools(t, "configured/"+kind, want, got)
}

// The package check leaves out of its comparison only the parts of the settings
// that a Go driver changed on purpose, still finds every other difference, and
// asks for a part to leave the list once the two settings agree on it again or
// a moved definition no longer matches the JVM reference's.
func TestSettingsDivergenceLeavesOutOnlyTheChangedParts(t *testing.T) {
	decode := func(s string) map[string]any {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal([]byte(s), &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	const jvm = `{"properties":{"server":{"type":"string"},"ca":{"type":"string","maxLength":20000},"proxy":{"type":"string","description":"Empty: direct"}},
		"allOf":[{"then":{"properties":{"server":true}}},{"then":{"properties":{"pin":{"type":"object","description":"old","properties":{"host":{"type":"string"}}}}}}]}`
	const goSettings = `{"properties":{"server":{"type":"string"},"ca":true,"proxy":{"type":"string","description":"Only the person sets it.","x-person-only":true}},
		"allOf":[{"then":{"properties":{"server":true,"ca":{"type":"string","maxLength":20000}}}},{"then":{"properties":{"pin":{"type":"object","description":"new","properties":{"host":{"type":"string"},"proxy":{"type":"string"}}}}}}]}`
	change := settingsChange{
		moved:   map[string]string{"/properties/ca": "/allOf/0/then/properties/ca"},
		changed: []string{"/properties/proxy/description", "/properties/proxy/x-person-only", "/allOf/1/then/properties/pin/description", "/allOf/1/then/properties/pin/properties/proxy"},
	}
	compare := func(want, got map[string]any) ([]string, []string) {
		t.Helper()
		w, g, problems := withoutSettingsChanges(change, want, got)
		return problems, jsonDifferences(w, g)
	}

	want, got := decode(jvm), decode(goSettings)
	if problems, diff := compare(want, got); len(problems) > 0 || len(diff) > 0 {
		t.Fatalf("the intended changes: problems %v, differences %v", problems, diff)
	}
	if !reflect.DeepEqual(want, decode(jvm)) || !reflect.DeepEqual(got, decode(goSettings)) {
		t.Fatal("the comparison changed the runtime's schemas")
	}

	for name, edit := range map[string]struct {
		goSettings func(string) string
		problems   []string
		diff       []string
	}{
		"another property changes": {func(s string) string {
			return strings.Replace(s, `"server":{"type":"string"}`, `"server":{"type":"string","pattern":".*"}`, 1)
		}, nil, []string{"/properties/server/pattern"}},
		"a changed part's neighbour": {func(s string) string {
			return strings.Replace(s, `"type":"string","description":"Only`, `"type":"number","description":"Only`, 1)
		}, nil, []string{"/properties/proxy/type"}},
		"a moved field gains a default": {func(s string) string {
			return strings.Replace(s, `"ca":{"type":"string","maxLength":20000}`, `"ca":{"type":"string","maxLength":20000,"default":"x"}`, 1)
		},
			[]string{"/properties/ca is not the JVM reference's definition moved to /allOf/0/then/properties/ca"}, nil},
		"a moved field keeps a definition at the old place": {func(s string) string { return strings.Replace(s, `"ca":true`, `"ca":{"type":"string"}`, 1) },
			[]string{"/properties/ca is not the JVM reference's definition moved to /allOf/0/then/properties/ca"}, nil},
		"a moved field moves back": {func(s string) string {
			return strings.Replace(s, `"ca":true`, `"ca":{"type":"string","maxLength":20000}`, 1)
		},
			[]string{"/properties/ca matches the JVM reference again; remove it from settingsDivergence"}, nil},
		"a change is undone": {func(s string) string { return strings.Replace(s, `,"x-person-only":true`, ``, 1) },
			[]string{"/properties/proxy/x-person-only matches the JVM reference again; remove it from settingsDivergence"}, nil},
		"a changed value is restored": {func(s string) string { return strings.Replace(s, `"description":"new"`, `"description":"old"`, 1) },
			[]string{"/allOf/1/then/properties/pin/description matches the JVM reference again; remove it from settingsDivergence"}, nil},
		"a member only one side has is a change, even when null": {func(s string) string { return strings.Replace(s, `"x-person-only":true`, `"x-person-only":null`, 1) }, nil, nil},
	} {
		problems, diff := compare(decode(jvm), decode(edit.goSettings(goSettings)))
		if !slices.Equal(problems, edit.problems) || !slices.Equal(diff, edit.diff) {
			t.Errorf("%s: problems %q, differences %q", name, problems, diff)
		}
	}

	// A pointer passes through arrays, removes object members only and unescapes ~1 and ~0.
	doc := decode(`{"a/b":{"c~d":[{"e":1},2]}}`)
	if v, ok := takeJSONPointer(doc, "/a~1b/c~0d/0/e"); !ok || v != 1.0 {
		t.Fatalf("takeJSONPointer: %v %v", v, ok)
	}
	for _, missing := range []string{"/a~1b/c~0d/0/e", "/a~1b/c~0d/1", "/a~1b/c~0d/2/e", "/a~1b/c~0d/x/e", "/a~1b/c~0d/1/e", "/a~1b/x"} {
		if v, ok := takeJSONPointer(doc, missing); ok {
			t.Fatalf("takeJSONPointer(%s) = %v", missing, v)
		}
	}
	if want := decode(`{"a/b":{"c~d":[{},2]}}`); !reflect.DeepEqual(doc, want) {
		t.Fatalf("takeJSONPointer left %v", doc)
	}
	many := map[string]any{}
	for i := range 10 {
		many[strconv.Itoa(i)] = i
	}
	if diff := jsonDifferences(map[string]any{}, many); len(diff) != 8 || diff[0] != "/0" {
		t.Fatalf("jsonDifferences reports %v", diff)
	}
	if diff := jsonDifferences([]any{1.0, 2.0}, []any{1.0}); !slices.Equal(diff, []string{""}) {
		t.Fatalf("jsonDifferences of lists of different lengths reports %v", diff)
	}
	if diff := jsonDifferences(decode(`{"a/b":[{"c~d":1}]}`), decode(`{"a/b":[{"c~d":2}]}`)); !slices.Equal(diff, []string{"/a~1b/0/c~0d"}) {
		t.Fatalf("jsonDifferences escapes member names as %v", diff)
	}
}

// The parts of the Go settings that the package check leaves out are still
// checked for what the Go drivers changed them for, whether or not a release
// and the JVM reference are at hand.
func TestGoSettingsKeepTheirIntendedChanges(t *testing.T) {
	settings := func(kind string) map[string]any {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("..", "..", "workers", "descriptors", kind+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var desc struct {
			ConfigSchema map[string]any `json:"configSchema"`
		}
		if err := json.Unmarshal(b, &desc); err != nil {
			t.Fatal(err)
		}
		return desc.ConfigSchema
	}
	at := func(kind string, doc map[string]any, pointer string) any {
		t.Helper()
		v, ok := takeJSONPointer(copyJSON(doc), pointer)
		if !ok {
			t.Fatalf("%s: the Go settings lack %s", kind, pointer)
		}
		return v
	}
	for _, kind := range slices.Sorted(maps.Keys(settingsDivergence)) {
		doc, change := settings(kind), settingsDivergence[kind]
		for from, to := range change.moved {
			if at(kind, doc, from) != true || at(kind, doc, to) == nil {
				t.Fatalf("%s: %s must name the field moved to %s with true", kind, from, to)
			}
		}
		for _, p := range change.changed {
			at(kind, doc, p)
		}
	}
	k8s := settings("kubernetes")
	if at("kubernetes", k8s, "/properties/proxy/x-person-only") != true {
		t.Fatal("kubernetes: only the person may set the proxy")
	}
	if env, _ := at("kubernetes", k8s, "/allOf/0/then/properties/insecureSkipTlsVerify/x-forbidden-env").([]any); !slices.Contains(env, any("prod")) {
		t.Fatalf("kubernetes: a production connection must verify TLS, forbidden in %v", env)
	}
	pattern, _ := at("s3", settings("s3"), "/properties/buckets/items/pattern").(string)
	bucket := regexp.MustCompile(pattern)
	for entry, ok := range map[string]bool{
		"acme-reports-*": true, "acme-own": true, "partner-data@123456789012": true, "partner-*@123456789012": true, "open-data@any": true,
		"acme-*@any": false, "acme-*@12345": false, "a@123456789012@210987654321": false, "acme data": false, "": false,
	} {
		if bucket.MatchString(entry) != ok {
			t.Errorf("s3: the bucket entry %q is accepted=%v", entry, !ok)
		}
	}
}
