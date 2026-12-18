package ops

import (
	"context"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/store"
)

// TestPackageParity compares the full release against the sibling runtime used
// to generate it. The mirror is shut down before any JVM starts. No database,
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
	if err := os.CopyFS(legacy, os.DirFS(filepath.Join(filepath.Dir(root), "runtime"))); err != nil {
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
	total := 0
	for _, kind := range slices.Sorted(maps.Keys(local.Runtime().ByType)) {
		want := local.Runtime().ByType[kind]
		got, ok := discovery.ByType[kind]
		a, exists := idx.Driver(kind)
		if os.Getenv("GRAI_TEST_GO_PROFILE") == "1" && (a.Platform != "") != (kind != "h2" && kind != "msaccess") {
			t.Fatalf("wrong runtime for %s", kind)
		}
		if exists && a.Platform != "" {
			nativeTypes++
			nativeTools += len(want.ToolDefs)
			want.ModuleID = a.ID
			want.SHA256 = a.RawSHA256
			want.Version = idx.Version
			want.Generation = a.ID + "@" + idx.Version
			want.Resources = ModuleResources{}
		}
		if !ok || !exists || got.JARPath != packages.ActivePath(home, a) || got.SHA256 != want.SHA256 ||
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
		if err != nil || !gotSchema.Available || !reflect.DeepEqual(wantSchema, gotSchema) {
			t.Errorf("%s: packaged schema differs from runtime JAR: %v", kind, err)
		}
		comparePackageTools(t, "index/"+kind, want.ToolDefs, got.ToolDefs)
		total += len(want.ToolDefs)
		byModule[want.ModuleID] = append(byModule[want.ModuleID], kind)
		requests["/"+a.File] = 1
	}
	if os.Getenv("GRAI_TEST_GO_PROFILE") == "1" {
		if nativeTypes != 50 || nativeTools != 461 {
			t.Fatalf("native profile has %d types with %d tools", nativeTypes, nativeTools)
		}
		files, err := filepath.Glob(filepath.Join(root, "grai-runtime-*.gz"))
		if err != nil || len(files) != len(idx.Assets) {
			t.Fatalf("found %d archives for %d assets: %v", len(files), len(idx.Assets), err)
		}
		for _, f := range files {
			if requests["/"+filepath.Base(f)] != 1 {
				t.Errorf("unexpected runtime payload %s", filepath.Base(f))
			}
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
				if slices.Contains(asset.ExcludedTypes, typ.Type) {
					comparePackageTools(t, "shared/"+typ.Type, local.Runtime().ByType[typ.Type].ToolDefs, typ.Tools)
					continue
				}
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
