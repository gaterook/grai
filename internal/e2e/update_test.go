package e2e

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/daemon"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/updater/updatertest"
)

// Use the ordinary CLI without a test key injected by the linker. Even a
// matching checksum list must not allow an unsigned release to be offered.
func TestAutoUpdateCLIRejectsUnsignedRelease(t *testing.T) {
	bin, _ := getBuiltBinary(t)
	home := newIsolatedHome(t, bin)
	env := map[string]string{"HOME": t.TempDir()}
	name := updater.AssetName("9.9.9", runtime.GOOS, runtime.GOARCH)
	sums := updatertest.Checksums(map[string][]byte{name: []byte("unsigned")})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			_ = json.NewEncoder(w).Encode(updater.ReleaseManifest{Version: "9.9.9", Assets: []updater.AssetInfo{
				{Name: name, URL: "http://" + r.Host + "/" + name},
			}})
		case "/checksums.txt":
			_, _ = w.Write(sums)
		case "/" + name:
			t.Error("CLI requested the unsigned archive")
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	for _, mode := range []string{"--check", "--apply"} {
		code, _, stderr := runCLI(t, bin, home, "", env, "update", mode, "--url", srv.URL+"/manifest.json")
		if code == 0 || !strings.Contains(stderr, "checksums.txt.sig is missing") {
			t.Fatalf("%s unsigned release: code %d, %s", mode, code, stderr)
		}
	}
}

func TestAutoUpdateCLIE2E(t *testing.T) {
	getBuiltBinary(t)
	key := updatertest.NewKey(t)
	flags := "-s -w -X " + updatertest.LdflagsVariable + "=" + updatertest.LdflagsValue(t, key) + " -X github.com/gaterook/grai/internal/version.Commit=release -X github.com/gaterook/grai/internal/version.Version="
	binName := "grai"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	build := func(v string) (string, []byte) {
		bin := filepath.Join(t.TempDir(), binName)
		cmd := exec.Command("go", "build", "-tags", "grai_e2e", "-trimpath", "-ldflags", flags+v, "-o", bin, "./cmd/grai")
		cmd.Dir = repoRootDir
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v %s", v, err, out)
		}
		data, err := os.ReadFile(bin)
		if err != nil {
			t.Fatal(err)
		}
		return bin, data
	}
	bin, old := build("1.0.0")
	_, next := build("9.9.9")
	stale := filepath.Join(t.TempDir(), binName)
	if err := os.WriteFile(stale, old, 0755); err != nil {
		t.Fatal(err)
	}
	home := newIsolatedHome(t, bin)
	user := t.TempDir()
	env := map[string]string{"HOME": user, "USERPROFILE": user, "APPDATA": user, "XDG_CONFIG_HOME": user, "GRAI_NO_AUTO_UPDATE": "0"}
	run := func(args ...string) string {
		code, out, stderr := runCLI(t, bin, home, "", env, args...)
		if code != 0 {
			t.Fatalf("%v: code %d out=%s err=%s", args, code, out, stderr)
		}
		return out
	}
	// The signed manifest and checksum list agree. Only the archive at
	// /bad is changed, after signing.
	mux := http.NewServeMux()
	publish := func(v string, payload []byte) {
		name := updater.AssetName(v, runtime.GOOS, runtime.GOARCH)
		archive := updatertest.Archive(t, payload)
		sums := updatertest.Checksums(map[string][]byte{name: archive})
		sig := updatertest.Sign(t, sums, updatertest.Signer{ID: updatertest.TestKeyID, Key: key})
		mux.HandleFunc("/"+v+"/", func(w http.ResponseWriter, r *http.Request) {
			switch filepath.Base(r.URL.Path) {
			case "manifest.json", "bad.json":
				asset := name
				if strings.HasSuffix(r.URL.Path, "/bad.json") {
					asset = "bad"
				}
				_ = json.NewEncoder(w).Encode(updater.ReleaseManifest{Version: v, Assets: []updater.AssetInfo{{OS: runtime.GOOS, Arch: runtime.GOARCH, Name: name, URL: "http://" + r.Host + "/" + v + "/" + asset}}})
			case "checksums.txt":
				_, _ = w.Write(sums)
			case "checksums.txt.sig":
				_, _ = w.Write(sig)
			case name:
				_, _ = w.Write(archive)
			case "bad":
				_, _ = w.Write(archive[:len(archive)-1])
			default:
				http.NotFound(w, r)
			}
		})
	}
	publish("9.9.9", next)
	publish("1.0.0", old)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	feed := srv.URL + "/9.9.9/manifest.json"
	env["GRAI_UPDATE_URL"] = feed
	if out := run("update", "--check", "--url", feed, "--json"); !strings.Contains(out, `"updateAvailable": true`) {
		t.Fatalf("check: %s", out)
	}
	code, _, msg := runCLI(t, bin, home, "", env, "update", "--apply", "--url", srv.URL+"/9.9.9/bad.json")
	if got, _ := os.ReadFile(bin); code == 0 || !strings.Contains(msg, "SHA-256") || !bytes.Equal(got, old) {
		t.Fatalf("tamper: %d %s", code, msg)
	}
	env["GRAI_NO_AUTO_UPDATE"] = "1"
	run("clients", "list")
	before, err := daemon.ReadMeta(home)
	if err != nil || before.Version != "1.0.0" {
		t.Fatalf("old daemon: %+v %v", before, err)
	}
	apply := func(v, source string, flags ...string) {
		out := run(append([]string{"update", "--apply", "--json", "--url", srv.URL + "/" + v + "/manifest.json"}, flags...)...)
		var res updater.ApplyResult
		if err := json.Unmarshal([]byte(out), &res); err != nil || !res.SignatureVerified || res.RestartRequired || res.NewVersion != v || strings.Contains(out, "Could not refresh") {
			t.Fatalf("apply: %v %s", err, out)
		}
		if st := updater.InspectInstallation(home); !st.InPlace || st.Record.Version != v || st.Record.Source != source {
			t.Fatalf("installation: %+v", st)
		}
		live, err := daemon.ReadMeta(home)
		if err != nil || live.Version != v || live.Instance == "" || live.Instance == before.Instance {
			t.Fatalf("daemon did not restart at %s: %+v %v", v, live, err)
		}
		before = live
	}
	// Both clients keep an old bridge alive while the installed daemon
	// drains. They must reconnect without reviving their old release.
	bridges := []*liveMCPClient{startLiveMCP(t, stale, home, "codex"), startLiveMCP(t, stale, home, "claude-desktop")}
	bridges[0].Initialize("codex")
	bridges[1].Initialize("claude-desktop")
	apply("9.9.9", updater.SourceUpdate)
	for _, bridge := range bridges {
		info := toolStructured(t, bridge.CallTool("grai_status", nil))
		if info["version"] != "9.9.9" {
			t.Fatalf("reconnected to wrong release: %+v", info)
		}
		bridge.Close()
	}
	if current, err := daemon.ReadMeta(home); err != nil || current.Instance != before.Instance {
		t.Fatalf("handoff race: %+v %v", current, err)
	}
	if got, _ := os.ReadFile(bin); !bytes.Equal(got, next) {
		t.Fatal("installed bytes differ")
	}
	if code, _, msg := runCLI(t, stale, home, "", env, "clients", "list"); code != 0 {
		t.Fatalf("old CLI should reach newer daemon: %s", msg)
	}
	if code, _, msg := runCLI(t, stale, home, "", env, "daemon", "--foreground"); code == 0 || !strings.Contains(msg, "will not start its daemon") {
		t.Fatalf("stale daemon: %d %s", code, msg)
	}
	older := srv.URL + "/1.0.0/manifest.json"
	if code, _, msg := runCLI(t, bin, home, "", env, "update", "--apply", "--url", older, "--version", "1.0.0", "--force"); code == 0 || !strings.Contains(msg, "--allow-downgrade") {
		t.Fatalf("silent downgrade: %d %s", code, msg)
	}
	apply("1.0.0", updater.SourceDowngrade, "--allow-downgrade", "--version", "1.0.0")
}
