package daemon

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/web"
)

func TestGateRookConsoleRejectsOrdinaryCallers(t *testing.T) {
	home := testHome(t)
	d := launchTestDaemon(t, home, RunConfig{}).daemon(t)
	meta, err := ReadMeta(home)
	if err != nil || meta.GateRookConsole != web.GateRookConsoleVersion || meta.GateRookKeys != (web.GateRookConsoleVersion == 1) {
		t.Fatal("missing console capability")
	}
	req := map[string]string{"channel": web.GateRookConsoleChannel, "instance": d.meta.Instance, "pairing": "123456"}
	if err := CallCLIIfRunning(t.Context(), home, web.GateRookConsoleChannel, req, nil); err == nil {
		t.Fatal("CLI accessed private transport")
	}
	conn, err := platform.DialDaemon(home, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(io.LimitReader(conn, 512))
	if err != nil || string(data) != "{\"error\":\"DENIED\"}\n" || d.webSrv.Port() != 0 {
		t.Fatal("same-user caller received more than a rejection")
	}
}

func TestForgetGateRookBuildsOverCLI(t *testing.T) {
	home := testHome(t)
	d := launchTestDaemon(t, home, RunConfig{}).daemon(t)
	st := d.engine.Store()
	const path = "/example/desktop/dist/workspace/gaterook-core"
	if err := st.RememberGateRookBuild(t.Context(), path, "hash"); err != nil {
		t.Fatal(err)
	}
	// AI apps get the same view of the activity as this command.
	var activity json.RawMessage
	if err := CallCLIIfRunning(t.Context(), home, "activity/list", map[string]any{"limit": 50}, &activity); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(activity), "remember-gaterook-build") || strings.Contains(string(activity), path) {
		t.Fatalf("activity: %s", activity)
	}
	// A folder in its place keeps GRAI from writing its outside record.
	record := filepath.Join(home, "vault", "integrity-record.json")
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(record, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct{ forgotten, warning bool }{{true, true}, {false, true}, {false, false}} {
		if !want.warning {
			if err := os.RemoveAll(record); err != nil {
				t.Fatal(err)
			}
		}
		var out ForgetGateRookResult
		if err := CallCLIIfRunning(t.Context(), home, "clients/forget-gaterook", nil, &out); err != nil ||
			out.Forgotten != want.forgotten || strings.Contains(out.Warning, "outside record") != want.warning {
			t.Fatalf("%+v, %v, want %+v", out, err, want)
		}
		if key, err := st.GateRookBuildKey(t.Context(), path); err != nil || key != "" {
			t.Fatalf("the build is still remembered: %v", err)
		}
	}
}
