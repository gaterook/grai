package daemon

import (
	"encoding/json"
	"io"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/web"
)

func TestGateRookConsoleRejectsOrdinaryCallers(t *testing.T) {
	home := testHome(t)
	d := launchTestDaemon(t, home, RunConfig{}).daemon(t)
	meta, err := ReadMeta(home)
	if err != nil || meta.GateRookConsole != web.GateRookConsoleVersion {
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
