package ops

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/mask"
)

func TestConnectionLogsSafeFields(t *testing.T) {
	e := &Engine{}
	entry := newConnectionLog("discover", "mysql")
	config := json.RawMessage(`{
		"connection":{"host":"db.internal","port":3307,"database":"hidden-db","sslMode":"disable"},
		"credentials":{"user":"hidden-login","password":"hidden-password"},
		"sshTunnel":{"host":"2001:db8::1","username":"hidden-ssh","credentials":{"privateKeyPath":"/hidden-path"}},
		"advanced":{"allowPublicKeyRetrieval":false,"discoveryDatabase":"hidden-schema"}
	}`)
	entry.targets(config)
	failure := &gpp.TestError{Code: "MYSQL_ACCESS_DENIED", Message: "hidden-server-answer", Technical: "hidden-trace"}
	e.finishConnectionLog(entry, false, nil, failure)
	got := e.ConnectionLogs(1)[0]
	if got.Time.IsZero() || got.DurationMs < 0 || got.Database != "db.internal:3307" || got.SSH != "[2001:db8::1]:22" || got.SSLMode != "disable" || got.AllowPublicKeyRetrieval == nil || *got.AllowPublicKeyRetrieval ||
		got.Code != failure.Code || got.Message == "" || got.Message != gpp.SQLProbeMessage(got.Code) {
		t.Fatalf("unexpected log: %+v", got)
	}
	*got.AllowPublicKeyRetrieval = true
	if *e.ConnectionLogs(1)[0].AllowPublicKeyRetrieval {
		t.Fatal("log reader mutated the stored entry")
	}

	for _, kind := range []string{"prometheus", "hidden-type"} {
		log := newConnectionLog("test", kind)
		log.targets(config)
		e.finishConnectionLog(log, false, nil, failure)
		if got := e.ConnectionLogs(1)[0]; got.Database != "" || got.SSH != "" || got.SSLMode != "" || got.AllowPublicKeyRetrieval != nil || got.Code != "FAILED" {
			t.Fatalf("non-SQL log: %+v", got)
		}
	}
	failure.Code = "hidden-custom-code"
	e.finishConnectionLog(newConnectionLog("test", "postgres"), false, nil, failure)
	e.finishConnectionLog(newConnectionLog("test", "mysql"), false, &gpp.TestConfirmation{Text: "hidden-fingerprint"}, failure)
	if got := e.ConnectionLogs(2); got[0].Code != "NEEDS_CONFIRMATION" || got[1].Code != "FAILED" {
		t.Fatalf("unexpected outcomes: %+v", got)
	}
	raw, err := json.Marshal(e.ConnectionLogs(0))
	if err != nil || strings.Contains(string(raw), "hidden") {
		t.Fatal("worker, trust or credential data in log", err)
	}
}

func TestConnectionLogRejectsUnsafeAddresses(t *testing.T) {
	for _, host := range []string{"login@example.org", "mysql://user:pass@example.org", "user:pass", "db\nother", "host:123", "host?token=x", "x/a", "x..com", "fe80::1%en0", strings.Repeat("a", 40), strings.Repeat("z", 64)} {
		if logAddress(host, 3306, 0) != "" {
			t.Fatalf("stored invalid address %q", host)
		}
	}
	entry := newConnectionLog("test", "mysql")
	entry.targets(json.RawMessage(`{"connection":{"host":"secret-example","sslMode":"hidden-mode"},"sshTunnel":{"host":"host","port":70000}}`))
	taint := mask.NewTaint()
	defer taint.Clear()
	taint.Add("secret-example")
	entry.maskTargets(taint)
	if entry.Database != "" || entry.SSH != "" || entry.SSLMode != "" {
		t.Fatalf("unsafe fields: %+v", entry)
	}
}

func TestConnectionLogsBounded(t *testing.T) {
	e := &Engine{}
	for port := 1; port <= MaxConnectionLogs+5; port++ {
		entry := newConnectionLog("test", "mysql")
		entry.targets(json.RawMessage(`{"connection":{"host":"localhost","port":` + strconv.Itoa(port) + `}}`))
		e.finishConnectionLog(entry, true, nil, nil)
	}
	logs := e.ConnectionLogs(999)
	if len(logs) != 100 || len(e.ConnectionLogs(4)) != 4 || logs[0].Database != "localhost:105" || logs[99].Database != "localhost:6" {
		t.Fatalf("unexpected retention: %d entries", len(logs))
	}
}

func TestConnectionLogsUserActions(t *testing.T) {
	ctx := t.Context()
	e := newFakeWorkerEngine(t)
	conn := fakeConnection(t, e, "log-connection", "ok")
	draft := fakeDraft(t, e, "log-draft", "ok")
	if _, err := e.TestDraft(ctx, draft); err != nil {
		t.Fatal(err)
	}
	if _, err := e.TestConnection(ctx, conn); err != nil {
		t.Fatal(err)
	}
	if _, err := e.TestConnectionEdit(ctx, conn, TestConnectionEditRequest{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.CheckConnectionHealth(ctx, conn); err != nil {
		t.Fatal(err)
	}
	for _, automatic := range []bool{false, true} {
		if _, err := e.DiscoverDatabases(ctx, HelperRequest{Type: "prometheus", Automatic: automatic}); err != nil {
			t.Fatal(err)
		}
	}
	logs := e.ConnectionLogs(0)
	if len(logs) != 4 {
		t.Fatalf("unexpected user actions: %+v", logs)
	}
	for i, want := range []string{"discover", "test", "test", "test"} {
		if logs[i].Operation != want || logs[i].Type != "prometheus" || logs[i].Code != "OK" {
			t.Fatalf("log %d: %+v", i, logs[i])
		}
	}
	if _, err := e.DiscoverDatabases(ctx, HelperRequest{Type: "hidden-type"}); err == nil {
		t.Fatal("unknown connector accepted")
	}
	if log := e.ConnectionLogs(1)[0]; log.Type != "unknown" || log.Code != "FAILED" {
		t.Fatalf("unsafe preflight failure: %+v", log)
	}
}
