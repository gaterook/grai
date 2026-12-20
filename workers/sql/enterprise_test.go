//go:build sqlserver || oracle

package main

import (
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"net"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/gaterook/grai/internal/gpp"
	shared "github.com/gaterook/grai/internal/worker"
)

func enterpriseClient(t *testing.T, c gpp.ConnectionConfig, grant gpp.EgressGrant, secret string) client {
	left, right := net.Pipe()
	w := &worker{}
	w.peer = gpp.NewPeer(left, left, w, gpp.PeerOptions{HostIDs: true})
	w.peer.Start()
	peer := gpp.NewPeer(right, right, testSecrets(secret), gpp.PeerOptions{}).Start()
	t.Cleanup(func() { right.Close(); left.Close(); peer.Close(); w.peer.Close() })
	if _, err := peer.Call(t.Context(), gpp.MethodHostHello, gpp.HelloParams{Protocol: 1, Core: gpp.HelloCore{ConnectorAPI: gpp.ConnectorAPIVersion}}); err != nil {
		t.Fatal(err)
	}
	raw, err := peer.Call(t.Context(), gpp.MethodPluginLoad, gpp.LoadParams{Generation: generation, DataDir: t.TempDir()})
	var result gpp.LoadedResult
	if err != nil || json.Unmarshal(raw, &result) != nil || result.Type != c.Type || len(result.Tools) != 10 {
		t.Fatalf("load: %s %v", raw, err)
	}
	return client{peer: peer, conn: c, token: "test-token", grant: grant}
}

// Use the normal GPP path, including classification and approval. Replace
// only the database/sql connection, and verify issued statements and commits.
func databaseFixture(t *testing.T, open *func(driver.Connector) *sql.DB) func() sqlmock.Sqlmock {
	t.Helper()
	before := *open
	t.Cleanup(func() { *open = before })
	dbs := make(chan *sql.DB, 1)
	*open = func(driver.Connector) *sql.DB { return <-dbs }
	return func() sqlmock.Sqlmock {
		t.Helper()
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		dbs <- db
		t.Cleanup(func() {
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Error(err)
			}
		})
		mock.ExpectBegin()
		return mock
	}
}

// checkGuarded checks that the database connect opens runs its driver behind
// the guard, with options.
func checkGuarded(t *testing.T, open *func(driver.Connector) *sql.DB, options guardOption, connect func(dialFunc) (*sql.DB, error)) {
	t.Helper()
	before := *open
	t.Cleanup(func() { *open = before })
	var connector driver.Connector
	*open = func(c driver.Connector) *sql.DB {
		connector = c
		return before(c)
	}
	dialsBehindGuard(t, options, connect)
	if _, ok := connector.(*guardedConnector); !ok {
		t.Fatalf("the driver's connector is %T, not the guard", connector)
	}
}

func TestEnterpriseRefusalsComeFromTheReadBudget(t *testing.T) {
	// The SQL Server and Oracle drivers have no message limit of their own,
	// so a driver error reads as too large only once the budget ran out.
	err := errors.New("read tcp: connection reset by peer")
	if oversized(err, shared.NewReadBudget(maxServerRead)) || oversized(nil, exceeded(t)) || !oversized(err, exceeded(t)) {
		t.Fatal("want only an error after the read budget ran out taken as too large")
	}
}
