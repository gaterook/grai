//go:build sqlserver || oracle

package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// slowDriver refuses or holds every statement, and rolls a transaction back
// only once its call has ended, as a server that takes long to undo a large
// change does.
type slowDriver struct{ refused bool }

func (d slowDriver) Connect(context.Context) (driver.Conn, error) {
	return &slowConn{refused: d.refused}, nil
}

func (slowDriver) Driver() driver.Driver { return nil }

type slowConn struct {
	refused bool
	call    context.Context
}

func (c *slowConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (c *slowConn) Close() error                        { return nil }
func (c *slowConn) Begin() (driver.Tx, error)           { return nil, errors.New("not supported") }
func (c *slowConn) Commit() error                       { return errors.New("not supported") }

func (c *slowConn) BeginTx(ctx context.Context, _ driver.TxOptions) (driver.Tx, error) {
	c.call = ctx
	return c, nil
}

func (c *slowConn) ExecContext(ctx context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
	if c.refused {
		return nil, errors.New("refused")
	}
	<-ctx.Done()
	return nil, errors.New("connection reset by peer")
}

func (c *slowConn) Rollback() error {
	<-c.call.Done()
	return nil
}

// refusalsKeepTheirMessage checks that a statement the database refused in
// time keeps its message while the rollback after it runs past the
// deadline, and that one still running at the deadline reports the timeout.
func refusalsKeepTheirMessage(t *testing.T, open *func(driver.Connector) *sql.DB, c client, statement string) {
	t.Helper()
	before := *open
	t.Cleanup(func() { *open = before })
	var cfg map[string]any
	if err := json.Unmarshal(c.conn.Config, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["advanced"] = object{"statementTimeoutMs": 300}
	c.conn.Config = js(cfg)
	for _, tc := range []struct {
		refused bool
		want    string
	}{{true, failedMessage}, {false, "SQL operation timed out."}} {
		*open = func(driver.Connector) *sql.DB { return sql.OpenDB(guard(slowDriver{tc.refused})) }
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		_, err := c.call(ctx, "slow", "sql_query", object{"sql": statement}, false)
		if ctx.Err() != nil {
			t.Fatalf("the tool call did not answer within 10 s: %v", err)
		}
		cancel()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("refused %v: want %q, got %v", tc.refused, tc.want, err)
		}
	}
}
