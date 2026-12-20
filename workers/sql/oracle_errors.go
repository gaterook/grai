//go:build oracle

package main

import (
	"context"
	"errors"

	"github.com/sijms/go-ora/v2/network"
)

// refusedCommit reports whether err is Oracle's own answer to COMMIT, rather
// than an error the driver or the connection produced, or an answer that
// leaves the outcome unknown. Once the call has ended, go-ora interrupts the
// COMMIT with a break, and the server may answer that with ORA-01013 instead.
// ORA-02053 and ORA-02054 say that a distributed commit is in doubt.
// ORA-01092, and the errors after which go-ora takes the connection for lost,
// such as ORA-00028 (session killed), end the session while it commits; for
// most of them go-ora's Commit already returns driver.ErrBadConn.
func refusedCommit(ctx context.Context, err error) bool {
	var e *network.OracleError
	if ctx.Err() != nil || !errors.As(err, &e) {
		return false
	}
	switch e.ErrCode {
	case 2053, 2054, 1092:
		return false
	}
	return !e.Bad()
}
