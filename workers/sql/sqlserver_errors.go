//go:build sqlserver

package main

import (
	"context"
	"errors"
	"slices"

	mssql "github.com/microsoft/go-mssqldb"
)

// refusedCommit reports whether err is SQL Server's own answer to COMMIT,
// rather than an error the driver or the connection produced, or an answer
// that leaves the outcome unknown. Once the call has ended, the driver
// cancels the COMMIT with an attention, and an error the server reports then
// may answer that instead. A fatal error, which go-mssqldb reports as
// ServerError or which has a severity of 20 or more, ends the server's task
// and the connection part-way, for example when the session is killed while
// COMMIT waits for a synchronous replica: the change may have been applied.
func refusedCommit(ctx context.Context, err error) bool {
	var e mssql.Error
	var severed mssql.ServerError
	if ctx.Err() != nil || !errors.As(err, &e) || errors.As(err, &severed) {
		return false
	}
	// The error that describes an answer is its last; one before it may
	// have been the fatal one.
	fatal := func(x mssql.Error) bool { return x.Class >= 20 }
	return !fatal(e) && !slices.ContainsFunc(e.All, fatal)
}
