//go:build !sqlserver && !oracle

package main

import (
	"context"
	"errors"
	"strings"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"modernc.org/sqlite"
)

// refusedCommit reports whether err is the database's refusal of COMMIT,
// rather than an error its driver or the connection produced, or an answer
// that leaves the outcome unknown. pgx reports a COMMIT that the server
// answered with ROLLBACK as ErrTxCommitRollback. No driver in this build has
// the server answer a cancellation in place of the COMMIT:
// go-sql-driver/mysql sends COMMIT without the call's context, SQLite ends
// its own wait with the context's error, and pgx stops reading at a deadline
// and sends its cancel request only after that. So such an error answers the
// COMMIT even once the call has ended.
func refusedCommit(_ context.Context, err error) bool {
	var my *mysql.MySQLError
	var pg *pgconn.PgError
	var lite *sqlite.Error
	switch {
	case errors.As(err, &my):
		return !mysqlCommitUnknown(my)
	case errors.As(err, &pg):
		return !postgresCommitUnknown(pg)
	}
	return errors.As(err, &lite) || errors.Is(err, pgx.ErrTxCommitRollback)
}

// mysqlCommitUnknown reports whether a MySQL or MariaDB error that answers
// COMMIT says that the connection to the database ended before the database
// confirmed it. Codes 2000 to 2999 belong to the MySQL client library and no
// server sends them: a proxy relays one, such as 2013 "Lost connection to
// MySQL server during query", when it loses its server connection. SQLSTATE
// class 08 is a connection exception, after which the server or proxy closes
// the connection. 1047, an unknown command, is also in class 08, but the
// server keeps the connection and has not run the command.
func mysqlCommitUnknown(e *mysql.MySQLError) bool {
	return e.Number >= 2000 && e.Number < 3000 || e.SQLState[0] == '0' && e.SQLState[1] == '8' && e.Number != 1047
}

// postgresCommitUnknown reports whether a PostgreSQL error that answers
// COMMIT leaves its outcome unknown. CockroachDB, which the worker serves as
// PostgreSQL, answers 40003 (statement_completion_unknown) when it cannot
// tell whether the commit happened, and XXA00 when it committed the
// transaction but a schema change in it then failed: its hint says that some
// of the other statements may have been committed. A PostgreSQL server does
// not answer a COMMIT with a connection exception (class 08), but a proxy
// such as PgBouncer does when it loses its server connection, and 08007 is
// the standard code for a transaction whose resolution is unknown.
func postgresCommitUnknown(e *pgconn.PgError) bool {
	return e.Code == "40003" || e.Code == "XXA00" || strings.HasPrefix(e.Code, "08")
}
