//go:build !sqlserver && !oracle

package main

import (
	"context"
	"database/sql"
	"fmt"
	"testing"

	shared "github.com/gaterook/grai/internal/worker"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// lateRefusalsAnswerCommit is set where no driver has the server answer a
// cancellation in place of a COMMIT.
const lateRefusalsAnswerCommit = true

// serverErrors returns errors that MySQL, PostgreSQL and SQLite report for a
// COMMIT they refuse.
func serverErrors(t *testing.T) []error {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, lite := db.Exec("CREATE TABLE t(a); CREATE TABLE t(a)")
	if lite == nil {
		t.Fatal("SQLite created a table twice")
	}
	mine := &mysql.MySQLError{Number: 1180, SQLState: [5]byte{'H', 'Y', '0', '0', '0'}, Message: "Got error 28 during COMMIT"}
	return []error{
		mine,
		fmt.Errorf("commit: %w", mine),
		&pgconn.PgError{Severity: "ERROR", Code: "40001", Message: "could not serialize access due to read/write dependencies among transactions"},
		pgx.ErrTxCommitRollback,
		lite,
	}
}

func TestCommitAnswersThatLeaveTheOutcomeUnknown(t *testing.T) {
	my := func(number uint16, state, message string) error {
		e := &mysql.MySQLError{Number: number, Message: message}
		copy(e.SQLState[:], state)
		return e
	}
	pg := func(severity, code, message string) error {
		return &pgconn.PgError{Severity: severity, Code: code, Message: message}
	}
	lost := my(2013, "HY000", "Lost connection to MySQL server during query")
	budget := shared.NewReadBudget(maxServerRead)
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		err     error
		unknown bool
	}{
		// The database, or a proxy in front of it, lost track of the COMMIT.
		{pg("ERROR", "40003", "result is ambiguous: error=rpc error: code = Unavailable desc = transport is closing [exhausted]"), true},
		// CockroachDB committed, then a schema change of the transaction failed.
		{pg("ERROR", "XXA00", "transaction committed but schema change aborted with error: (23505): duplicate key value violates unique constraint \"notes_v\""), true},
		{pg("FATAL", "08P01", "server conn crashed?"), true},
		{pg("ERROR", "08007", "transaction resolution unknown"), true},
		{lost, true},
		{fmt.Errorf("commit: %w", lost), true},
		{my(2000, "HY000", "Unknown MySQL error"), true},
		{my(2999, "HY000", "the last client library code"), true},
		{my(1053, "08S01", "Server shutdown in progress"), true},
		{my(1927, "08S01", "Connection killed by the proxy: lost connection to the server"), true},
		// The database refused the COMMIT, so the change was not applied.
		{pg("ERROR", "40001", "could not serialize access due to read/write dependencies among transactions"), false},
		{pg("ERROR", "23503", `insert or update on table "pets" violates foreign key constraint "pets_owner_fkey"`), false},
		{my(1180, "HY000", "Got error 28 during COMMIT"), false},
		{my(1213, "40001", "Deadlock found when trying to get lock; try restarting transaction"), false},
		{my(1317, "70100", "Query execution was interrupted"), false},
		{my(1047, "08S01", "Unknown command"), false},
		{my(1999, "HY000", "a server error numbered just below the client library's codes"), false},
		{my(3000, "HY000", "File './app/notes.ibd' is corrupted"), false},
	} {
		// In this build an answer means the same whether or not the call
		// ended before it came.
		for _, late := range []bool{false, true} {
			_, _, err := committing(t, false, func(end func()) error {
				if late {
					end()
				}
				return tc.err
			})
			switch {
			case tc.unknown && err != errCommitUnknown:
				t.Errorf("a COMMIT answered with %v (late %v) reported %v, want the unknown outcome", tc.err, late, err)
			case !tc.unknown && (err == nil || refusal(ended, err, budget) != tc.err):
				t.Errorf("a COMMIT answered with %v (late %v) reported %v, want the refusal", tc.err, late, err)
			}
		}
	}
}
