//go:build sqlserver

package main

import (
	"context"
	"fmt"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	shared "github.com/gaterook/grai/internal/worker"
	mssql "github.com/microsoft/go-mssqldb"
)

// lateRefusalsAnswerCommit is unset, as go-mssqldb cancels a COMMIT with an
// attention once the call has ended.
const lateRefusalsAnswerCommit = false

// serverErrors returns errors that SQL Server reports for a COMMIT it
// refuses.
func serverErrors(*testing.T) []error {
	return []error{
		mssql.Error{Number: 3902, Class: 16, Message: "The COMMIT TRANSACTION request has no corresponding BEGIN TRANSACTION."},
	}
}

func TestSQLServerCommitAnswersThatLeaveTheOutcomeUnknown(t *testing.T) {
	// A fatal error ends the server's task and the connection while it
	// commits. It was reported as the database's refusal, so a person could
	// retry a change the database had applied.
	killed := mssql.Error{Number: 596, Class: 21, Message: "Cannot continue the execution because the session is in the kill state."}
	severe := mssql.Error{Number: 0, Class: 20, Message: "A severe error occurred on the current command.  The results, if any, should be discarded."}
	budget := shared.NewReadBudget(maxServerRead)
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		err     error
		unknown bool
	}{
		// go-mssqldb's error for a fatal error that severs the connection.
		{mssql.ServerError{}, true},
		{fmt.Errorf("commit: %w", mssql.ServerError{}), true},
		{killed, true},
		{severe, true},
		// The answer is described by its last error; an earlier one was fatal.
		{mssql.Error{Number: 3998, Class: 16, Message: "Uncommittable transaction is detected at the end of the batch. The transaction is rolled back.", All: []mssql.Error{killed, {Number: 3998, Class: 16}}}, true},
		// The server kept the connection and did not commit the change.
		{mssql.Error{Number: 3902, Class: 16, Message: "The COMMIT TRANSACTION request has no corresponding BEGIN TRANSACTION."}, false},
		{mssql.Error{Number: 3930, Class: 16, Message: "The current transaction cannot be committed and cannot support operations that write to the log file. Roll back the transaction."}, false},
		{mssql.Error{Number: 1205, Class: 13, Message: "Transaction was deadlocked on lock resources with another process and has been chosen as the deadlock victim. Rerun the transaction."}, false},
		{mssql.Error{Number: 50000, Class: 19, Message: "the most severe error that keeps the connection", All: []mssql.Error{{Number: 3902, Class: 16}, {Number: 50000, Class: 19}}}, false},
		// go-mssqldb's own answer when the server has already rolled back.
		{mssql.Error{Message: "server does not have an active transaction: the transaction was aborted by the server, likely due to an error while SET XACT_ABORT is ON; any changes have been rolled back"}, false},
	} {
		_, _, err := committing(t, false, func(func()) error { return tc.err })
		switch {
		case tc.unknown && err != errCommitUnknown:
			t.Errorf("a COMMIT answered with %v reported %v, want the unknown outcome", tc.err, err)
		case !tc.unknown && (err == nil || refusal(ended, err, budget).Error() != tc.err.Error()):
			t.Errorf("a COMMIT answered with %v reported %v, want the refusal", tc.err, err)
		}
	}
}

func TestSQLServerRefusalKeepsItsMessageDuringSlowRollback(t *testing.T) {
	grant := gpp.EgressGrant{TCP: []string{"127.0.0.1:1433"}, Hosts: []string{"127.0.0.1"}, AllowPrivate: []string{"127.0.0.0/8"}}
	refusalsKeepTheirMessage(t, &sqlServerOpen, enterpriseClient(t, serverConfig(), grant, "test"), "SELECT id FROM dbo.notes")
}
