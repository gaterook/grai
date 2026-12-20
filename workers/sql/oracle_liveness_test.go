//go:build oracle

package main

import (
	"context"
	"fmt"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	shared "github.com/gaterook/grai/internal/worker"
	"github.com/sijms/go-ora/v2/network"
)

// lateRefusalsAnswerCommit is unset, as go-ora interrupts a COMMIT with a
// break once the call has ended.
const lateRefusalsAnswerCommit = false

// serverErrors returns errors that Oracle reports for a COMMIT it refuses.
func serverErrors(*testing.T) []error {
	return []error{&network.OracleError{ErrCode: 2091, ErrMsg: "ORA-02091: transaction rolled back"}}
}

func TestOracleCommitAnswersThatLeaveTheOutcomeUnknown(t *testing.T) {
	// These answers say that a distributed commit is in doubt or that the
	// session ended while it committed. They were reported as the
	// database's refusal, so a person could retry a change the database had
	// applied.
	ora := func(code int, message string) *network.OracleError {
		return &network.OracleError{ErrCode: code, ErrMsg: message}
	}
	budget := shared.NewReadBudget(maxServerRead)
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		err     error
		unknown bool
	}{
		{ora(2053, "ORA-02053: transaction 1.23.456 committed, some remote DBs may be in-doubt"), true},
		{ora(2054, "ORA-02054: transaction 1.23.456 in-doubt"), true},
		{fmt.Errorf("commit: %w", ora(2054, "ORA-02054: transaction 1.23.456 in-doubt")), true},
		{ora(1092, "ORA-01092: ORACLE instance terminated. Disconnection forced"), true},
		// Errors after which go-ora takes the connection for lost.
		{ora(28, "ORA-00028: your session has been killed"), true},
		{ora(1089, "ORA-01089: immediate shutdown or close in progress - no operations are permitted"), true},
		{ora(3113, "ORA-03113: end-of-file on communication channel"), true},
		// The database refused the COMMIT and rolled the change back.
		{ora(2091, "ORA-02091: transaction rolled back"), false},
		{ora(2290, "ORA-02290: check constraint (APP.NOTES_BODY) violated"), false},
		{ora(1, "ORA-00001: unique constraint (APP.NOTES_PK) violated"), false},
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

func TestOracleRefusalKeepsItsMessageDuringSlowRollback(t *testing.T) {
	grant := gpp.EgressGrant{TCP: []string{"127.0.0.1:1521"}, Hosts: []string{"127.0.0.1"}, AllowPrivate: []string{"127.0.0.0/8"}}
	refusalsKeepTheirMessage(t, &oracleOpen, enterpriseClient(t, oracleConfig(1521), grant, "test"), "SELECT id FROM notes")
}
