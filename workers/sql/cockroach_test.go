//go:build !sqlserver && !oracle

package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgproto3"
)

// pgReadErrors are errors that answer the worker's read of
// autocommit_before_ddl: answers that end the session, a proxy's answers when
// it lost its server connection, the answer to a cancelled statement, and
// the answer of a server that does not know the function.
var pgReadErrors = map[string]pgproto3.ErrorResponse{
	"57P01": {Severity: "FATAL", Code: "57P01", Message: "server is shutting down"},
	"08P01": {Severity: "FATAL", Code: "08P01", Message: "server conn crashed?"},
	"08006": {Severity: "ERROR", Code: "08006", Message: "server connection failed"},
	"57014": {Severity: "ERROR", Code: "57014", Message: "query execution canceled"},
	"42883": {Severity: "ERROR", Code: "42883", Message: "unknown signature: current_setting(string, bool)"},
}

// pgStatementErrors are CockroachDB's answers to statements of a batch, as
// v26.3.5 gives them.
var pgStatementErrors = map[string]pgproto3.ErrorResponse{
	"57000": {Severity: "ERROR", Code: "57000", Message: `this schema change is disallowed because table "notes" is locked and this operation cannot automatically unlock the table`},
	"42703": {Severity: "ERROR", Code: "42703", Message: `column "no_such_column" does not exist`},
	"42601": {Severity: "ERROR", Code: "42601", Message: `ttl_expiration_expression "not valid sql (((" must be a valid expression: at or near "sql": syntax error`},
	"23505": {Severity: "ERROR", Code: "23505", Message: `duplicate key value violates unique constraint "notes_pkey"`},
	"0A000": {Severity: "ERROR", Code: "0A000", Message: `at or near "brin": syntax error: unimplemented: this syntax`},
	"40003": {Severity: "ERROR", Code: "40003", Message: "result is ambiguous: error=rpc error: code = Unavailable desc = transport is closing [exhausted]"},
	"40001": {Severity: "ERROR", Code: "40001", Message: "restart transaction: TransactionRetryWithProtoRefreshError: injected by `inject_retry_errors_on_commit_enabled` session variable"},
	// A server that shuts down ends the session.
	"57P01": {Severity: "FATAL", Code: "57P01", Message: "server is shutting down"},
}

// The statements that the worker and pgx send around a batch.
const (
	txRead     = "SELECT current_setting('autocommit_before_ddl', true)"
	txBegin    = "begin"
	txRollback = "rollback"
	txCommit   = "commit"
)

// cockroachCase is an approved batch, the fake server that answers it, the
// statements the server must get, and the message of the call's error, if
// the call must fail. A call with ms set has that statement timeout.
type cockroachCase struct {
	name, sql string
	fake      pgCommitFake
	seen      []string
	fails     string
	ms        int
}

func runCockroachCases(t *testing.T, cases []cockroachCase) {
	t.Helper()
	core := inProcess(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := tc.fake
			fake.commitTag, fake.seen = "COMMIT", &statementLog{}
			c := hostile(core, "postgres", loopback(t, fake.serve), "disable")
			if tc.ms > 0 {
				c = timeLimited(c, tc.ms)
			}
			res, err := c.within10s(t, "sql_execute", tc.sql)
			switch {
			case tc.fails == "" && (err != nil || !strings.Contains(string(res.StructuredContent), `"committed":true`)):
				t.Fatalf("want the batch committed, got %v %s", err, res.StructuredContent)
			case tc.fails != "" && (err == nil || !strings.Contains(err.Error(), tc.fails)):
				t.Fatalf("want the call to fail with %q, got %v", tc.fails, err)
			}
			// The exact text tells a read-write BEGIN from "begin read only".
			seen := fake.seen.all()
			for i := range seen {
				seen[i] = strings.TrimSpace(seen[i])
			}
			if !slices.Equal(seen, tc.seen) {
				t.Fatalf("the server got %q, want %q", seen, tc.seen)
			}
		})
	}
}

func TestCockroachBatch(t *testing.T) {
	const (
		insert   = "INSERT INTO notes (id) VALUES (2)"
		another  = "INSERT INTO notes (id) VALUES (3)"
		index    = "CREATE INDEX notes_body ON notes (body)"
		brin     = "CREATE INDEX notes_brin ON notes USING brin (body)"
		expiring = "ALTER TABLE notes SET (ttl_expiration_expression = 'not valid sql (((')"
		update   = "UPDATE notes SET body='x' WHERE id=1"
		remove   = "DELETE FROM notes WHERE id=2"
		mixed    = insert + "; " + index
		reversed = index + "; " + insert
		timedOut = "SQL operation timed out."
	)
	// cockroach returns f as CockroachDB with autocommit_before_ddl set to
	// setting, or unknown to it if setting is empty.
	cockroach := func(setting string, f pgCommitFake) pgCommitFake {
		f.cockroach, f.setting = true, setting
		return f
	}
	on := func(f pgCommitFake) pgCommitFake { return cockroach("on", f) }
	t.Run("setting on", func(t *testing.T) {
		// With autocommit_before_ddl on, its default since version 25.1,
		// CockroachDB commits the open transaction before each schema change
		// and runs the schema change and every statement after it on its
		// own. GRAI runs the batch as CockroachDB has it, and a failure once
		// CockroachDB may have committed part of the batch says so: never
		// that the batch failed, timed out, or that the COMMIT's outcome is
		// unknown, which would say that none of it, or all of it at once, was
		// applied.
		runCockroachCases(t, []cockroachCase{
			{name: "committed", sql: mixed, fake: on(pgCommitFake{}), seen: []string{txRead, txBegin, insert, index, txCommit}},
			// CockroachDB reports a column that does not exist, and a syntax
			// error in a storage parameter's expression, only once it has
			// committed the statements before them.
			{name: "schema change refused", sql: mixed, fake: on(pgCommitFake{refuse: map[string]string{index: "42703"}, afterCommit: true}), seen: []string{txRead, txBegin, insert, index, txRollback}, fails: errPartialBatch.Error()},
			{name: "schema change refused with a syntax error", sql: insert + "; " + expiring, fake: on(pgCommitFake{refuse: map[string]string{expiring: "42601"}, afterCommit: true}), seen: []string{txRead, txBegin, insert, expiring, txRollback}, fails: errPartialBatch.Error()},
			{name: "schema change completed, then a data change refused", sql: reversed, fake: on(pgCommitFake{refuse: map[string]string{insert: "23505"}, afterCommit: true}), seen: []string{txRead, txBegin, index, insert, txRollback}, fails: errPartialBatch.Error()},
			// Once an earlier schema change has committed, a refusal comes
			// outside any transaction, whatever CockroachDB refuses.
			{name: "schema change refused once an earlier one committed", sql: reversed + "; " + brin, fake: on(pgCommitFake{refuse: map[string]string{brin: "0A000"}, afterCommit: true}), seen: []string{txRead, txBegin, index, insert, brin, txRollback}, fails: errPartialBatch.Error()},
			// An answer that leaves the outcome unknown, or a refused COMMIT,
			// says so whatever status follows it.
			{name: "outcome unknown at a schema change", sql: mixed, fake: on(pgCommitFake{refuse: map[string]string{index: "40003"}}), seen: []string{txRead, txBegin, insert, index, txRollback}, fails: errPartialBatch.Error()},
			{name: "commit refused, transaction failed", sql: mixed, fake: on(pgCommitFake{refuse: map[string]string{txCommit: "40001"}}), seen: []string{txRead, txBegin, insert, index, txCommit}, fails: errPartialBatch.Error()},
			{name: "commit refused", sql: mixed, fake: on(pgCommitFake{commitError: "40001"}), seen: []string{txRead, txBegin, insert, index, txCommit}, fails: errPartialBatch.Error()},
			{name: "commit outcome unknown", sql: mixed, fake: on(pgCommitFake{commitError: "40003"}), seen: []string{txRead, txBegin, insert, index, txCommit}, fails: errPartialBatch.Error()},
			{name: "schema change failed after commit", sql: mixed, fake: on(pgCommitFake{commitError: "XXA00"}), seen: []string{txRead, txBegin, insert, index, txCommit}, fails: errPartialBatch.Error()},
			{name: "connection lost at a schema change", sql: mixed, fake: on(pgCommitFake{hangUpAt: index}), seen: []string{txRead, txBegin, insert, index}, fails: errPartialBatch.Error()},
			{name: "server shut down at a schema change", sql: mixed, fake: on(pgCommitFake{refuse: map[string]string{index: "57P01"}}), seen: []string{txRead, txBegin, insert, index}, fails: errPartialBatch.Error()},
			{name: "connection lost at commit", sql: mixed, fake: on(pgCommitFake{commitError: "08P01"}), seen: []string{txRead, txBegin, insert, index, txCommit}, fails: errPartialBatch.Error()},
			{name: "timed out at a schema change", sql: mixed, fake: on(pgCommitFake{holdAt: index}), seen: []string{txRead, txBegin, insert, index}, fails: errPartialBatch.Error(), ms: 500},
			{name: "timed out at commit", sql: mixed, fake: on(pgCommitFake{hold: true}), seen: []string{txRead, txBegin, insert, index, txCommit}, fails: errPartialBatch.Error(), ms: 500},
			// Before that, CockroachDB has committed none of the batch: it
			// has not started a schema change, or only the batch's first
			// statement, which it runs on its own and which failed. Nor has
			// it when it refuses a schema change before it commits, as it
			// refuses one that it cannot parse, such as an index of a kind it
			// lacks: the transaction has then failed.
			{name: "schema change refused before the commit", sql: insert + "; " + brin, fake: on(pgCommitFake{refuse: map[string]string{brin: "0A000"}}), seen: []string{txRead, txBegin, insert, brin, txRollback}, fails: failedMessage},
			{name: "data change refused before any schema change", sql: insert + "; " + another + "; " + index, fake: on(pgCommitFake{refuse: map[string]string{another: "23505"}}), seen: []string{txRead, txBegin, insert, another, txRollback}, fails: failedMessage},
			{name: "first statement, a schema change, refused", sql: reversed, fake: on(pgCommitFake{refuse: map[string]string{index: "57000"}}), seen: []string{txRead, txBegin, index, txRollback}, fails: failedMessage},
			{name: "connection lost before any schema change", sql: mixed, fake: on(pgCommitFake{hangUpAt: insert}), seen: []string{txRead, txBegin, insert}, fails: failedMessage},
			{name: "timed out before any schema change", sql: mixed, fake: on(pgCommitFake{holdAt: insert}), seen: []string{txRead, txBegin, insert}, fails: timedOut, ms: 500},
			{name: "timed out at the first statement, a schema change", sql: reversed, fake: on(pgCommitFake{holdAt: index}), seen: []string{txRead, txBegin, index}, fails: timedOut, ms: 500},
			// An answer other than off counts as on.
			{name: "setting other than off", sql: mixed, fake: cockroach("yes", pgCommitFake{refuse: map[string]string{index: "42703"}, afterCommit: true}), seen: []string{txRead, txBegin, insert, index, txRollback}, fails: errPartialBatch.Error()},
		})
	})
	// With autocommit_before_ddl off, as an operator's role or database
	// default may have it, or on a version that does not know it, the batch
	// is one transaction, as on PostgreSQL.
	for name, setting := range map[string]string{"setting off": "off", "setting unknown": ""} {
		f := func(f pgCommitFake) pgCommitFake { return cockroach(setting, f) }
		t.Run(name, func(t *testing.T) {
			runCockroachCases(t, []cockroachCase{
				{name: "committed", sql: mixed, fake: f(pgCommitFake{}), seen: []string{txRead, txBegin, insert, index, txCommit}},
				{name: "schema change refused", sql: mixed, fake: f(pgCommitFake{refuse: map[string]string{index: "57000"}}), seen: []string{txRead, txBegin, insert, index, txRollback}, fails: failedMessage},
				{name: "commit refused", sql: mixed, fake: f(pgCommitFake{commitError: "40001"}), seen: []string{txRead, txBegin, insert, index, txCommit}, fails: failedMessage},
				{name: "schema change failed after commit", sql: mixed, fake: f(pgCommitFake{commitError: "XXA00"}), seen: []string{txRead, txBegin, insert, index, txCommit}, fails: errCommitUnknown.Error()},
				{name: "timed out at a schema change", sql: mixed, fake: f(pgCommitFake{holdAt: index}), seen: []string{txRead, txBegin, insert, index}, fails: timedOut, ms: 500},
			})
		})
	}
	t.Run("setting read fails", func(t *testing.T) {
		// An error that answers the read is reported as it is, and none of
		// the batch runs.
		read := func(answer string) pgCommitFake { return pgCommitFake{cockroach: true, readError: answer} }
		runCockroachCases(t, []cockroachCase{
			{name: "server shutting down", sql: mixed, fake: read("57P01"), seen: []string{txRead}, fails: failedMessage},
			{name: "proxy lost its server", sql: mixed, fake: read("08P01"), seen: []string{txRead}, fails: failedMessage},
			{name: "proxy lost its server connection", sql: mixed, fake: read("08006"), seen: []string{txRead}, fails: failedMessage},
			{name: "read cancelled", sql: mixed, fake: read("57014"), seen: []string{txRead}, fails: failedMessage},
			{name: "function unknown", sql: mixed, fake: read("42883"), seen: []string{txRead}, fails: failedMessage},
			{name: "connection lost", sql: mixed, fake: read("hang up"), seen: []string{txRead}, fails: failedMessage},
			{name: "timed out", sql: mixed, fake: read("hold"), seen: []string{txRead}, fails: timedOut, ms: 500},
			// A setting is text: an answer of another type is no database's.
			{name: "answer of another type", sql: mixed, fake: pgCommitFake{cockroach: true, setting: "1", settingType: 20}, seen: []string{txRead}, fails: failedMessage},
		})
	})
	t.Run("others", func(t *testing.T) {
		// Batches without a schema change, or of one statement, and
		// PostgreSQL, run as before, without the read.
		runCockroachCases(t, []cockroachCase{
			{name: "data changes only", sql: update + "; " + remove, fake: on(pgCommitFake{}), seen: []string{txBegin, update, remove, txCommit}},
			{name: "one schema change", sql: index, fake: on(pgCommitFake{}), seen: []string{txBegin, index, txCommit}},
			{name: "one schema change, commit outcome unknown", sql: index, fake: on(pgCommitFake{commitError: "40003"}), seen: []string{txBegin, index, txCommit}, fails: errCommitUnknown.Error()},
			{name: "postgresql", sql: mixed, fake: pgCommitFake{setting: "on"}, seen: []string{txBegin, insert, index, txCommit}},
			{name: "postgresql, schema change refused", sql: mixed, fake: pgCommitFake{setting: "on", refuse: map[string]string{index: "42703"}}, seen: []string{txBegin, insert, index, txRollback}, fails: failedMessage},
		})
	})
}
