package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"testing"

	shared "github.com/gaterook/grai/internal/worker"
)

// committer is a driver whose transactions end with commit.
type committer struct{ commit func() error }

func (c committer) Connect(context.Context) (driver.Conn, error) { return c, nil }
func (c committer) Driver() driver.Driver                        { return nil }
func (c committer) Prepare(string) (driver.Stmt, error)          { return nil, errors.New("not supported") }
func (c committer) Close() error                                 { return nil }
func (c committer) Begin() (driver.Tx, error)                    { return c, nil }
func (c committer) Commit() error                                { return c.commit() }
func (c committer) Rollback() error                              { return nil }

// committing runs commit on a transaction whose driver's COMMIT runs f, in a
// call that ends when f calls end, or before commit if ended is set. It
// reports whether the driver's COMMIT ran, whether the call's commit mark
// was set while it ran, and what commit returned.
func committing(t *testing.T, ended bool, f func(end func()) error) (sent, marked bool, err error) {
	t.Helper()
	mark := &commitMark{}
	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), commitKey{}, mark))
	defer cancel()
	db := sql.OpenDB(committer{func() error {
		sent, marked = true, mark.on.Load()
		return f(cancel)
	}})
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ended {
		cancel()
	}
	err = commit(ctx, tx)
	if mark.on.Load() {
		t.Error("the commit mark outlived the COMMIT")
	}
	return sent, marked, err
}

func TestCommitReportsWhatTheWorkerKnows(t *testing.T) {
	if sent, _, err := committing(t, true, func(func()) error { return nil }); sent || !errors.Is(err, context.Canceled) {
		t.Errorf("a call that had ended sent COMMIT %v and reported %v, want its cancellation", sent, err)
	}
	if sent, marked, err := committing(t, false, func(func()) error { return nil }); err != nil || !sent || !marked {
		t.Errorf("a COMMIT that succeeded reported %v, sent %v, marked %v", err, sent, marked)
	}
	// Only the database's own answer says the change was not applied. The
	// call reports it even if its time runs out while it cleans up.
	budget := shared.NewReadBudget(maxServerRead)
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for _, refused := range serverErrors(t) {
		_, _, err := committing(t, false, func(func()) error { return refused })
		if err == nil || refusal(ended, err, budget).Error() != refused.Error() {
			t.Errorf("a COMMIT the database refused with %v reported %v", refused, err)
		}
		// A refusal that arrives once the call has ended answers the COMMIT
		// unless the driver has cancelled it by then.
		want := errCommitUnknown.Error()
		if lateRefusalsAnswerCommit {
			want = refused.Error()
		}
		late := func(end func()) error { end(); return refused }
		if _, _, err := committing(t, false, late); err == nil || refusal(ended, err, budget).Error() != want {
			t.Errorf("a COMMIT refused with %v once the call had ended reported %v, want %q", refused, err, want)
		}
	}
	for _, broken := range []error{io.ErrUnexpectedEOF, driver.ErrBadConn, context.DeadlineExceeded, errDriverFailed} {
		if _, _, err := committing(t, false, func(func()) error { return broken }); err != errCommitUnknown {
			t.Errorf("a COMMIT that failed with %v reported %v", broken, err)
		}
	}
}

func TestTimeoutNamesOnlyErrorsAfterTheDeadline(t *testing.T) {
	budget := shared.NewReadBudget(maxServerRead)
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	broken := errors.New("Error 1062 (23000): Duplicate entry")
	for _, tc := range []struct {
		ctx       context.Context
		err, want error
	}{
		{ended, notTimeout{broken}, broken},
		{ended, broken, context.Canceled},
		{t.Context(), notTimeout{broken}, broken},
		{ended, errCommitUnknown, errCommitUnknown},
		{ended, notTimeout{errCommitUnknown}, errCommitUnknown},
		{ended, errPartialBatch, errPartialBatch},
		// The worker's verdict on an answer it read is never the timeout.
		{ended, errAnswer, errAnswer},
	} {
		got := refusal(tc.ctx, tc.err, budget)
		if got != tc.want {
			t.Errorf("refusal(%v, %v) = %v, want %v", tc.ctx.Err(), tc.err, got, tc.want)
		}
	}
	// A COMMIT with an unknown outcome is reported as such, even when the
	// call also ran out of its read budget.
	if got := refusal(ended, errCommitUnknown, exceeded(t)); got != errCommitUnknown {
		t.Errorf("a COMMIT with an unknown outcome reported %v", got)
	}
	// So is a CockroachDB batch that may have been applied in part.
	if got := refusal(ended, errPartialBatch, exceeded(t)); got != errPartialBatch {
		t.Errorf("a batch that may have been applied in part reported %v", got)
	}
	if got := refusal(t.Context(), notTimeout{broken}, exceeded(t)); got != errTooLarge {
		t.Errorf("a call that ran out of its read budget in time reported %v", got)
	}
	if publicError(errCommitUnknown) != errCommitUnknown.Error() {
		t.Errorf("the unknown outcome of a COMMIT is reported as %q", publicError(errCommitUnknown))
	}
	for _, tc := range []struct {
		ctx  context.Context
		err  error
		want error
	}{
		{t.Context(), nil, nil},
		{t.Context(), broken, notTimeout{broken}},
		{ended, broken, broken},
		// Errors that refusal never takes for the timeout stay as they are.
		{t.Context(), errTooLarge, errTooLarge},
		{t.Context(), errAnswer, errAnswer},
		{t.Context(), notTimeout{broken}, notTimeout{broken}},
	} {
		err := tc.err
		markInTime(tc.ctx, &err)
		if err != tc.want {
			t.Errorf("markInTime(%v, %v) = %v, want %v", tc.ctx.Err(), tc.err, err, tc.want)
		}
	}
}
