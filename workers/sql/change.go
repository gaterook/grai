package main

import (
	"context"
	"database/sql"
	"github.com/gaterook/grai/internal/gpp"
)

func (q query) change(ctx context.Context, tx *sql.Tx, limits gpp.Limits) (gpp.ToolResult, error) {
	var p progress
	return q.changeCounting(ctx, tx, limits, &p)
}

// progress counts the statements of a batch that changeCounting handed to
// the driver, which may then have sent them, and those that completed.
type progress struct{ sent, done int }

// changeCounting is change, and counts in *p how far the batch got, so that
// a caller can tell what a failed batch may have run.
func (q query) changeCounting(ctx context.Context, tx *sql.Tx, limits gpp.Limits, p *progress) (gpp.ToolResult, error) {
	var total int64
	var empty gpp.ToolResult
	results := []object{}
	for _, st := range q.statements {
		if ctx.Err() != nil {
			return empty, ctx.Err()
		}
		p.sent++
		result := object{"type": st.verb}
		var count int64
		if st.returning {
			sub := q
			sub.statement = st.text
			sub.values = st.bindings
			data, err := sub.run(ctx, tx, limits)
			if err != nil {
				return empty, err
			}
			rows := []object{}
			for _, r := range data.Table.Rows {
				out := object{}
				for i, val := range r.([]any) {
					out[data.Table.Columns[i].Name] = val
				}
				rows = append(rows, out)
			}
			result["returning"] = rows
			count = int64(len(rows))
			if data.Truncated {
				result["returningTruncated"] = true
			}
			if q.kind == "sqlite" {
				if err := tx.QueryRowContext(ctx, "SELECT changes()").Scan(&count); err != nil {
					return empty, err
				}
			}
		} else {
			r, err := tx.ExecContext(ctx, st.text, st.bindings...)
			if err != nil {
				return empty, err
			}
			count, err = r.RowsAffected()
			if err != nil {
				return empty, err
			}
		}
		total += max(0, count)
		result["rowsAffected"] = count
		results = append(results, result)
		p.done++
	}
	out, err := structured(object{"committed": !q.args.Rehearse, "rowsAffected": total, "statements": results}, false)
	if err != nil || int64(len(out.StructuredContent)) > limits.MaxResponseBytes {
		return empty, errObject
	}
	if q.args.Rehearse {
		err = tx.Rollback()
	} else {
		err = commit(ctx, tx)
	}
	if err != nil {
		return empty, err
	}
	return out, nil
}

// commit commits an approved change and reports what the worker knows of
// the outcome. Once the call has ended, COMMIT is not sent, as it would race
// the call's force close: the transaction rolls back and the call reports
// its timeout or cancellation. Otherwise only the database's refusal of
// COMMIT, as refusedCommit recognizes it, says that the change was not
// applied. Any other failure, such as a connection that ended or a driver
// that gave up when the call's time ran out, leaves the outcome unknown.
func commit(ctx context.Context, tx *sql.Tx) error {
	if mark, ok := ctx.Value(commitKey{}).(*commitMark); ok {
		mark.on.Store(true)
		defer mark.on.Store(false)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	err := tx.Commit()
	switch {
	case err == nil:
		return nil
	case refusedCommit(ctx, err):
		return notTimeout{err}
	}
	return errCommitUnknown
}
