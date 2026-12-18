package main

import (
	"context"
	"database/sql"
	"github.com/gaterook/grai/internal/gpp"
)

func (q query) change(ctx context.Context, tx *sql.Tx, limits gpp.Limits) (gpp.ToolResult, error) {
	var total int64
	var empty gpp.ToolResult
	results := []object{}
	for _, st := range q.statements {
		if ctx.Err() != nil {
			return empty, ctx.Err()
		}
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
	}
	out, err := structured(object{"committed": !q.args.Rehearse, "rowsAffected": total, "statements": results}, false)
	if err != nil || int64(len(out.StructuredContent)) > limits.MaxResponseBytes {
		return empty, errObject
	}
	if q.args.Rehearse {
		err = tx.Rollback()
	} else {
		err = tx.Commit()
	}
	if err != nil {
		return empty, err
	}
	return out, nil
}
