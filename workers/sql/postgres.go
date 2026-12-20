//go:build !sqlserver && !oracle

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"slices"
	"strings"
)

// maxOriginName bounds each name kept as a column's origin. PostgreSQL names
// stop at 63 bytes, CockroachDB names do not, and a column that loses its
// origin no longer matches table-qualified masking rules.
const maxOriginName = 1024

// Resolve PostgreSQL's RowDescription before producing a result. An alias
// must not discard the table and source column used by the core masker.
func (q *query) pgOrigins(ctx context.Context, conn *sql.Conn) error {
	return withDriver(conn, func(c any) error {
		pg, ok := c.(*stdlib.Conn)
		if !ok {
			return errObject
		}
		handle := pg.Conn()
		desc, err := handle.PgConn().Prepare(ctx, "", q.statement, nil)
		if err != nil {
			return err
		}
		// run refuses a wider result. Refuse it before building its origins.
		if len(desc.Fields) > 512 {
			return errObject
		}
		type key struct {
			oid uint32
			num uint16
		}
		ids := []uint32{}
		wanted := map[key]bool{}
		for _, field := range desc.Fields {
			if field.TableOID != 0 {
				ids = append(ids, field.TableOID)
				wanted[key{field.TableOID, field.TableAttributeNumber}] = true
			}
		}
		names := map[key]gpp.Column{}
		if len(ids) > 0 {
			rows, err := handle.Query(ctx, `SELECT a.attrelid,a.attnum,n.nspname,c.relname,a.attname FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE a.attrelid=ANY($1::oid[]) AND a.attnum>0 AND NOT a.attisdropped`, ids)
			if err != nil {
				return err
			}
			defer rows.Close()
			// The answer lists every column of these tables, and a server may
			// add rows of its own: keep only this result's columns.
			for len(names) < len(wanted) && rows.Next() {
				var k key
				var col gpp.Column
				if err := rows.Scan(&k.oid, &k.num, &col.SourceSchema, &col.SourceTable, &col.SourceColumn); err != nil {
					return err
				}
				if !wanted[k] || max(len(col.SourceSchema), len(col.SourceTable), len(col.SourceColumn)) > maxOriginName {
					continue
				}
				names[k] = col
			}
			if rows.Err() != nil {
				return rows.Err()
			}
		}
		for _, f := range desc.Fields {
			col := names[key{f.TableOID, f.TableAttributeNumber}]
			col.Name = f.Name
			q.origin = append(q.origin, col)
		}
		return nil
	})
}

// commitsBeforeDDL reports whether CockroachDB will commit parts of an
// approved batch on their own. CockroachDB, whose server reports a
// crdb_version, does so for a batch of two or more statements with a schema
// change when the session has autocommit_before_ddl on, its default since
// version 25.1: it commits the open transaction before each schema change
// and runs the schema change and every statement after it on its own. GRAI
// leaves the batch to run in that mode, as running its schema changes in one
// transaction changes what they write, and reads the setting once, before
// the batch begins. Off, as a role or database default may set it, or NULL,
// the answer of a version without the setting, the batch is one transaction,
// as on PostgreSQL. Any other text counts as on, so that a failure is never
// reported as one that left nothing applied when part of it may have been.
func (q query) commitsBeforeDDL(ctx context.Context, conn *sql.Conn) (bool, error) {
	if len(q.statements) < 2 || !slices.ContainsFunc(q.statements, func(st statement) bool { return st.ddl }) {
		return false, nil
	}
	cockroach := false
	err := withDriver(conn, func(c any) error {
		pg, ok := c.(*stdlib.Conn)
		if !ok {
			return errObject
		}
		cockroach = pg.Conn().PgConn().ParameterStatus("crdb_version") != ""
		return nil
	})
	if err != nil || !cockroach {
		return false, err
	}
	// The simple protocol leaves no prepared statement on the connection.
	var setting any
	if err := queryRow(ctx, conn, "SELECT current_setting('autocommit_before_ddl', true)", pgx.QueryExecModeSimpleProtocol).Scan(&setting); err != nil {
		return false, err
	}
	switch v := setting.(type) {
	case nil:
		return false, nil
	case string:
		return v != "off", nil
	}
	return false, errAnswer
}

// cockroachChange runs an approved batch that commitsBeforeDDL selects. A
// failure once CockroachDB may have committed part of the batch reports
// errPartialBatch, rather than the failure, the timeout or the unknown
// outcome of the COMMIT, which would say that none of it, or all of it at
// once, was applied.
func (q query) cockroachChange(ctx context.Context, conn *sql.Conn, tx *sql.Tx, limits gpp.Limits) (gpp.ToolResult, error) {
	var p progress
	res, err := q.changeCounting(ctx, tx, limits, &p)
	if err != nil && q.mayHaveCommitted(p) && !refusedInTransaction(conn, err, p) {
		return gpp.ToolResult{}, errPartialBatch
	}
	return res, err
}

// mayHaveCommitted reports whether CockroachDB may have committed part of
// the batch by the point p shows. It commits the open transaction as it
// starts a schema change, and then runs the schema change and every
// statement after it on its own, each committed as it completes. So once a
// schema change was sent and a statement completed: either the schema change
// is not the batch's first statement, and the statements before it were
// committed, or it is, and it completed. A schema change that CockroachDB
// refused counts as sent, as it reports some refusals, such as that of a
// column that does not exist, only after it has committed; it reports
// others before, which refusedInTransaction tells apart.
func (q query) mayHaveCommitted(p progress) bool {
	return p.done > 0 && slices.ContainsFunc(q.statements[:p.sent], func(st statement) bool { return st.ddl })
}

// refusedInTransaction reports whether CockroachDB refused a statement of
// the batch, with err, while the batch's transaction was still open. It
// refuses some schema changes, such as one it cannot parse, before it
// commits the transaction, which then has failed, and the worker's rollback
// discards the whole batch. A statement it refuses once it
// has committed runs outside any transaction. pgx takes the transaction
// status from the server's word that it is ready for the next statement, so
// after a timeout, a cancellation or a lost connection the status is still
// that of the statement before, which did not fail. A failed COMMIT does
// not count, nor an answer that leaves the outcome unknown.
func refusedInTransaction(conn *sql.Conn, err error, p progress) bool {
	var answer *pgconn.PgError
	if p.done == p.sent || !errors.As(err, &answer) || postgresCommitUnknown(answer) {
		return false
	}
	var status byte
	withDriver(conn, func(c any) error {
		if pg, ok := c.(*stdlib.Conn); ok {
			status = pg.Conn().PgConn().TxStatus()
		}
		return nil
	})
	return status == 'E'
}

func (q query) pgExplain(ctx context.Context, tx *sql.Tx) (gpp.ToolResult, error) {
	e := explainResult{command: "EXPLAIN (FORMAT JSON)", format: "json", analyze: q.args.Analyze, summary: object{}}
	if q.args.Analyze {
		e.command = "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)"
	}
	var raw []byte
	if err := queryRow(ctx, tx, e.command+" "+q.statement, q.values...).Scan(&raw); err != nil {
		return gpp.ToolResult{}, err
	}
	// The plan text is part of the result, which structured caps at this
	// size. Refuse a larger plan, or one that decodes into too many values,
	// before decoding it.
	if len(raw) > gpp.MaxFrameBytes/2 {
		return gpp.ToolResult{}, errObject
	}
	if err := jsonbudget.Check(raw); err != nil {
		return gpp.ToolResult{}, err
	}
	var plans []object
	if json.Unmarshal(raw, &plans) != nil || len(plans) != 1 {
		return gpp.ToolResult{}, errObject
	}
	e.lines = strings.Split(string(raw), "\n")
	var visit func(object, int)
	visit = func(node object, depth int) {
		if len(e.operators) > 1000 || depth > 128 {
			e.cut = true
			return
		}
		op := object{"depth": depth, "operator": node["Node Type"]}
		for input, key := range map[string]string{"Plan Rows": "estimatedRows", "Total Cost": "estimatedCost", "Actual Rows": "actualRows", "Actual Total Time": "actualTimeMs", "Actual Loops": "loops"} {
			if v, ok := node[input]; ok {
				op[key] = v
				if depth == 0 {
					e.summary[key] = v
				}
			}
		}
		if node["Relation Name"] != nil {
			op["object"] = node["Relation Name"]
		}
		if node["Index Name"] != nil {
			op["index"] = node["Index Name"]
		}
		if node["Node Type"] == "Seq Scan" {
			op["fullScan"] = true
		}
		e.operators = append(e.operators, op)
		children, _ := node["Plans"].([]any)
		for _, v := range children {
			if child, ok := v.(object); ok {
				visit(child, depth+1)
			}
		}
	}
	root, ok := plans[0]["Plan"].(object)
	if !ok {
		return gpp.ToolResult{}, errObject
	}
	visit(root, 0)
	if e.analyze {
		e.summary["planningTimeMs"] = plans[0]["Planning Time"]
		e.summary["actualTimeMs"] = plans[0]["Execution Time"]
	}
	return e.result()
}
