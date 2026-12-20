//go:build oracle

package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	_ "embed"
	"errors"
	"github.com/sijms/go-ora/v2/network"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	goora "github.com/sijms/go-ora/v2"
)

//go:embed tools-oracle.json
var manifest []byte

var oracleOpen = sql.OpenDB

var oracleService = regexp.MustCompile(`^[[:alnum:]_.#$-]{1,128}$`)

func (q query) connect(ip string, port int, user, pw string, timeout time.Duration, encryption *tls.Config, dial dialFunc) (*sql.DB, error) {
	if q.kind != "oracle" || !oracleService.MatchString(q.database) {
		return nil, errConfig
	}
	options := map[string]string{"CONNECTION TIMEOUT": strconv.Itoa(max(1, int(timeout.Seconds())))}
	if encryption != nil {
		options["SSL"] = "true"
		options["SSL VERIFY"] = "true"
	}
	dsn := goora.BuildUrl(ip, port, q.database, user, pw, options)
	connector := goora.NewConnector(dsn).(*goora.OracleConnector)
	connector.Dialer(dial)
	if encryption != nil {
		connector.WithTLSConfig(encryption)
	}
	return oracleOpen(connector), nil
}

func (q query) probe(ctx context.Context, db *sql.DB, discover bool, result *gpp.TestResult) error {
	if discover {
		return errConfig
	}
	return q.enterpriseProbe(ctx, db, result, "SELECT NVL((SELECT VERSION FROM PRODUCT_COMPONENT_VERSION WHERE ROWNUM=1),'Oracle'), SYS_CONTEXT('USERENV','SESSION_USER') FROM DUAL", "SELECT COUNT(*) FROM SESSION_PRIVS WHERE PRIVILEGE IN ('CREATE TABLE','UPDATE ANY TABLE','INSERT ANY TABLE','DELETE ANY TABLE')")
}

func (w *worker) runNative(ctx context.Context, p gpp.ExecuteParams, q query, conn *sql.Conn, cancel context.CancelFunc) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	mode := "SET TRANSACTION READ ONLY"
	if q.tool == "sql_execute" || q.tool == "sql_explain" {
		mode = "SET TRANSACTION READ WRITE"
	}
	if _, err := tx.ExecContext(ctx, mode); err != nil {
		return empty, err
	}
	var username string
	if err := scanShort(tx.QueryRowContext(ctx, "SELECT SYS_CONTEXT('USERENV','SESSION_USER') FROM DUAL"), &username); err != nil {
		return empty, err
	}
	if username == "SYS" {
		return empty, errPolicy
	}
	schema := q.cfg.Advanced.DefaultSchema
	if schema == "" {
		schema = username
	}
	if _, err := tx.ExecContext(ctx, "ALTER SESSION SET CURRENT_SCHEMA = "+q.quote(schema)); err != nil {
		return empty, err
	}
	if _, err := tx.ExecContext(ctx, "ALTER SESSION SET TIME_ZONE = '+00:00'"); err != nil {
		return empty, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		seconds := max(1, int(time.Until(deadline).Seconds()))
		if _, err := tx.ExecContext(ctx, "ALTER SESSION SET DDL_LOCK_TIMEOUT = "+strconv.Itoa(seconds)); err != nil {
			return empty, err
		}
	}
	switch q.tool {
	case "sql_query", "sql_explain":
		defer w.track(q.owner, p.CallID, cancel)()
		if q.tool == "sql_explain" {
			return q.oracleExplain(ctx, tx)
		}
		return q.run(ctx, tx, p.Limits)
	case "sql_execute":
		return q.change(ctx, tx, p.Limits)
	default:
		return q.oracleCatalog(ctx, tx, p.Limits)
	}
}

func (q query) oracleExplain(ctx context.Context, tx *sql.Tx) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	id := "G" + rand.Text()
	if _, err := tx.ExecContext(ctx, "EXPLAIN PLAN SET STATEMENT_ID = '"+id+"' INTO SYS.PLAN_TABLE$ FOR "+q.statement); err != nil {
		return empty, err
	}
	e := explainResult{command: "EXPLAIN PLAN INTO SYS.PLAN_TABLE$", format: "text", summary: object{}, operators: []object{}}
	// The result keeps the operators' text and the plan's lines, and
	// structured caps its JSON at gpp.MaxFrameBytes/2. Count them as JSON
	// as they arrive, where a control byte takes six bytes, and refuse a plan
	// over that size before encoding it.
	size := 0
	err := scan(ctx, tx, `SELECT DEPTH,OPERATION,OPTIONS,OBJECT_NAME,CARDINALITY,COST FROM SYS.PLAN_TABLE$ WHERE STATEMENT_ID=:1 ORDER BY ID`, func(rs *sql.Rows) error {
		var row [6]any // depth, operation, options, object name, cardinality, cost
		if err := rs.Scan(&row[0], &row[1], &row[2], &row[3], &row[4], &row[5]); err != nil {
			return err
		}
		// PLAN_TABLE holds at most 255 bytes in each of these columns.
		if max(textSize(row[1]), textSize(row[2]), textSize(row[3])) > maxIdentity {
			return errAnswer
		}
		depth, okDepth := optional(row[0], asCount)
		operation, okOperation := optional(row[1], asText)
		option, okOption := optional(row[2], asText)
		name, okName := optional(row[3], asText)
		cardinality, okCardinality := optional(row[4], asNumber)
		cost, okCost := optional(row[5], asNumber)
		if !okDepth || !okOperation || !okOption || !okName || !okCardinality || !okCost {
			return errAnswer
		}
		// Keep at most 1000 operators, as for the other plans.
		if len(e.operators) >= 1000 {
			e.cut = true
			return nil
		}
		action, how := deref(operation), deref(option)
		operator := strings.TrimSpace(action + " " + how)
		if size += escapedLength(operator) + escapedLength(deref(name)); size > gpp.MaxFrameBytes/2 {
			return errObject
		}
		op := object{"depth": deref(depth), "operator": operator}
		if cardinality != nil {
			op["estimatedRows"] = *cardinality
		}
		if cost != nil {
			op["estimatedCost"] = *cost
		}
		if name != nil {
			if action == "INDEX" {
				op["index"] = *name
			} else {
				op["object"] = *name
			}
		}
		if action == "TABLE ACCESS" && how == "FULL" {
			op["fullScan"] = true
		}
		if len(e.operators) == 0 {
			e.summary["estimatedRows"] = op["estimatedRows"]
			e.summary["estimatedCost"] = op["estimatedCost"]
		}
		e.operators = append(e.operators, op)
		return nil
	}, id)
	if err != nil {
		return empty, err
	}
	err = scan(ctx, tx, `SELECT PLAN_TABLE_OUTPUT FROM TABLE(DBMS_XPLAN.DISPLAY('SYS.PLAN_TABLE$',:1,'TYPICAL'))`, func(rs *sql.Rows) error {
		var value any
		if err := rs.Scan(&value); err != nil {
			return err
		}
		// NULL is an empty line.
		line, ok := optional(value, asText)
		if !ok {
			return errAnswer
		}
		// Each line also takes two quotes and a comma.
		if size += escapedLength(deref(line)) + 3; size > gpp.MaxFrameBytes/2 {
			return errObject
		}
		e.lines = append(e.lines, deref(line))
		return nil
	}, id)
	if err != nil {
		return empty, err
	}
	return e.result()
}

func unavailableStats(err error) bool {
	var e *network.OracleError
	return errors.As(err, &e) && (e.ErrCode == 942 || e.ErrCode == 1031)
}
