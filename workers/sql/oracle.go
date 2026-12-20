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

// oracleVector is go-ora's name for the type of a VECTOR column.
const oracleVector = "TNSType(127)"

// int8Text holds the text of each INT8 number, by the byte that holds it,
// so that the numbers of an INT8 vector are measured and written without
// formatting each one.
var int8Text = func() (text [256]string) {
	for b := range text {
		text[b] = strconv.Itoa(int(int8(b)))
	}
	return text
}()

// driverCell returns the cell of a value of a type that only go-ora returns,
// and false for any other value. go-ora returns a BFILE as the locator of a
// file on the server, which reads as the BFILENAME call that names the file,
// as Oracle's own tools show it; a CURSOR expression as its open result; and
// a VECTOR as its numbers, those of an INT8 one as bytes.
func (q query) driverCell(name string, value any, maxChars int, left int64) (any, bool) {
	switch v := value.(type) {
	case goora.BFile:
		if !v.Valid {
			return nil, true
		}
		quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
		return "BFILENAME(" + quote(v.GetDirName()) + ", " + quote(v.GetFileName()) + ")", true
	case *goora.DataSet:
		// Reading the cursor's rows would use the connection outside the
		// guard.
		return "[cursor: rows not shown]", true
	case []float32:
		return vectorText(len(v), maxChars, left, func(b []byte, i int) []byte { return strconv.AppendFloat(b, float64(v[i]), 'g', -1, 32) }), true
	case []float64:
		return vectorText(len(v), maxChars, left, func(b []byte, i int) []byte { return strconv.AppendFloat(b, v[i], 'g', -1, 64) }), true
	case []byte:
		if name == oracleVector {
			return vectorText(len(v), maxChars, left, func(b []byte, i int) []byte { return append(b, int8Text[v[i]]...) }), true
		}
	}
	return nil, false
}

// vectorText writes n numbers, each with number, as text such as [1.5,-2].
// The text of an embedding, such as 3072 INT8 numbers or 1536 FLOAT32 ones,
// is often longer than a cell may be, and the size check would cut the
// result there, hiding that row and every row after it. So a text longer
// than the cell limit, maxChars, reads as a placeholder that gives the
// count, as a binary value reads as its size. Without a cell limit, a text
// longer than what the response may still take, left, is cut by the size
// check as any other cell is. A table of embeddings may hold thousands of
// vectors longer than a cell, and a VECTOR up to 65535 numbers, so the text
// is measured first, each number written into one small buffer, only until
// it is longer than that limit, and then written once, into a buffer of its
// length, unless it reads as the placeholder.
func vectorText(n, maxChars int, left int64, number func([]byte, int) []byte) string {
	limit := left
	if maxChars > 0 {
		limit = int64(maxChars)
	}
	// size is the length of the opening bracket and of the first count
	// numbers with their commas; the closing bracket comes after them.
	scratch := make([]byte, 0, 32)
	size, count := int64(1), 0
	for ; count < n && size <= limit; count++ {
		if count > 0 {
			size++
		}
		size += int64(len(number(scratch[:0], count)))
	}
	size++
	if maxChars > 0 && size > int64(maxChars) {
		return "[vector: " + strconv.Itoa(n) + " numbers]"
	}
	var text strings.Builder
	text.Grow(int(size))
	text.WriteByte('[')
	for i := range count {
		if i > 0 {
			text.WriteByte(',')
		}
		text.Write(number(scratch[:0], i))
	}
	text.WriteByte(']')
	return text.String()
}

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
	return oracleOpen(guard(connector)), nil
}

func (q query) probe(ctx context.Context, db *sql.DB, discover bool, result *gpp.TestResult) error {
	if discover {
		return errConfig
	}
	return q.enterpriseProbe(ctx, db, result, "SELECT NVL((SELECT VERSION FROM PRODUCT_COMPONENT_VERSION WHERE ROWNUM=1),'Oracle'), SYS_CONTEXT('USERENV','SESSION_USER') FROM DUAL", "SELECT COUNT(*) FROM SESSION_PRIVS WHERE PRIVILEGE IN ('CREATE TABLE','UPDATE ANY TABLE','INSERT ANY TABLE','DELETE ANY TABLE')")
}

func (w *worker) runNative(ctx context.Context, p gpp.ExecuteParams, q query, conn *sql.Conn, cancel context.CancelFunc) (_ gpp.ToolResult, err error) {
	var empty gpp.ToolResult
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	defer markInTime(ctx, &err)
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
