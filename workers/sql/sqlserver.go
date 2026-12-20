//go:build sqlserver

package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	_ "embed"
	"encoding/xml"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	mssql "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/msdsn"
)

//go:embed tools-sqlserver.json
var manifest []byte

var sqlServerOpen = sql.OpenDB

// driverCell returns the cell of a value that go-mssqldb returns in another
// form than SQL Server shows it, and false for any other value: the driver
// returns a REAL as float64, and a uniqueidentifier as its 16 bytes in the
// order SQL Server stores them, which mssql.UniqueIdentifier reads as the
// usual text.
func (q query) driverCell(name string, value any, _ int, _ int64) (any, bool) {
	switch v := value.(type) {
	case float64:
		if name == "REAL" {
			return floatCell(v, true), true
		}
	case []byte:
		var id mssql.UniqueIdentifier
		if name == "UNIQUEIDENTIFIER" && id.Scan(v) == nil {
			return id.String(), true
		}
	}
	return nil, false
}

func (q query) connect(ip string, port int, user, pw string, timeout time.Duration, encryption *tls.Config, dial dialFunc) (*sql.DB, error) {
	if q.kind != "sqlserver" {
		return nil, errConfig
	}
	dsn := "sqlserver://127.0.0.1?app+name=grai&encrypt=true"
	if encryption == nil {
		// SQL Server still negotiates a TLS handshake at login when only the
		// session encryption is disabled. Match JDBC's explicit disable mode.
		dsn = "sqlserver://127.0.0.1?app+name=grai&encrypt=false&TrustServerCertificate=true"
	}
	cfg, err := msdsn.Parse(dsn)
	if err != nil {
		return nil, err
	}
	cfg.Host, cfg.Port, cfg.Database, cfg.User, cfg.Password = ip, uint64(port), q.database, user, pw
	cfg.DisableRetry = true
	cfg.DialTimeout = timeout
	if encryption != nil {
		cfg.TLSConfig = encryption
		cfg.HostInCertificateProvided = true
	}
	connector := mssql.NewConnectorConfig(cfg)
	connector.Dialer = dial
	return sqlServerOpen(guard(connector, drainsResults)), nil
}

func (q query) probe(ctx context.Context, db *sql.DB, discover bool, result *gpp.TestResult) error {
	if err := q.enterpriseProbe(ctx, db, result, "SELECT @@VERSION, SUSER_SNAME()", "SELECT COUNT(*) FROM sys.tables WHERE HAS_PERMS_BY_NAME(QUOTENAME(SCHEMA_NAME(schema_id))+'.'+QUOTENAME(name),'OBJECT','UPDATE')=1"); err != nil {
		return err
	}
	if discover {
		rows, err := db.QueryContext(ctx, "SELECT TOP (1001) name FROM sys.databases WHERE state=0 AND database_id>4 AND HAS_DBACCESS(name)=1 ORDER BY name")
		if err != nil {
			return err
		}
		defer rows.Close()
		names, complete := []string{}, true
		for rows.Next() {
			var value any
			if err := rows.Scan(&value); err != nil {
				return err
			}
			// A server may ignore TOP. No connection can select a longer
			// name, or one that is not text, so leave it out like the names
			// past the limit.
			name, ok := asText(value)
			if !ok || len(names) == maxDatabases || len(name) > maxName {
				complete = false
				continue
			}
			names = append(names, name)
		}
		if rows.Err() != nil {
			return rows.Err()
		}
		result.Details = encode(object{"databases": names, "discoveryComplete": complete})
	}
	return nil
}

func (w *worker) runNative(ctx context.Context, p gpp.ExecuteParams, q query, conn *sql.Conn, cancel context.CancelFunc) (_ gpp.ToolResult, err error) {
	var empty gpp.ToolResult
	// SQL Server has no read-only transaction option. The strict AST check
	// and rollback are paired with a SELECT-only login for server enforcement.
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	defer markInTime(ctx, &err)
	timeout := int64(30000)
	if deadline, ok := ctx.Deadline(); ok {
		timeout = max(1, time.Until(deadline).Milliseconds())
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("SET QUOTED_IDENTIFIER ON; SET XACT_ABORT ON; SET NOCOUNT OFF; SET LOCK_TIMEOUT %d", timeout)); err != nil {
		return empty, err
	}
	var schema string
	if err := scanShort(tx.QueryRowContext(ctx, "SELECT SCHEMA_NAME()"), &schema); err != nil || q.cfg.Advanced.DefaultSchema != "" && q.cfg.Advanced.DefaultSchema != schema {
		return empty, errConfig
	}
	switch q.tool {
	case "sql_query", "sql_explain":
		defer w.track(q.owner, p.CallID, cancel)()
		if q.tool == "sql_explain" {
			return q.sqlServerExplain(ctx, tx)
		}
		return q.run(ctx, tx, p.Limits)
	case "sql_execute":
		if q.human {
			if err := q.sqlServerBatch(ctx, tx); err != nil {
				return empty, err
			}
		}
		return q.change(ctx, tx, p.Limits)
	default:
		return q.enterpriseCatalog(ctx, tx, p.Limits, tsqlList, tsqlTables, tsqlObjects())
	}
}

func (q query) sqlServerBatch(ctx context.Context, tx *sql.Tx) error {
	if len(q.tables) == 0 {
		return errBatch
	}
	names := make([]tableName, 0, len(q.tables))
	for name := range q.tables {
		names = append(names, name)
	}
	slices.SortFunc(names, func(a, b tableName) int {
		if a.schema == b.schema {
			return strings.Compare(a.name, b.name)
		}
		return strings.Compare(a.schema, b.schema)
	})
	for _, ref := range names {
		table := q.quote(ref.schema) + "." + q.quote(ref.name)
		rows, err := tx.QueryContext(ctx, "SELECT TOP (1) 1 FROM "+table+" WITH (TABLOCK,HOLDLOCK)")
		if err != nil {
			return errBatch
		}
		if rows.Close() != nil {
			return errBatch
		}
		// The check holds when the server returns a row.
		var value any
		if tx.QueryRowContext(ctx, `SELECT 1 FROM sys.tables t JOIN sys.schemas s ON t.schema_id=s.schema_id WHERE s.name=@p1 AND t.name=@p2 AND t.is_external=0 AND HAS_PERMS_BY_NAME(@p3,'OBJECT','VIEW DEFINITION')=1 AND OBJECTPROPERTYEX(t.object_id,'TableHasForeignRef')=0 AND NOT EXISTS(SELECT 1 FROM sys.triggers tr WHERE tr.parent_id=t.object_id AND tr.is_disabled=0)`, ref.schema, ref.name, table).Scan(&value) != nil {
			return errBatch
		}
	}
	return nil
}

func (q query) sqlServerExplain(ctx context.Context, tx *sql.Tx) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	option := "SHOWPLAN_XML"
	if q.args.Analyze {
		option = "STATISTICS XML"
	}
	if _, err := tx.ExecContext(ctx, "SET "+option+" ON"); err != nil {
		return empty, err
	}
	defer tx.ExecContext(ctx, "SET "+option+" OFF")
	rows, err := tx.QueryContext(ctx, q.statement, q.values...)
	if err != nil {
		return empty, err
	}
	defer rows.Close()
	var xmlText string
	for {
		cols, err := rows.Columns()
		if err != nil {
			return empty, err
		}
		// SQL Server names the plan's column "Microsoft SQL Server 2005 XML
		// Showplan". Decide once for the result set, without copying the
		// name the server sent, whether its rows hold the plan.
		showplan := len(cols) == 1 && containsFold(cols[0], "showplan")
		for rows.Next() {
			// rows.Next has read the whole row. With STATISTICS XML the
			// statement's own rows come before the plan, and only the plan
			// is kept, so the read budget bounds each row, as in run.
			q.budget.Renew()
			if !showplan {
				continue
			}
			var plan any
			if err := rows.Scan(&plan); err != nil {
				return empty, err
			}
			// Only text is a plan. With STATISTICS XML the statement's own
			// rows come first, and they may hold anything.
			if text, ok := asText(plan); ok {
				xmlText = text
			}
		}
		if err := rows.Err(); err != nil {
			return empty, err
		}
		if !rows.NextResultSet() {
			break
		}
	}
	// The plan text is part of the result, which structured caps at this
	// size. Refuse a larger plan before splitting or parsing it.
	if xmlText == "" || len(xmlText) > gpp.MaxFrameBytes/2 {
		return empty, errObject
	}
	e := explainResult{command: "SET " + option + " ON", format: "xml", analyze: q.args.Analyze, lines: strings.Split(xmlText, "\n"), summary: object{}}
	decoder := xml.NewDecoder(strings.NewReader(xmlText))
	var stack []object
tokens:
	for {
		token, err := decoder.Token()
		if err != nil {
			if token == nil && len(e.operators) > 0 {
				break
			}
			return empty, errObject
		}
		switch node := token.(type) {
		case xml.StartElement:
			attrs := map[string]string{}
			for _, a := range node.Attr {
				attrs[a.Name.Local] = a.Value
			}
			switch node.Name.Local {
			case "RelOp":
				// Keep at most 1000 operators, as for the other plans.
				if len(e.operators) >= 1000 {
					e.cut = true
					break tokens
				}
				op := object{"depth": len(stack), "operator": attrs["PhysicalOp"], "estimatedRows": attrs["EstimateRows"], "estimatedCost": attrs["EstimatedTotalSubtreeCost"]}
				if len(stack) == 0 {
					e.summary["estimatedRows"] = op["estimatedRows"]
					e.summary["estimatedCost"] = op["estimatedCost"]
				}
				if strings.Contains(attrs["PhysicalOp"], "Scan") {
					op["fullScan"] = true
				}
				e.operators = append(e.operators, op)
				stack = append(stack, op)
			case "Object":
				if len(stack) > 0 {
					op := stack[len(stack)-1]
					op["object"] = attrs["Table"]
					if attrs["Index"] != "" {
						op["index"] = attrs["Index"]
					}
				}
			case "RunTimeCountersPerThread":
				if len(stack) > 0 {
					op := stack[len(stack)-1]
					op["actualRows"] = attrs["ActualRows"]
					op["actualTimeMs"] = attrs["ActualElapsedms"]
				}
			}
		case xml.EndElement:
			if node.Name.Local == "RelOp" && len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	return e.result()
}

// containsFold reports whether s holds word in any letter case, without
// copying s.
func containsFold(s, word string) bool {
	for i := 0; i+len(word) <= len(s); i++ {
		if strings.EqualFold(s[i:i+len(word)], word) {
			return true
		}
	}
	return false
}

func unavailableStats(err error) bool {
	var e mssql.Error
	return errors.As(err, &e) && (e.Number == 208 || e.Number == 229 || e.Number == 297 || e.Number == 300)
}
