//go:build !sqlserver && !oracle

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	_ "embed"
	"errors"
	"fmt"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/stdlib"
	"io"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
	"net"
	"strconv"
	"strings"
	"time"
)

// The published SQL module tool definitions. Keep definition hashes
// identical so existing endpoint rules continue to refer to these tools.
//
//go:embed tools.json
var manifest []byte

// mysqlConnector builds the MySQL driver's connector. Tests replace it with
// a driver of their own.
var mysqlConnector = mysql.NewConnector

func sqliteConnector(dsn string) (driver.Connector, error) { return sqlite.NewConnector(dsn) }

// cantOpen reports a SQLite failure with the result code SQLITE_CANTOPEN,
// extended codes included.
func cantOpen(err error) bool {
	var e *sqlite.Error
	return errors.As(err, &e) && e.Code()&0xff == sqlite3.SQLITE_CANTOPEN
}

// driverCell returns the cell of a value that pgx returns in a wider type
// than its column holds, and false for any other value: pgx returns a real
// (FLOAT4) as float64. SQLite's REAL holds 64 bits whatever type a column
// declares, so its values stay as they are.
func (q query) driverCell(name string, value any, _ int, _ int64) (any, bool) {
	if f, ok := value.(float64); ok && q.kind == "postgres" && name == "FLOAT4" {
		return floatCell(f, true), true
	}
	return nil, false
}

func (q *query) analyzeNative() error {
	switch q.kind {
	case "mysql":
		return q.analyzeMySQL()
	case "postgres":
		return q.analyzePostgres()
	case "sqlite":
		return q.analyzeSQLite()
	}
	return errConfig
}
func (q query) connect(ip string, port int, user, pw string, timeout time.Duration, encryption *tls.Config, dial dialFunc) (*sql.DB, error) {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	if q.kind == "mysql" {
		// The Go driver can request an RSA key on any non-TLS SHA-2
		// challenge, even after an authentication plugin switch. It has no
		// per-connection flag to forbid this. Require TLS for an explicit
		// opt-out before the first network exchange. Omitted defaults to
		// true, as specified by the connection schema.
		allow := q.cfg.Advanced.AllowPublicKeyRetrieval
		if allow != nil && !*allow && encryption == nil {
			return nil, errKeyRetrieval
		}
		cfg := mysql.NewConfig()
		cfg.ColumnsWithAlias = true
		cfg.User, cfg.Passwd, cfg.DBName = user, pw, q.database
		cfg.Net, cfg.Addr, cfg.TLS, cfg.Timeout, cfg.DialFunc = "tcp", addr, encryption, timeout, dial.DialContext
		// MySQL Auto negotiates from the server greeting on the same socket.
		// Never retry a failed TLS handshake or login in plaintext. Direct
		// remote DEV permits self-signed certs in explicit Auto, but still
		// requires TLS. A supplied CA always retains full verification.
		opt := q.cfg.Connection
		local := q.cfg.SSHTunnel.Host != "" || net.ParseIP(ip).IsLoopback()
		preferred := local && (opt.SSLMode == "" || opt.SSLMode == "auto")
		devAuto := q.env == gpp.EnvDev && opt.SSLMode == "auto"
		if (preferred || devAuto) && encryption != nil && opt.CACertificate == "" {
			cfg.TLS = encryption.Clone()
			cfg.TLS.InsecureSkipVerify = true
			cfg.AllowFallbackToPlaintext = local && (allow == nil || *allow)
		}
		connector, err := mysqlConnector(cfg)
		if err != nil {
			return nil, err
		}
		return sql.OpenDB(guard(connector)), nil
	}
	// pgx requires ParseConfig to initialize its internal defaults. Do not
	// interpolate any user, password or database data into connection strings.
	cfg, err := pgx.ParseConfig("host=127.0.0.1 user=grai dbname=postgres sslmode=disable")
	if err != nil {
		return nil, err
	}
	cfg.Host, cfg.Port, cfg.User, cfg.Password, cfg.Database = ip, uint16(port), user, pw, q.database
	cfg.TLSConfig, cfg.Fallbacks, cfg.ConnectTimeout, cfg.DialFunc = encryption, nil, timeout, dial.DialContext
	cfg.RuntimeParams = map[string]string{"search_path": q.quote(q.schema), "standard_conforming_strings": "on", "application_name": "grai"}
	cfg.MaxProtocolMessageBodyLen = maxServerMessage
	if q.probing {
		// A probe could never read a longer message in full. Refuse its
		// header before pgx allocates the body it announces.
		cfg.MaxProtocolMessageBodyLen = maxProbeRead
	}
	cfg.BuildFrontend = func(r io.Reader, w io.Writer) *pgproto3.Frontend {
		return pgproto3.NewFrontend(&pgStatuses{Reader: r}, w)
	}
	return sql.OpenDB(guard(stdlib.GetConnector(*cfg, boundedTypes), scansColumns)), nil
}

func (w *worker) runNative(ctx context.Context, p gpp.ExecuteParams, q query, conn *sql.Conn, cancel context.CancelFunc) (_ gpp.ToolResult, err error) {
	var empty gpp.ToolResult
	if q.kind == "sqlite" {
		if _, err = sqlite.Limit(conn, sqlite3.SQLITE_LIMIT_ATTACHED, 0); err != nil {
			return empty, err
		}
		// Bound each SQLite row before the driver allocates it. Per-call row and
		// byte limits below apply to the entire result.
		if _, err = sqlite.Limit(conn, sqlite3.SQLITE_LIMIT_LENGTH, gpp.MaxFrameBytes/2); err != nil {
			return empty, err
		}
	}
	// Whether CockroachDB commits parts of the batch on their own depends on
	// a setting of the session, which the worker reads before the batch
	// begins.
	autocommits := false
	if q.kind == "postgres" && q.tool == "sql_execute" {
		if autocommits, err = q.commitsBeforeDDL(ctx, conn); err != nil {
			markInTime(ctx, &err)
			return empty, err
		}
	}
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: q.tool != "sql_execute"})
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	defer markInTime(ctx, &err)
	if p.Limits.MaxRows <= 0 || p.Limits.MaxResponseBytes <= 0 {
		return empty, errConfig
	}
	q.limit = min(q.limit, p.Limits.MaxRows)
	maria := false
	if q.kind == "mysql" {
		var version, mode string
		if err := scanShort(tx.QueryRowContext(ctx, "SELECT VERSION(),@@SESSION.sql_mode"), &version, &mode); err != nil {
			return empty, err
		}
		if strings.Contains(mode, "NO_BACKSLASH_ESCAPES") || strings.Contains(mode, "ANSI_QUOTES") {
			return empty, errConfig
		}
		maria = strings.Contains(strings.ToLower(version), "mariadb")
		switch q.tool {
		case "sql_list_schemas", "sql_describe_table", "sql_list_objects", "sql_describe_object":
			return q.mysqlCatalog(ctx, tx, p.Limits, maria)
		case "sql_execute":
			if q.human {
				if err := q.mysqlBatch(ctx, tx, maria); err != nil {
					return empty, err
				}
			}
		}
	}
	if q.kind == "postgres" {
		if q.args.IndexHealth {
			err := withDriver(conn, func(c any) error {
				pg, ok := c.(*stdlib.Conn)
				if !ok {
					return errObject
				}
				q.cockroach = pg.Conn().PgConn().ParameterStatus("crdb_version") != ""
				return nil
			})
			if err != nil {
				return empty, err
			}
		}
		switch q.tool {
		case "sql_list_schemas", "sql_describe_table", "sql_list_objects", "sql_describe_object":
			return q.postgresCatalog(ctx, tx, p.Limits)
		case "sql_query":
			if err := q.pgOrigins(ctx, conn); err != nil {
				return empty, err
			}
		case "sql_execute":
			if autocommits {
				return q.cockroachChange(ctx, conn, tx, p.Limits)
			}
		}
	}
	if q.kind == "sqlite" {
		switch q.tool {
		case "sql_list_objects", "sql_describe_object":
			return q.sqliteObjects(ctx, tx, p.Limits)
		case "sql_describe_table":
			return q.sqliteTable(ctx, tx)
		case "sql_list_schemas":
			return q.sqliteList(ctx, tx)
		default:
			if err = q.guardSQLite(ctx, conn, tx); err != nil {
				return empty, err
			}
		}
	}
	if q.tool == "sql_query" || q.tool == "sql_explain" {
		defer w.track(q.owner, p.CallID, cancel)()
	}
	switch q.tool {
	case "sql_explain":
		if q.kind == "postgres" {
			return q.pgExplain(ctx, tx)
		}
		if q.kind == "mysql" {
			return q.mysqlExplain(ctx, tx, maria)
		}
		return q.sqliteExplain(ctx, tx)
	case "sql_execute":
		return q.change(ctx, tx, p.Limits)
	case "sql_query":
		return q.run(ctx, tx, p.Limits)
	}
	return empty, errStatement
}

// The server controls its error text, including account and schema names.
// Use only typed errors and protocol codes for setup diagnostics.
func (q query) mysqlConnectError(err error) error {
	var issue *probeFailure
	var confirm *hostConfirmation
	var cert *tls.CertificateVerificationError
	var issuer x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var server *mysql.MySQLError
	switch {
	case errors.As(err, &issue), errors.As(err, &confirm):
		return err
	case errors.Is(err, mysql.ErrNoTLS):
		return q.probeFailure(err, "MYSQL_NO_TLS")
	case errors.As(err, &cert), errors.As(err, &issuer), errors.As(err, &invalid):
		return q.probeFailure(err, "MYSQL_CERTIFICATE")
	case errors.Is(err, mysql.ErrUnknownPlugin), errors.Is(err, mysql.ErrCleartextPassword), errors.Is(err, mysql.ErrOldPassword), errors.Is(err, mysql.ErrNativePassword):
		return q.probeFailure(err, "MYSQL_AUTH_PLUGIN")
	case errors.As(err, &server):
		switch server.Number {
		case 1044:
			return q.probeFailure(err, "MYSQL_DATABASE_DENIED")
		case 1045:
			if q.passwordMissing {
				return q.probeFailure(err, "MYSQL_PASSWORD_MISSING")
			}
			return q.probeFailure(err, "MYSQL_ACCESS_DENIED")
		case 1049:
			return q.probeFailure(err, "MYSQL_UNKNOWN_DATABASE")
		case 1130:
			return q.probeFailure(err, "MYSQL_HOST_DENIED")
		case 3159:
			return q.probeFailure(err, "MYSQL_TLS_REQUIRED")
		}
	}
	return q.probeFailure(err, "MYSQL_CONNECT")
}

func (q query) probe(ctx context.Context, db *sql.DB, discover bool, result *gpp.TestResult) (err error) {
	begin := db.BeginTx
	if q.kind == "mysql" {
		// Acquire once to distinguish sign-in from START TRANSACTION
		// without issuing an extra ping or opening a second tunnel.
		conn, err := db.Conn(ctx)
		if err != nil {
			return q.mysqlConnectError(err)
		}
		defer conn.Close()
		begin = conn.BeginTx
	}
	tx, err := begin(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return q.probeFailure(err, "MYSQL_TRANSACTION")
	}
	defer tx.Rollback()
	defer markInTime(ctx, &err)
	whoami := "SELECT version(), current_user"
	list := "SELECT datname FROM pg_catalog.pg_database WHERE datallowconn AND NOT datistemplate AND has_database_privilege(oid,'CONNECT') ORDER BY datname LIMIT 1001"
	if q.kind == "mysql" {
		whoami = "SELECT VERSION(), CURRENT_USER()"
		list = "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME NOT IN ('information_schema','mysql','performance_schema','sys') ORDER BY SCHEMA_NAME LIMIT 1001"
	}
	if err := identify(queryRow(ctx, tx, whoami), result); err != nil {
		return q.probeFailure(err, "MYSQL_IDENTITY")
	}
	if discover {
		names, complete := []string{}, true
		err := scan(ctx, tx, list, func(rows *sql.Rows) error {
			var value any
			if err := rows.Scan(&value); err != nil {
				return err
			}
			// A server may ignore the LIMIT. No connection can select a
			// longer name, or one that is not text, so leave it out like
			// the names past the limit.
			name, ok := asText(value)
			if !ok || len(names) == maxDatabases || len(name) > maxName {
				complete = false
				return nil
			}
			names = append(names, name)
			return nil
		})
		if err != nil {
			return q.probeFailure(err, "MYSQL_DISCOVERY")
		}
		result.Details = encode(object{"databases": names, "discoveryComplete": complete})
		return nil
	}
	metadata := object{"serverVersion": result.ServerVersion}
	var counts [2]any // tables the login reads and tables it may change
	if q.kind == "postgres" {
		if err := queryRow(ctx, tx, `SELECT count(*) FILTER (WHERE has_table_privilege(c.oid,'SELECT')), count(*) FILTER (WHERE has_table_privilege(c.oid,'INSERT,UPDATE,DELETE')) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind IN ('r','p','v','m','f') AND `+pgVisible).Scan(&counts[0], &counts[1]); err != nil {
			return err
		}
	} else {
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM information_schema.tables WHERE table_schema=?", q.database).Scan(&counts[0]); err != nil {
			return q.probeFailure(err, "MYSQL_METADATA")
		}
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM information_schema.SCHEMA_PRIVILEGES WHERE table_schema=? AND PRIVILEGE_TYPE IN ('INSERT','UPDATE','DELETE')", q.database).Scan(&counts[1]); err != nil {
			return q.probeFailure(err, "MYSQL_METADATA")
		}
	}
	readable, okReadable := asCount(counts[0])
	writable, okWritable := asCount(counts[1])
	if !okReadable || !okWritable {
		return errAnswer
	}
	if q.kind == "postgres" {
		var builtins []string
		err := scan(ctx, tx, `SELECT DISTINCT proname FROM pg_catalog.pg_proc WHERE pronamespace='pg_catalog'::regnamespace ORDER BY proname LIMIT 10000`, func(rows *sql.Rows) error {
			var value any
			if err := rows.Scan(&value); err != nil {
				return err
			}
			if name, ok := asText(value); ok && len(builtins) < maxBuiltins && len(name) <= maxName {
				builtins = append(builtins, name)
			}
			return nil
		})
		if err != nil {
			return err
		}
		metadata["builtinFunctions"] = builtins
	}
	permissions := &gpp.TestPermissions{Level: "READ_ONLY", Read: fmt.Sprintf("%d accessible tables and views", readable)}
	if writable > 0 {
		permissions.Level = "READ_WRITE"
		permissions.Write = "Changes require approval."
	}
	result.Permissions = permissions
	result.MetadataUpdate = encode(metadata)
	return nil
}

func unavailableStats(err error) bool {
	var pg interface{ SQLState() string }
	if errors.As(err, &pg) {
		return pg.SQLState() == "42501" || pg.SQLState() == "42P01"
	}
	var my *mysql.MySQLError
	return errors.As(err, &my) && (my.Number == 1044 || my.Number == 1142 || my.Number == 1146)
}
