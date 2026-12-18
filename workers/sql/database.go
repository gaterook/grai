package main

import (
	"bytes"
	"context"

	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

var (
	errFile        = errors.New("Choose an existing local SQLite file outside GRAI's private directory.")
	errCredentials = errors.New("The SQL worker could not obtain a scoped database login.")
	errDestination = errors.New("Database destination or TLS settings are outside the SQL worker's network grant.")
)

// Resolve links for every open, including aliases of the core's own database.
func sqliteFile(file, home string) (string, error) {
	if strings.HasPrefix(file, "~/") {
		dir, err := os.UserHomeDir()
		if err != nil {
			return "", errFile
		}
		file = filepath.Join(dir, file[2:])
	}
	if !filepath.IsAbs(file) || len(file) > 4096 || strings.HasPrefix(file, "//") || strings.HasPrefix(file, `\\`) || strings.ContainsAny(file, "?#") || strings.IndexFunc(file, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
		return "", errFile
	}
	if runtime.GOOS == "windows" && strings.Contains(strings.TrimPrefix(file, filepath.VolumeName(file)), ":") {
		return "", errFile
	}
	path, err := filepath.EvalSymlinks(file)
	if err != nil || strings.HasPrefix(path, `\\`) {
		return "", errFile
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", errFile
	}
	private, err := os.Stat(home)
	if err != nil || !private.IsDir() {
		return "", errFile
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		d, err := os.Stat(dir)
		if err != nil || os.SameFile(d, private) {
			return "", errFile
		}
		if dir == filepath.Dir(dir) {
			break
		}
	}
	for _, base := range []string{"grai.db", "gateway.db"} {
		db, err := os.Stat(filepath.Join(home, base))
		if err == nil && os.SameFile(db, info) {
			return "", errFile
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return "", errFile
	}
	defer f.Close()
	// SQLite treats an existing empty file as an empty database. Stay in
	// mode=ro or mode=rw so a missing file is never created.
	if info.Size() == 0 {
		return path, nil
	}
	head := make([]byte, 16)
	if _, err = io.ReadFull(f, head); err != nil || !bytes.Equal(head, []byte("SQLite format 3\x00")) {
		return "", errFile
	}
	return path, nil
}

func (q query) sqlite(home string) (*sql.DB, error) {
	path, err := sqliteFile(q.cfg.Connection.File, home)
	if err != nil {
		return nil, err
	}
	path = filepath.ToSlash(path)
	if runtime.GOOS == "windows" {
		path = "/" + path
	}
	busy := 2000
	if q.cfg.Advanced.BusyTimeoutMs != nil {
		busy = *q.cfg.Advanced.BusyTimeoutMs
	}
	if busy < 0 || busy > 30000 {
		return nil, errConfig
	}
	u := url.URL{Scheme: "file", Path: path}
	opts := url.Values{
		"mode":        {"ro"},
		"_defensive":  {"1"},
		"_dqs":        {"0"},
		"_query_only": {"1"},
		"_pragma":     {"trusted_schema(0)", "temp_store(memory)", "busy_timeout(" + strconv.Itoa(busy) + ")"},
	}
	if q.tool == "sql_execute" {
		opts.Set("mode", "rw")
		opts.Del("_query_only")
		if fk := q.cfg.Advanced.ForeignKeys; fk == nil || *fk {
			opts.Add("_pragma", "foreign_keys(1)")
		}
	}
	u.RawQuery = opts.Encode()
	return sql.Open("sqlite", u.String())
}

func (w *worker) login(ctx context.Context, p gpp.ExecuteParams, username string) (string, string, error) {
	const field = "/credentials/password"
	params := gpp.SecretFieldParams{CallToken: p.CallToken, Field: field}
	raw, err := w.peer.Call(ctx, gpp.MethodSecretsMeta, params)
	var meta gpp.SecretMetaResult
	if err != nil || json.Unmarshal(raw, &meta) != nil {
		return "", "", errCredentials
	}
	if !meta.Set {
		if username == "" || slices.Contains(p.Connection.SecretFields, field) {
			return "", "", errCredentials
		}
		return username, "", nil
	}
	if meta.Source == "dynamic" || slices.Contains(p.Connection.SecretFields, "/credentials/user") {
		raw, err = w.peer.Call(ctx, gpp.MethodSecretsLogin, params)
		var login gpp.SecretLoginResult
		if err != nil || json.Unmarshal(raw, &login) != nil || login.Encoding != "utf8" || login.Username == "" {
			return "", "", errCredentials
		}
		return login.Username, login.Password, nil
	}
	raw, err = w.peer.Call(ctx, gpp.MethodSecretsGet, params)
	var secret gpp.SecretResult
	if username == "" || err != nil || json.Unmarshal(raw, &secret) != nil || secret.Encoding != "utf8" {
		return "", "", errCredentials
	}
	return username, secret.Value, nil
}

func permitted(ip netip.Addr, grant gpp.EgressGrant, plaintext bool) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	if plaintext && !ip.IsLoopback() {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() {
		for _, cidr := range grant.AllowPrivate {
			if p, err := netip.ParsePrefix(cidr); err == nil && p.Contains(ip) {
				return true
			}
		}
		return false
	}
	return ip.IsGlobalUnicast()
}

// Resolve once and give the driver a pinned numeric destination. A second DNS
// lookup must not change the target after checking the egress grant.
func (q query) target(ctx context.Context, grant gpp.EgressGrant) (string, int, error) {
	c := q.cfg.Connection
	port := c.Port
	if port == 0 {
		port = 5432
		if q.kind == "mysql" {
			port = 3306
		}
	}

	if !q.granted(grant) {
		return "", 0, errDestination
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", c.Host)
	if err != nil || len(ips) == 0 {
		return "", 0, errDestination
	}
	for _, ip := range ips {
		if !permitted(ip, grant, c.SSLMode == "disable") {
			return "", 0, errDestination
		}
	}
	return ips[0].Unmap().String(), port, nil
}

func (w *worker) open(ctx context.Context, p gpp.ExecuteParams, q query) (*sql.DB, error) {
	if q.kind == "sqlite" {
		return q.sqlite(w.home)
	}
	if !q.granted(p.Egress) {
		return nil, errDestination
	}
	ip, port := "127.0.0.1", q.port()
	var err error
	if q.cfg.SSHTunnel.Host == "" {
		ip, port, err = q.target(ctx, p.Egress)
		if err != nil {
			return nil, err
		}
	}
	user, pw, err := w.login(ctx, p, q.cfg.Credentials.User)
	if err != nil {
		return nil, err
	}
	timeout := time.Duration(q.cfg.Advanced.ConnectTimeoutMs) * time.Millisecond
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	encryption, err := q.tlsConfig()
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	dial := func(ctx context.Context, network, target string) (net.Conn, error) {
		if network != "tcp" || target != addr {
			return nil, errDestination
		}
		if q.cfg.SSHTunnel.Host != "" {
			return w.tunnel(ctx, p, q, timeout)
		}
		return (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, addr)
	}
	if q.kind == "mysql" {
		cfg := mysql.NewConfig()
		cfg.ColumnsWithAlias = true
		cfg.User, cfg.Passwd, cfg.DBName = user, pw, q.database
		cfg.Net, cfg.Addr, cfg.TLS, cfg.Timeout, cfg.DialFunc = "tcp", addr, encryption, timeout, dial
		connector, err := mysql.NewConnector(cfg)
		if err != nil {
			return nil, err
		}
		return sql.OpenDB(connector), nil
	}
	// pgx requires ParseConfig to initialize its internal defaults. Do not
	// interpolate any user, password or database data into connection strings.
	cfg, err := pgx.ParseConfig("host=127.0.0.1 user=grai dbname=postgres sslmode=disable")
	if err != nil {
		return nil, err
	}
	cfg.Host, cfg.Port, cfg.User, cfg.Password, cfg.Database = ip, uint16(port), user, pw, q.database
	cfg.TLSConfig, cfg.Fallbacks, cfg.ConnectTimeout, cfg.DialFunc = encryption, nil, timeout, dial
	cfg.RuntimeParams = map[string]string{"search_path": q.quote(q.schema), "standard_conforming_strings": "on", "application_name": "grai"}
	return stdlib.OpenDB(*cfg), nil
}

func (w *worker) perform(parent context.Context, p gpp.ExecuteParams, q query) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	ms := int64(30000)
	for _, timeout := range []int64{p.TimeoutMs, p.Limits.StatementTimeoutMs, p.Limits.ToolTimeoutMs, int64(q.cfg.Advanced.StatementTimeoutMs)} {
		if timeout > 0 {
			ms = min(ms, timeout)
		}
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(ms)*time.Millisecond)
	defer cancel()
	if q.tool == "sql_execute" && !p.Approved {
		return empty, errApproval
	}
	db, err := w.open(ctx, p, q)
	if err != nil {
		return empty, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(ctx)
	if err != nil {
		return empty, err
	}
	defer conn.Close()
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
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: q.tool != "sql_execute"})
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	if p.Limits.MaxRows <= 0 || p.Limits.MaxResponseBytes <= 0 {
		return empty, errConfig
	}
	q.limit = min(q.limit, p.Limits.MaxRows)
	maria := false
	if q.kind == "mysql" {
		var version, mode string
		if err := tx.QueryRowContext(ctx, "SELECT VERSION(),@@SESSION.sql_mode").Scan(&version, &mode); err != nil {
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
		switch q.tool {
		case "sql_list_schemas", "sql_describe_table", "sql_list_objects", "sql_describe_object":
			return q.postgresCatalog(ctx, tx, p.Limits)
		case "sql_query":
			if err := q.pgOrigins(ctx, conn); err != nil {
				return empty, err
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
