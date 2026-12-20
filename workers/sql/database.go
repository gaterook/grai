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
	shared "github.com/gaterook/grai/internal/worker"
)

var (
	errFile        = errors.New("Choose an existing local SQLite file outside GRAI's private directory.")
	errCredentials = errors.New("The SQL worker could not obtain a scoped database login.")
	errDestination = errors.New("Database destination or TLS settings are outside the SQL worker's network grant.")
	errTooLarge    = errors.New("The database sent a row or reply larger than GRAI reads. Select fewer or smaller columns.")
	// errAnswer reports a value that no database sends for the worker's own
	// probe or catalog queries, such as a NULL login or a count that is not a
	// number. publicError shows the generic failure for it.
	errAnswer = errors.New("the database's answer does not have the expected form")
)

const (
	// maxServerRead caps the bytes one call reads from a server, renewed after
	// each row of a result. 64 MiB is the default max_allowed_packet of MySQL 8
	// and of the Go MySQL driver. The budget counts bytes below TLS, and the
	// first row also pays for the connection setup, so one more MiB covers
	// TLS records and setup: every row such a server sends still fits.
	maxServerRead = 64<<20 + 1<<20
	// maxServerMessage caps one PostgreSQL message, such as a row. pgx
	// allocates the length a message header announces before the body
	// arrives, so a larger announcement fails before any allocation. Binary
	// cells come back as size placeholders whatever their size, so a row may
	// be as large as on MySQL.
	maxServerMessage = maxServerRead
)

// oversized reports whether err comes from a server that sent more than the
// worker reads. The MySQL driver replaces the budget's error with its own.
func oversized(err error, budget *shared.ReadBudget) bool {
	return err != nil && (budget.Exceeded() || tooLarge(err))
}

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
	port := q.port()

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
		var conn net.Conn
		var err error
		if q.cfg.SSHTunnel.Host != "" {
			conn, err = w.tunnel(ctx, p, q, timeout)
		} else {
			conn, err = (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, addr)
		}
		if err != nil {
			return nil, err
		}
		// Count the database's bytes before the driver's own TLS layer.
		return q.budget.Conn(conn), nil
	}
	return q.connect(ip, port, user, pw, timeout, encryption, dial)
}

type dialFunc func(context.Context, string, string) (net.Conn, error)

func (d dialFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d(ctx, network, address)
}

func (w *worker) perform(parent context.Context, p gpp.ExecuteParams, q query) (_ gpp.ToolResult, err error) {
	var empty gpp.ToolResult
	// One budget for every connection of the call: database/sql may dial
	// again after a failed read, and that dial must not start afresh.
	q.budget = shared.NewReadBudget(maxServerRead)
	defer func() {
		if oversized(err, q.budget) {
			err = errTooLarge
		}
	}()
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
	if p.Limits.MaxRows <= 0 || p.Limits.MaxResponseBytes <= 0 {
		return empty, errConfig
	}
	q.limit = min(q.limit, p.Limits.MaxRows)
	return w.runNative(ctx, p, q, conn, cancel)
}
