package main

import (
	"context"
	"database/sql"
	"math"
	"strconv"

	"encoding/json"
	"errors"

	"github.com/gaterook/grai/internal/gpp"
	shared "github.com/gaterook/grai/internal/worker"
	"time"
)

// The worker keeps only what a real server sends. Versions, logins and schema
// names are a few hundred bytes, and a MySQL session's SQL mode, with every
// mode MySQL or MariaDB knows set, is under 800; database names fit the 128
// bytes newQuery accepts. A longer value would only be encoded into the
// result again and again.
const (
	maxIdentity  = 1024
	maxName      = 128
	maxDatabases = 1000
	maxBuiltins  = 10000
	// maxProbeRead caps the bytes one probe reads from a server, and with them
	// every value and column name it scans. A real server's answer is small:
	// TLS and the startup messages take a few KiB (status messages stop at 64
	// KiB), the version and login at most 2 KiB, 1001 database names of up to
	// 384 bytes under 400 KiB, and 10000 builtin function names with their
	// row framing under 1.5 MiB. 8 MiB holds all of them several times over.
	maxProbeRead = 8 << 20
	// maxColumnName bounds each column name of the worker's own queries. A
	// real server names them after the expressions the worker selects, in a
	// few hundred bytes at most.
	maxColumnName = 64 << 10
)

var (
	// errLongSetting reports a version, login or session setting that no real
	// server sends, read by scanShort.
	errLongSetting = errors.New("The database reported a version, login or session setting longer than GRAI accepts.")
	// errTypedValue reports a PostgreSQL value that pg_values.go refuses
	// before pgx decodes it.
	errTypedValue = errors.New("The database sent a value GRAI does not accept for the type of its column.")
)

// The connection test, the session check before each call, the catalog,
// index statistics, Oracle plans and the checks before an approved batch scan
// the server's values into any and read them with these helpers. A
// conversion that fails formats the column name, and a value it cannot read
// as a number or boolean, into its error. Both are the server's choice, and
// building that error allocates about 30 times their size before the worker
// can look at either. database/sql fills any without converting the value,
// and the SQL Server and Oracle drivers hand it over as they read it. Two
// drivers decode by type first. go-sql-driver parses the integer and float
// columns of an answer to a statement without values (MySQL's text protocol)
// as it reads them, and the guard has database/sql read its rows through
// Next, which passes the driver's error on as it is: the worker never formats
// it. pgx's database/sql adapter decodes each PostgreSQL value by its
// column's type: pg_values.go refuses the values its codecs would quote
// before they read them, and these queries measure their column names before
// scanning, so the error of a value that still fails stays small.

// asText returns a text value, and false for NULL or a value of another type.
func asText(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case []byte:
		return string(v), true
	}
	return "", false
}

// asBytes returns a text value as bytes, and false for NULL or a value of
// another type.
func asBytes(value any) ([]byte, bool) {
	switch v := value.(type) {
	case string:
		return []byte(v), true
	case []byte:
		return v, true
	}
	return nil, false
}

// textSize returns the length of a text value without copying it, and 0 for
// NULL or a value of another type.
func textSize(value any) int {
	switch v := value.(type) {
	case string:
		return len(v)
	case []byte:
		return len(v)
	}
	return 0
}

// asCount returns an integer the driver decoded, or one go-ora sent as the
// decimal text of a NUMBER. MySQL's driver sends an unsigned value above
// MaxInt64 as text too, and it is refused: no count reaches it. Any int64
// takes at most 20 characters, so longer text is refused before it is copied.
func asCount(value any) (int64, bool) {
	if n, ok := value.(int64); ok {
		return n, true
	}
	if textSize(value) > 20 {
		return 0, false
	}
	// NULL and values of other types give no digits, which ParseInt refuses.
	digits, _ := asText(value)
	n, err := strconv.ParseInt(digits, 10, 64)
	return n, err == nil
}

// asNumber returns a finite number the driver decoded, or one go-ora sent as
// the decimal text of a NUMBER. go-ora writes a NUMBER out in full, in at most
// 172 characters, so longer text is refused before it is copied. A plan's row
// estimate or cost is never infinite or NaN, and the JSON of a result cannot
// hold either.
func asNumber(value any) (float64, bool) {
	var n float64
	switch v := value.(type) {
	case float64:
		n = v
	case int64:
		return float64(v), true
	default:
		if textSize(value) > 256 {
			return 0, false
		}
		// NULL and values of other types give no digits, which ParseFloat
		// refuses.
		digits, _ := asText(value)
		var err error
		if n, err = strconv.ParseFloat(digits, 64); err != nil {
			return 0, false
		}
	}
	return n, !math.IsInf(n, 0) && !math.IsNaN(n)
}

// rowScanner is a single-row answer: a *sql.Row, or a row from queryRow.
type rowScanner interface {
	Scan(dest ...any) error
}

// measureNames refuses an answer with a column name longer than
// maxColumnName before any of its values is scanned.
func measureNames(rows *sql.Rows) error {
	names, err := rows.Columns()
	if err != nil {
		return err
	}
	for _, name := range names {
		if len(name) > maxColumnName {
			return errAnswer
		}
	}
	return nil
}

// row is a single-row answer whose column names are measured before its
// values are scanned, as scan does for longer answers.
type row struct {
	rows *sql.Rows
	err  error
}

// queryRow runs a query whose answer is one row, like QueryRowContext. Use it
// for the worker's own PostgreSQL queries.
func queryRow(ctx context.Context, tx interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, stmt string, args ...any) row {
	rows, err := tx.QueryContext(ctx, stmt, args...)
	return row{rows: rows, err: err}
}

// Scan scans the first row like sql.Row's Scan, and returns sql.ErrNoRows
// when there is none.
func (r row) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	defer r.rows.Close()
	if err := measureNames(r.rows); err != nil {
		return err
	}
	if !r.rows.Next() {
		if err := r.rows.Err(); err != nil {
			return err
		}
		return sql.ErrNoRows
	}
	if err := r.rows.Scan(dest...); err != nil {
		return err
	}
	return r.rows.Close()
}

// scanShort scans a row of text values that a real server keeps short, such
// as a version, a login or a session setting. It refuses a row with NULL or a
// value of another type as errAnswer, and then one with text longer than
// maxIdentity as errLongSetting, before copying any of it.
func scanShort(row rowScanner, values ...*string) error {
	answers := make([]any, len(values))
	dest := make([]any, len(values))
	for i := range answers {
		dest[i] = &answers[i]
	}
	if err := row.Scan(dest...); err != nil {
		return err
	}
	tooLarge := false
	for _, answer := range answers {
		switch answer.(type) {
		case string, []byte:
			tooLarge = tooLarge || textSize(answer) > maxIdentity
		default:
			return errAnswer
		}
	}
	if tooLarge {
		return errLongSetting
	}
	for i, answer := range answers {
		*values[i], _ = asText(answer)
	}
	return nil
}

// identify reads the server version and login. failure() returns the result
// it fills, so an oversized value never reaches it.
func identify(row rowScanner, result *gpp.TestResult) error {
	var version, login string
	if err := scanShort(row, &version, &login); err != nil {
		return err
	}
	result.ServerVersion, result.Identity = version, login
	return nil
}

// A probe failure carries a fixed diagnostic without changing how refusal
// handles deadlines, read limits and errors that precede a slow rollback.
type probeFailure struct {
	cause error
	code  string
}

func (e *probeFailure) Error() string { return gpp.SQLProbeMessage(e.code) }
func (e *probeFailure) Unwrap() error { return e.cause }

func (q query) probeFailure(err error, code string) error {
	if !q.probing || q.kind != "mysql" {
		return err
	}
	return &probeFailure{cause: err, code: code}
}

func probeTestError(err error) *gpp.TestError {
	message := publicError(err)
	var issue *probeFailure
	switch {
	case errors.Is(err, errKeyRetrieval):
		return &gpp.TestError{Code: "MYSQL_KEY_RETRIEVAL", Message: message}
	case errors.As(err, &issue) && gpp.IsSQLProbeCode(issue.code):
		// Preserve specific worker refusals, including cancellation, file
		// restrictions and size limits. SSH adds context to destination
		// and credential errors that are otherwise ambiguous.
		if message == failedMessage || errors.Is(err, errDestination) || errors.Is(err, errCredentials) {
			return &gpp.TestError{Code: issue.code, Message: issue.Error()}
		}
	}
	return &gpp.TestError{Code: "SQL_TEST_FAILED", Message: message}
}

func (w *worker) remoteProbe(ctx context.Context, p gpp.TestParams, discover bool) gpp.TestResult {
	start := time.Now()
	timeout := int64(30000)
	if p.TimeoutMs > 0 {
		timeout = min(timeout, p.TimeoutMs)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Millisecond)
	defer cancel()
	result := gpp.TestResult{}
	failure := func(err error) gpp.TestResult {
		result.OK = false
		result.LatencyMs = time.Since(start).Milliseconds()
		var confirmation *hostConfirmation
		if errors.As(err, &confirmation) {
			result.NeedsConfirmation = &confirmation.data
		}
		result.Error = probeTestError(err)
		return result
	}
	var cfg options
	if json.Unmarshal(p.Connection.Config, &cfg) != nil {
		return failure(errConfig)
	}
	selected := cfg.Connection.Databases
	if len(selected) == 0 {
		selected = []string{cfg.Connection.Database}
	}
	if discover {
		base := cfg.Advanced.DiscoveryDatabase
		if p.Connection.Type == "sqlserver" {
			base = "master"
		}
		if p.Connection.Type == "oracle" {
			return failure(errConfig)
		}
		if base == "" || p.Connection.Type == "mysql" {
			base = "postgres"
		}
		cfg.Connection.Database = base
		cfg.Connection.Databases = nil
		p.Connection.Config = encode(cfg)
		selected = []string{base}
	}
	for _, database := range selected {
		q, err := newQuery(p.Connection, database)
		if err != nil {
			return failure(err)
		}
		if discover && q.kind == "mysql" {
			q.database = ""
		}
		started := time.Now()
		err = w.probeDatabase(ctx, p, q, discover, &result)
		if err != nil {
			return failure(err)
		}
		result.Checks = append(result.Checks, gpp.TestCheck{Name: "Connect and read database", Detail: database, OK: true, Ms: time.Since(started).Milliseconds()})
	}
	result.OK = true
	result.LatencyMs = time.Since(start).Milliseconds()
	return result
}

func (w *worker) probeDatabase(ctx context.Context, p gpp.TestParams, q query, discover bool, result *gpp.TestResult) error {
	// A draft's test runs without approval. It reads within a budget sized
	// for the largest answer a real server gives the probe.
	q.budget, q.probing = shared.NewReadBudget(maxProbeRead), true
	db, err := w.open(ctx, gpp.ExecuteParams{Connection: p.Connection, CallToken: p.CallToken, Egress: p.Egress}, &q)
	if err != nil {
		return err
	}
	defer db.Close()
	return refusal(ctx, q.probe(ctx, db, discover, result), q.budget)
}
func (w *worker) remoteSuggest(ctx context.Context, p gpp.SuggestParams) gpp.Suggestions {
	fields := map[string]gpp.SuggestedField{}
	out := gpp.Suggestions{Fields: fields}
	if p.Scope != gpp.SuggestScopeService {
		return out
	}
	res := w.remoteProbe(ctx, gpp.TestParams{Connection: p.Connection, CallToken: p.CallToken, TimeoutMs: p.TimeoutMs, Egress: p.Egress}, true)
	if !res.OK {
		out.Notes = []string{res.Error.Message}
		return out
	}
	var details struct {
		Databases         []string
		DiscoveryComplete bool
	}
	if json.Unmarshal(res.Details, &details) != nil {
		return out
	}
	options := gpp.SuggestedField{Source: "server", Complete: details.DiscoveryComplete}
	for _, name := range details.Databases {
		options.Options = append(options.Options, gpp.SuggestedOption{Value: name})
	}
	if len(options.Options) == 1 {
		options.Value = options.Options[0].Value
	}
	fields["/connection/databases"] = options
	return out
}
