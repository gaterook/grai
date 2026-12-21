// Package redis implements the Redis GPP worker with one grant per call.
package redis

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	client "github.com/redis/go-redis/v9"
)

type obj = map[string]any

// raw encodes a value built from parts that always encode, such as strings,
// integers and finite numbers. A failure is a bug and must not pass for an
// empty value, so it panics, and the request fails on its own.
func raw(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
func decode(b []byte, v any) error {
	if !json.Valid(b) {
		return bad
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	return d.Decode(v)
}
func text(v any) string { s, _ := v.(string); return s }
func arr(v any) []any   { a, _ := v.([]any); return a }
func number(v any, n int) int {
	if v == nil {
		return n
	}
	i, err := strconv.Atoi(fmt.Sprint(v))
	if err != nil {
		return -1
	}
	return i
}
func flag(v any) bool { b, _ := v.(bool); return b }

// clip returns a copy of the first n bytes of s at most, cut before a rune that
// would not fit. go-redis returns each bulk string as a view of its own reply
// buffer, and a substring shares the memory of its string, so a part that GRAI
// keeps without copying keeps the whole reply alive.
func clip(s string, n int) string { return strings.Clone(s[:keep(s, n)]) }

// keep returns how many of the first n bytes of s to keep so that a UTF-8 rune
// is not split. A rune takes at most four bytes, so in UTF-8 text the start of
// the rune at n is at most three bytes back. Text that is not UTF-8 is shown in
// base64, where any cut will do.
func keep(s string, n int) int {
	if n >= len(s) {
		return len(s)
	}
	n = max(n, 0)
	for i := 1; i < utf8.UTFMax && n > 0 && !utf8.RuneStart(s[n]); i++ {
		n--
	}
	return n
}

func rawValue(v any) any {
	if s, ok := v.(string); ok && !utf8.ValidString(s) {
		return obj{"$base64": base64.StdEncoding.EncodeToString([]byte(s))}
	}
	return v
}

// finite reports whether JSON can hold f as a number.
func finite(f float64) bool { return !math.IsNaN(f) && !math.IsInf(f, 0) }

const (
	bad       = worker.PublicError("Invalid Redis arguments.")
	configErr = worker.PublicError("Invalid Redis connection settings.")
	refused   = worker.PublicError("Redis refused the command. Check the key type and permissions.")
	denied    = worker.PublicError("The connection does not allow this key or channel.")
	dbDenied  = worker.PublicError("Choose one of the selected Redis databases.")
	missing   = worker.PublicError("Could not open Redis. Check authentication, TLS and connectivity.")
	mismatch  = worker.PublicError("Redis sent a reply that does not match the command.")
	tooLarge  = worker.PublicError("Redis response exceeds the configured byte limit.")
	// A call returns at most maxBudget whatever the configured limit, so a
	// higher configured limit would not help a result larger than that.
	callTooLarge = worker.PublicError("Redis response exceeds 4 MiB, the most a Redis tool returns in one call, whatever the configured limit.")
	// A result within the byte limit can still be too large for the frame
	// that carries it to the core, where it travels twice.
	frameTooLarge = worker.PublicError("The Redis result is too large to send in one answer. Ask for fewer elements.")
	// A change was sent, and Redis answered it in a way GRAI cannot show, or
	// its answer was refused or never arrived, so it may have been applied:
	// the person checks the data before asking for it again.
	unconfirmed       = worker.PublicError("Redis did not confirm the change. Check the data before submitting another request.")
	unconfirmedList   = worker.PublicError("Redis did not confirm the change. Check the list before submitting another request.")
	unconfirmedStream = worker.PublicError("Redis did not confirm the change. Check the stream before submitting another request.")
	answeredTooLarge  = worker.PublicError("Redis answered the change, but the answer is too large to return. Check the data before submitting another request.")
)

var reads = strings.Fields("redis_get redis_scan redis_info redis_json_get redis_search_info redis_search redis_stream_groups redis_stream_pending")
var changes = strings.Fields("redis_rename redis_set redis_hset redis_lpush redis_rpush redis_sadd redis_zadd redis_del redis_expire redis_hdel redis_srem redis_zrem redis_lpop redis_rpop redis_incrby redis_publish redis_xadd")
var sections = strings.Fields("server clients memory persistence stats replication cpu keyspace")

func Drivers() map[string]worker.Driver {
	return map[string]worker.Driver{"redis": {Tools: slices.Concat(reads, changes), Classify: classify, Preview: preview, Execute: execute, Prepare: prepare, EndpointTools: endpoint, Test: test, DiscoverDatabases: discover, Health: health, Describe: describe, Suggest: suggest}}
}

type config struct {
	Connection struct {
		Host, TLSVerify, CACertificate string
		Port, Database                 int
		Databases                      []int
		TLS                            any
	}
	Credentials struct{ User string }
	Advanced    struct {
		CommandTimeoutMs, ConnectTimeoutMs, MaxValueKB, PoolSize int
		KeyAllowlist, KeyDenylist                                []string
		NoTouch                                                  bool
	}
	allow, deny []*regexp.Regexp
}

func settings(c gpp.ConnectionConfig) (config, error) {
	var v config
	a := &v.Advanced
	a.MaxValueKB = 64
	a.ConnectTimeoutMs = 2000
	a.CommandTimeoutMs = 2000
	a.PoolSize = 2
	a.NoTouch = true
	t := &v.Connection
	t.Port = 6379
	t.TLS = c.Env == gpp.EnvProd
	t.TLSVerify = "full"
	if json.Unmarshal(c.Config, &v) != nil || t.Host == "" || t.Port < 1 || t.Port > 65535 || t.Database < 0 || t.Database > 1023 {
		return v, configErr
	}
	if t.TLS != true && t.TLS != false && t.TLS != "auto" || t.TLSVerify != "full" && (t.TLSVerify != "ca" || c.Env == gpp.EnvProd) {
		return v, configErr
	}
	if t.Databases != nil && len(t.Databases) == 0 {
		return v, configErr
	}
	for i, db := range t.Databases {
		if db < 0 || db > 1023 || slices.Contains(t.Databases[:i], db) {
			return v, configErr
		}
	}
	if len(t.Databases) > 0 {
		t.Database = t.Databases[0]
	}
	if a.MaxValueKB < 1 || a.MaxValueKB > 1024 || a.ConnectTimeoutMs < 500 || a.ConnectTimeoutMs > 30000 || a.CommandTimeoutMs < 200 || a.CommandTimeoutMs > 30000 || a.PoolSize < 1 || a.PoolSize > 10 {
		return v, configErr
	}
	for _, patterns := range []struct {
		src []string
		dst *[]*regexp.Regexp
	}{{a.KeyAllowlist, &v.allow}, {a.KeyDenylist, &v.deny}} {
		for _, glob := range patterns.src {
			re, err := pattern(glob)
			if err != nil {
				return v, configErr
			}
			*patterns.dst = append(*patterns.dst, re)
		}
	}
	return v, nil
}

// Redis glob matching is byte-oriented and '/' has no special meaning.
func byteString(s string) string {
	var b strings.Builder
	for i := range len(s) {
		b.WriteRune(rune(s[i]))
	}
	return b.String()
}
func pattern(s string) (*regexp.Regexp, error) {
	if s == "" || len(s) > 1024 {
		return nil, configErr
	}
	var b strings.Builder
	b.WriteString("(?s)^")
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case 42:
			b.WriteString(".*")
		case 63:
			b.WriteString(".")
		case 91:
			b.WriteByte(91)
			i++
			if i < len(s) && s[i] == 94 {
				b.WriteByte(94)
				i++
			}
			for ; i < len(s) && s[i] != 93; i++ {
				if s[i] == 45 {
					b.WriteByte(45)
					continue
				}
				if s[i] == 92 && i+1 < len(s) {
					i++
				}
				fmt.Fprintf(&b, "\\x%02x", s[i])
			}
			if i == len(s) {
				return nil, configErr
			}
			b.WriteByte(93)
		case 92:
			if i+1 >= len(s) {
				return nil, configErr
			}
			i++
			fallthrough
		default:
			fmt.Fprintf(&b, "\\x%02x", s[i])
		}
	}
	b.WriteByte('$')
	return regexp.Compile(b.String())
}

// cell is the largest element or name, in bytes, that a result shows whole:
// a hash, list, set, sorted set or stream element, a field name, an INFO
// value, a stream ID, a group or consumer name, or a key that redis_scan
// lists. The value of a string key is read up to MaxValueKB instead, a
// RedisJSON document is kept only up to MaxValueKB, and the keys of
// redis_search are kept whole, within the response budget.
func (c config) cell(l gpp.Limits) int {
	n := c.Advanced.MaxValueKB * 1024
	if l.MaxCellChars > 0 {
		n = min(n, l.MaxCellChars)
	}
	return n
}

// maxBudget is the most a call returns, in bytes of JSON, whatever the
// configured limit; callTooLarge names it.
const maxBudget = 4 << 20

// responseBudget is the largest result, in bytes of JSON, that a call returns.
func responseBudget(l gpp.Limits) int64 {
	n := int64(maxBudget)
	if l.MaxResponseBytes > 0 {
		n = min(n, l.MaxResponseBytes)
	}
	return n
}

// beyond returns the error for a read whose result passes budget. It names the
// limit the result passes: the configured one, or maxBudget when that is the
// lower, as a higher configured limit would not help then.
func beyond(budget int64) error {
	if budget >= maxBudget {
		return callTooLarge
	}
	return tooLarge
}

// frameRoom is what a result may take in the frame that carries it to the
// core: the frame limit, less room for the JSON-RPC envelope and the other
// fields of the tool result, which take under 200 bytes.
const frameRoom = gpp.MaxFrameBytes - 1<<10

// size is what a value takes as json.Marshal writes it: its bytes, and how
// many of them are quotes or backslashes.
type size struct{ bytes, marks int64 }

// framed returns what a result of this size takes in its frame. The result
// goes twice: as structured content, and as text, a JSON string in which each
// quote and backslash is escaped once more. json.Marshal leaves nothing else
// to escape: it writes control characters, <, >, &, U+2028 and U+2029 as
// escapes, and replaces a byte that is not UTF-8.
func (s size) framed() int64 { return 2*s.bytes + 2 + s.marks }

// measure returns the size of v as json.Marshal writes it, without writing
// it. A byte that JSON escapes takes up to six bytes, so a result that is
// small in bytes can take many times the response budget once encoded:
// measured first, it is refused before json.Marshal copies it.
func measure(v any) size { return measureTo(v, math.MaxInt64) }

// measureTo returns the size of v as measure does when it takes at most most
// bytes. A larger result is refused whatever the rest of it holds, so the
// count stops as soon as it passes most and returns a size of more than most
// bytes: a hostile result of many megabytes then costs no more to refuse than
// one of most bytes.
func measureTo(v any, most int64) size {
	m := meter{most: most}
	m.add(v)
	return m.size
}

// meter adds up the size of a value until it passes most bytes. read counts
// the bytes of text it reads character by character, the work that grows
// with what a server sends.
type meter struct {
	size
	most, read int64
}

func (m *meter) add(v any) {
	switch x := v.(type) {
	case nil:
		m.bytes += 4
	case bool:
		m.bytes += 5
		if x {
			m.bytes--
		}
	case string:
		m.text(x)
	case int:
		m.integer(int64(x))
	case int64:
		m.integer(x)
	case float64:
		m.float(x)
	case json.Number:
		// Written as it is, and the empty number as 0.
		m.bytes += int64(max(len(x), 1))
	case obj:
		if x == nil {
			m.bytes += 4
			return
		}
		// The braces, and a colon and a comma for each entry, less one comma.
		m.bytes += int64(max(2*len(x)+1, 2))
		for k, e := range x {
			if m.bytes > m.most {
				return
			}
			m.text(k)
			m.add(e)
		}
	case []any:
		if x == nil {
			m.bytes += 4
			return
		}
		m.bytes += int64(max(len(x)+1, 2))
		for _, e := range x {
			if m.bytes > m.most {
				return
			}
			m.add(e)
		}
	case []string:
		if x == nil {
			m.bytes += 4
			return
		}
		m.bytes += int64(max(len(x)+1, 2))
		for _, e := range x {
			if m.bytes > m.most {
				return
			}
			m.text(e)
		}
	default:
		// Results hold no other type; one would be measured by writing it.
		b, _ := json.Marshal(x)
		m.bytes += int64(len(b))
		m.marks += int64(bytes.Count(b, []byte{'"'}) + bytes.Count(b, []byte{'\\'}))
	}
}

// text adds a string in its quotes. Each byte of it takes at least one byte
// of JSON, so a string that would pass most even so is counted by that least
// size, without reading it.
func (m *meter) text(x string) {
	m.bytes += 2
	m.marks += 2
	if m.bytes+int64(len(x)) > m.most {
		m.bytes += int64(len(x))
		return
	}
	m.read += int64(len(x))
	for len(x) > 0 {
		n, c := char(x)
		m.bytes += c.bytes
		m.marks += c.marks
		x = x[n:]
	}
}

// escaped holds what json.Marshal writes for each ASCII character, for a
// byte that is not UTF-8, and for U+2028, which U+2029 matches; it writes
// any other character as it is. Go's two JSON encoders write a byte that is
// not UTF-8 differently, so the sizes come from the one this build uses.
var escaped = func() (t [utf8.RuneSelf + 2]size) {
	for i := range t {
		s := string(rune(i))
		switch i {
		case notUTF8:
			s = "\xff"
		case separator:
			s = "\u2028"
		}
		b, _ := json.Marshal(s)
		b = b[1 : len(b)-1]
		t[i] = size{int64(len(b)), int64(bytes.Count(b, []byte{'"'}) + bytes.Count(b, []byte{'\\'}))}
	}
	return t
}()

const notUTF8, separator = utf8.RuneSelf, utf8.RuneSelf + 1

// char returns how many bytes of s its first character takes, and what
// json.Marshal writes for it.
func char(s string) (int, size) {
	if c := s[0]; c < utf8.RuneSelf {
		return 1, escaped[c]
	}
	r, n := utf8.DecodeRuneInString(s)
	switch {
	case r == utf8.RuneError && n == 1:
		return n, escaped[notUTF8]
	case r == '\u2028' || r == '\u2029':
		return n, escaped[separator]
	}
	return n, size{int64(n), 0}
}

func (s *size) integer(n int64) {
	var buf [20]byte
	s.bytes += int64(len(strconv.AppendInt(buf[:0], n, 10)))
}

// float adds a number as json.Marshal writes a float64: as ES6 does, in
// exponent form below 1e-6 and from 1e21, with no leading zero in the
// exponent.
func (s *size) float(f float64) {
	var buf [32]byte
	format := byte('f')
	if a := math.Abs(f); a != 0 && (a < 1e-6 || a >= 1e21) {
		format = 'e'
	}
	b := strconv.AppendFloat(buf[:0], f, format, -1, 64)
	if n := len(b); format == 'e' && n >= 4 && b[n-4] == 'e' && b[n-3] == '-' && b[n-2] == '0' {
		b = b[:n-1]
	}
	s.bytes += int64(len(b))
}

// weight returns the least number of bytes v takes in JSON. The encoded value
// can only be larger, with escapes, so a read can stop as soon as the weight
// of what it keeps is over the budget, at the cost of one length per value.
func weight(v any) int {
	switch x := v.(type) {
	case nil, bool:
		return 4
	case string:
		return len(x) + 2
	case obj:
		n := 1 + len(x)
		for k, e := range x {
			n += len(k) + 3 + weight(e)
		}
		return max(n, 2)
	case []any:
		n := 1 + len(x)
		for _, e := range x {
			n += weight(e)
		}
		return max(n, 2)
	case []string:
		n := 1 + len(x)
		for _, e := range x {
			n += len(e) + 2
		}
		return max(n, 2)
	}
	return 1
}

// tally adds up the weight of what a read keeps, so that the read stops as
// soon as its result is surely over the response budget.
type tally struct{ size, budget int64 }

func (t *tally) add(n int) error {
	t.size += int64(n)
	if t.size > t.budget {
		return beyond(t.budget)
	}
	return nil
}
func (c config) filters() bool { return len(c.allow)+len(c.deny) > 0 }
func (c config) allowed(key string) bool {
	if !c.filters() {
		return true
	}
	s := byteString(key)
	matches := func(r *regexp.Regexp) bool { return r.MatchString(s) }
	return !slices.ContainsFunc(c.deny, matches) && (len(c.allow) == 0 || slices.ContainsFunc(c.allow, matches))
}

type request struct {
	config
	conn          gpp.ConnectionConfig
	tool, key     string
	args, payload obj
	cmd           []any
	limit, items  int
	write         bool
}

func parse(c gpp.ConnectionConfig, tool string, b json.RawMessage, lim gpp.Limits) (request, error) {
	v, err := settings(c)
	r := request{config: v, conn: c, tool: tool, write: slices.Contains(changes, tool), items: 1}
	if err != nil {
		return r, err
	}
	if !r.write && !slices.Contains(reads, tool) || decode(b, &r.args) != nil || r.args == nil {
		return r, bad
	}
	a := r.args
	if len(v.Connection.Databases) > 1 && a["database"] == nil {
		return r, dbDenied
	}
	db := number(a["database"], v.Connection.Database)
	if len(v.Connection.Databases) == 0 && db != v.Connection.Database || len(v.Connection.Databases) > 0 && !slices.Contains(v.Connection.Databases, db) {
		return r, dbDenied
	}
	r.Connection.Database = db
	r.payload = maps.Clone(a)
	delete(r.payload, "connection")
	delete(r.payload, "note")
	r.payload["database"] = db
	r.payload["tool"] = tool
	r.limit = number(a["limit"], 100)
	if tool == "redis_scan" {
		r.limit = number(a["count"], 100)
	}
	if r.limit < 1 || r.limit > 1000 {
		return r, bad
	}
	if lim.MaxRows > 0 {
		r.limit = min(r.limit, lim.MaxRows)
	}
	if !slices.Contains([]string{"redis_del", "redis_info", "redis_scan", "redis_search", "redis_search_info"}, tool) {
		field := "key"
		if tool == "redis_publish" {
			field = "channel"
		}
		r.key, err = r.keyFor(text(a[field]))
		if err != nil {
			return r, err
		}
	}
	if r.write {
		err = r.planWrite()
		if lim.MaxRows > 0 && r.items > lim.MaxRows && (tool == "redis_lpop" || tool == "redis_rpop") && err == nil {
			r.items = lim.MaxRows
			r.cmd[2] = r.items
			r.payload["count"] = r.items
		}
		if r.items > 1000 || lim.MaxRows > 0 && r.items > lim.MaxRows || len(b) > 2<<20 || lim.MaxRequestBytes > 0 && int64(len(b)) > lim.MaxRequestBytes {
			return r, bad
		}
	} else {
		err = r.planRead()
	}
	return r, err
}
func binary(v, encoding string) (string, error) {
	switch encoding {
	case "utf8", "":
		return v, nil
	case "base64":
		b, err := base64.StdEncoding.DecodeString(v)
		if err == nil {
			return string(b), nil
		}
	}
	return "", bad
}
func (r request) keyFor(s string) (string, error) {
	k, err := binary(s, text(r.args["encoding"]))
	if err != nil || k == "" || len(k) > 1024 {
		return "", bad
	}
	if !r.allowed(k) {
		return "", denied
	}
	return k, nil
}

type channel struct {
	tls    bool
	ctx    context.Context
	client *client.Client
	// replies is what the commands of the call share with the guards of the
	// client's connections.
	replies *replies
}

// do sends one command and returns its reply. It fails with the limit that a
// refused reply of the call passed, and with refused after any other failure.
func (ch channel) do(commands ...any) (any, error) {
	v, err := ch.send(commands...)
	return v, ch.failure(err)
}

// send is do, except that it fails with the error of go-redis, which tells an
// error reply of Redis from a reply that never came or that the guard refused.
// Once a reply of the call was refused, it sends nothing and fails with the
// refusal.
func (ch channel) send(commands ...any) (any, error) {
	if e := ch.replies.refused(); e != nil {
		return nil, e
	}
	v, err := ch.client.Do(ch.ctx, commands...).Result()
	if errors.Is(err, client.Nil) {
		v, err = nil, nil
	}
	ch.replies.answered(err == nil)
	return v, err
}

// failure returns the error that a call reports for a failure of send.
func (ch channel) failure(err error) error {
	if err == nil {
		return nil
	}
	if e := ch.replies.refused(); e != nil {
		return e
	}
	return refused
}

// answer reports whether err is an error reply of Redis, which read the
// command and did not run it.
func answer(err error) bool {
	var reply client.Error
	return errors.As(err, &reply)
}

// sized sends a command whose reply GRAI sizes itself with a count: a range of
// LRANGE or ZRANGE, or the COUNT of SCAN, HSCAN, SSCAN or XREVRANGE. command
// returns the command for a count. When the guard refuses the reply for its
// size, the command is sent again, on a new connection, with a tenth of the
// count, and the later sized commands of the call ask for a tenth of theirs.
// That happens once per call. sized returns the count it asked for last.
func (ch channel) sized(n int, command func(int) []any) (any, int, error) {
	if e := ch.replies.refused(); e != nil {
		return nil, n, e
	}
	n = ch.replies.scale(n)
	v, e := ch.do(command(n)...)
	if ch.replies.shrink(e, n) {
		n = ch.replies.scale(n)
		v, e = ch.do(command(n)...)
	}
	return v, n, e
}
func (c config) open(ctx context.Context, s worker.Session, conn gpp.ConnectionConfig) (channel, error) {
	t, a := c.Connection, c.Advanced
	var ch channel
	addr := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	timeout := time.Millisecond * time.Duration(a.ConnectTimeoutMs)
	tlsOn := t.TLS == true || t.TLS == "auto"
	if t.TLS == "auto" && conn.Env != gpp.EnvProd && t.CACertificate == "" {
		// Probe an anonymous PING only. A failed TLS negotiation must never
		// cause a second connection carrying cleartext credentials. The probe
		// reads one buffer of 128 bytes itself, so it needs no guard.
		plain, e := s.Dial(ctx, addr)
		if e == nil {
			plain.SetDeadline(time.Now().Add(timeout))
			if _, err := plain.Write([]byte("*1\r\n$4\r\nPING\r\n")); err == nil {
				buf := make([]byte, 128)
				n, _ := plain.Read(buf)
				reply := string(buf[:n])
				if strings.HasPrefix(reply, "+PONG\r\n") || strings.HasPrefix(reply, "-NOAUTH ") {
					tlsOn = false
				}
			}
			plain.Close()
		}
	}
	trust := &tls.Config{ServerName: t.Host, MinVersion: tls.VersionTLS12}
	if t.CACertificate != "" {
		trust.RootCAs = x509.NewCertPool()
		if !trust.RootCAs.AppendCertsFromPEM([]byte(t.CACertificate)) {
			return ch, configErr
		}
	}
	if t.TLSVerify == "ca" {
		trust.InsecureSkipVerify = true // The CA-only mode verifies the whole chain below.
		trust.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return missing
			}
			pool := x509.NewCertPool()
			for _, cert := range state.PeerCertificates[1:] {
				pool.AddCert(cert)
			}
			_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: trust.RootCAs, Intermediates: pool})
			return err
		}
	}
	if slices.Contains(conn.SecretFields, "/credentials/user") {
		user, err := s.Secret(ctx, "/credentials/user")
		if err != nil {
			return ch, missing
		}
		c.Credentials.User = user
	}
	password := ""
	if slices.Contains(conn.SecretFields, "/credentials/password") {
		var err error
		password, err = s.Secret(ctx, "/credentials/password")
		if err != nil {
			return ch, missing
		}
	}
	cmdTimeout := time.Millisecond * time.Duration(a.CommandTimeoutMs)
	// Every connection is read through a guard, above the TLS that GRAI runs
	// itself, so that the reply to the HELLO that go-redis sends first on each
	// one is checked as well.
	calls := &replies{}
	cli := client.NewClient(&client.Options{Addr: addr, Username: c.Credentials.User, Password: password, DB: t.Database, Protocol: 2, PoolSize: 1, MaxRetries: -1, DialerRetries: 1, DialTimeout: timeout, ReadTimeout: cmdTimeout, WriteTimeout: cmdTimeout, ContextTimeoutEnabled: true, DisableIdentity: true,
		Dialer: func(parent context.Context, _, _ string) (guarded net.Conn, err error) {
			var socket net.Conn
			// go-redis dials in goroutines of its own, and after failed dials it
			// dials again in one that recovers no panic: a panic here would end
			// the worker and every call it serves.
			defer func() {
				if recover() != nil {
					if socket != nil {
						socket.Close()
					}
					guarded, err = nil, missing
				}
			}()
			call, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			socket, err = s.Dial(call, addr)
			if err != nil {
				return nil, missing
			}
			if !tlsOn {
				return calls.wrap(socket), nil
			}
			secure := tls.Client(socket, trust)
			if secure.HandshakeContext(call) != nil {
				socket.Close()
				return nil, missing
			}
			return calls.wrap(secure), nil
		}})
	ch = channel{tlsOn, ctx, cli, calls}
	if a.NoTouch {
		_, _ = ch.do("CLIENT", "NO-TOUCH", "ON")
	}
	return ch, nil
}
