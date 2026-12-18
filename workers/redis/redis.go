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

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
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
func rawValue(v any) any {
	if s, ok := v.(string); ok && !utf8.ValidString(s) {
		return obj{"$base64": base64.StdEncoding.EncodeToString([]byte(s))}
	}
	return v
}

const (
	bad       = worker.PublicError("Invalid Redis arguments.")
	configErr = worker.PublicError("Invalid Redis connection settings.")
	refused   = worker.PublicError("Redis refused the command. Check the key type and permissions.")
	denied    = worker.PublicError("The connection does not allow this key or channel.")
	dbDenied  = worker.PublicError("Choose one of the selected Redis databases.")
	missing   = worker.PublicError("Could not open Redis. Check authentication, TLS and connectivity.")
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
}

func (ch channel) do(commands ...any) (any, error) {
	v, err := ch.client.Do(ch.ctx, commands...).Result()
	if errors.Is(err, client.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, refused
	}
	return v, nil
}
func (c config) open(ctx context.Context, s worker.Session, conn gpp.ConnectionConfig) (channel, error) {
	t, a := c.Connection, c.Advanced
	var ch channel
	addr := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	timeout := time.Millisecond * time.Duration(a.ConnectTimeoutMs)
	tlsOn := t.TLS == true || t.TLS == "auto"
	if t.TLS == "auto" && conn.Env != gpp.EnvProd && t.CACertificate == "" {
		// Probe an anonymous PING only. A failed TLS negotiation must never
		// cause a second connection carrying cleartext credentials.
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
	cli := client.NewClient(&client.Options{Addr: addr, Username: c.Credentials.User, Password: password, DB: t.Database, Protocol: 2, PoolSize: 1, MaxRetries: -1, DialerRetries: 1, DialTimeout: timeout, ReadTimeout: cmdTimeout, WriteTimeout: cmdTimeout, ContextTimeoutEnabled: true, DisableIdentity: true,
		Dialer: func(parent context.Context, _, _ string) (net.Conn, error) {
			call, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			socket, err := s.Dial(call, addr)
			if err != nil {
				return nil, missing
			}
			if !tlsOn {
				return socket, nil
			}
			secure := tls.Client(socket, trust)
			if secure.HandshakeContext(call) != nil {
				socket.Close()
				return nil, missing
			}
			return secure, nil
		}})
	ch = channel{tlsOn, ctx, cli}
	if a.NoTouch {
		_, _ = ch.do("CLIENT", "NO-TOUCH", "ON")
	}
	return ch, nil
}
