package secretimport

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/gaterook/grai/internal/vault"
)

// ParsedDSN splits a database/service connection string into non-secret configuration
// and a separate Secrets map (which is NEVER serialized to JSON).
type ParsedDSN struct {
	Type            string            `json:"type"`
	Scheme          string            `json:"scheme"`
	NonSecretConfig map[string]any    `json:"nonSecretConfig"`
	Secrets         map[string][]byte `json:"-"`
}

// Zero wipes every extracted secret byte slice in memory.
func (d *ParsedDSN) Zero() {
	if d == nil {
		return
	}
	for k, v := range d.Secrets {
		vault.ZeroBytes(v)
		delete(d.Secrets, k)
	}
}

// errUnreadableDSN never repeats the DSN: it may hold a password.
var errUnreadableDSN = errors.New("secretimport: GRAI could not read the DSN as a URL; percent-encode characters such as / ? # % @ ^ { } | [ ] and spaces in its user name and password")

// ParseDSN parses postgres://, postgresql://, mysql://, mariadb://, redis://, rediss://,
// mongodb://, mongodb+srv://, clickhouse://, clickhouses://, sqlserver://, mssql://,
// and jdbc:* variants into non-secret connection config and secret pointers.
// Passwords are NEVER placed in NonSecretConfig.
func ParseDSN(raw string) (*ParsedDSN, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("secretimport: empty DSN")
	}

	isJDBC := false
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "jdbc:") {
		isJDBC = true
		trimmed = trimmed[5:]
		lower = strings.ToLower(trimmed)
	}

	// Special handling for SQL Server JDBC semicolon syntax:
	// jdbc:sqlserver://host:1433;databaseName=app;user=sa;password=secret;encrypt=true
	if strings.HasPrefix(lower, "sqlserver://") && strings.Contains(trimmed, ";") {
		return parseSQLServerSemicolonDSN(trimmed)
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		// Go's error repeats the whole URL, password included: say what to fix instead.
		return nil, errUnreadableDSN
	}
	if u.User == nil {
		// A password with an unencoded '/', '?' or '#' ends the authority early, and part
		// of it would be read as the host, port, path or fragment.
		if i := strings.Index(trimmed, "://"); i >= 0 {
			rest := trimmed[i+3:]
			if q := strings.IndexByte(rest, '?'); q >= 0 {
				rest = rest[:q]
			}
			if strings.Contains(rest, "@") {
				return nil, errUnreadableDSN
			}
		}
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("secretimport: invalid DSN (missing scheme or host)")
	}

	connCfg := make(map[string]any)
	credCfg := make(map[string]any)
	secrets := make(map[string][]byte)

	host := u.Hostname()
	if host != "" {
		connCfg["host"] = host
	}
	if portStr := u.Port(); portStr != "" {
		if p, perr := strconv.Atoi(portStr); perr == nil && p > 0 {
			connCfg["port"] = p
		}
	}

	if u.User != nil {
		user := u.User.Username()
		pass, hasPass := u.User.Password()
		switch {
		case !hasPass && (scheme == "redis" || scheme == "rediss"):
			// redis://secret@host: Redis clients such as Lettuce and Spring Boot read a
			// lone user name as the password, so GRAI keeps it as one.
			if user != "" {
				secrets["/credentials/password"] = []byte(user)
			}
		default:
			if user != "" {
				credCfg["user"] = user
			}
			if hasPass && pass != "" {
				secrets["/credentials/password"] = []byte(pass)
			}
		}
	}

	q := u.Query()
	// Also extract password / user if supplied via query parameters (e.g. JDBC URLs).
	if _, hasUser := credCfg["user"]; !hasUser {
		if qu := firstQueryParam(q, "user", "username", "uid"); qu != "" {
			credCfg["user"] = qu
		}
	}
	if _, hasPass := secrets["/credentials/password"]; !hasPass {
		if qp := firstQueryParam(q, "password", "pwd", "pass", "auth"); qp != "" {
			secrets["/credentials/password"] = []byte(qp)
		}
	}

	dbPath := strings.TrimPrefix(u.Path, "/")
	var connType string

	switch scheme {
	case "postgres", "postgresql":
		connType = "postgres"
		if _, ok := connCfg["port"]; !ok {
			connCfg["port"] = 5432
		}
		if dbPath != "" {
			connCfg["database"] = dbPath
		}
		if sm := firstQueryParam(q, "sslmode", "sslMode"); sm != "" {
			connCfg["sslMode"] = sm
		}

	case "mysql", "mariadb":
		connType = "mysql"
		if _, ok := connCfg["port"]; !ok {
			connCfg["port"] = 3306
		}
		if dbPath != "" {
			connCfg["database"] = dbPath
		}
		if sm := firstQueryParam(q, "ssl-mode", "sslMode", "tls"); sm != "" {
			connCfg["sslMode"] = sm
		} else if strings.EqualFold(firstQueryParam(q, "useSSL"), "true") {
			connCfg["sslMode"] = "require"
		}

	case "redis", "rediss":
		connType = "redis"
		if _, ok := connCfg["port"]; !ok {
			connCfg["port"] = 6379
		}
		if scheme == "rediss" || strings.EqualFold(firstQueryParam(q, "tls", "ssl"), "true") {
			connCfg["tls"] = true
		}
		if dbPath != "" {
			if idx, err := strconv.Atoi(dbPath); err == nil && idx >= 0 {
				connCfg["database"] = idx
			}
		}

	case "mongodb", "mongodb+srv":
		connType = "mongodb"
		if scheme == "mongodb+srv" {
			connCfg["srv"] = true
			connCfg["tls"] = true
		} else {
			if _, ok := connCfg["port"]; !ok {
				connCfg["port"] = 27017
			}
			if strings.EqualFold(firstQueryParam(q, "tls", "ssl"), "true") {
				connCfg["tls"] = true
			}
		}
		if dbPath != "" {
			connCfg["database"] = dbPath
		}
		if authSrc := firstQueryParam(q, "authSource"); authSrc != "" {
			connCfg["authSource"] = authSrc
		}

	case "clickhouse", "clickhouses":
		connType = "clickhouse"
		if scheme == "clickhouses" || strings.EqualFold(firstQueryParam(q, "secure", "tls", "ssl"), "true") {
			connCfg["tls"] = true
		}
		if _, ok := connCfg["port"]; !ok {
			if connCfg["tls"] == true {
				connCfg["port"] = 8443
			} else {
				connCfg["port"] = 8123
			}
		}
		if dbPath != "" {
			connCfg["database"] = dbPath
		}

	case "sqlserver", "mssql":
		connType = "sqlserver"
		if _, ok := connCfg["port"]; !ok {
			connCfg["port"] = 1433
		}
		if dbPath != "" {
			connCfg["database"] = dbPath
		} else if dbQ := firstQueryParam(q, "database", "databaseName"); dbQ != "" {
			connCfg["database"] = dbQ
		}
		if enc := firstQueryParam(q, "encrypt"); strings.EqualFold(enc, "true") {
			connCfg["sslMode"] = "require"
		}

	default:
		return nil, fmt.Errorf("secretimport: unsupported DSN scheme %q", scheme)
	}

	nonSecret := map[string]any{
		"connection": connCfg,
	}
	if len(credCfg) > 0 {
		nonSecret["credentials"] = credCfg
	}
	outScheme := scheme
	if isJDBC {
		outScheme = "jdbc:" + scheme
	}
	return &ParsedDSN{
		Type:            connType,
		Scheme:          outScheme,
		NonSecretConfig: nonSecret,
		Secrets:         secrets,
	}, nil
}

func parseSQLServerSemicolonDSN(trimmed string) (*ParsedDSN, error) {
	rest := trimmed[len("sqlserver://"):]
	parts := strings.Split(rest, ";")
	hostPort := strings.TrimSpace(parts[0])
	if hostPort == "" {
		return nil, errors.New("secretimport: sqlserver DSN missing host")
	}

	connCfg := map[string]any{"port": 1433}
	credCfg := map[string]any{}
	secrets := map[string][]byte{}

	if idx := strings.LastIndexByte(hostPort, ':'); idx > 0 {
		connCfg["host"] = hostPort[:idx]
		if p, err := strconv.Atoi(hostPort[idx+1:]); err == nil && p > 0 {
			connCfg["port"] = p
		}
	} else {
		connCfg["host"] = hostPort
	}

	for _, kv := range parts[1:] {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[:eq]))
		v := strings.TrimSpace(kv[eq+1:])
		switch k {
		case "database", "databasename":
			connCfg["database"] = v
		case "user", "username", "uid":
			credCfg["user"] = v
		case "password", "pwd":
			if v != "" {
				secrets["/credentials/password"] = []byte(v)
			}
		case "encrypt":
			if strings.EqualFold(v, "true") {
				connCfg["sslMode"] = "require"
			} else if strings.EqualFold(v, "false") {
				connCfg["sslMode"] = "disable"
			}
		}
	}

	nonSecret := map[string]any{"connection": connCfg}
	if len(credCfg) > 0 {
		nonSecret["credentials"] = credCfg
	}
	return &ParsedDSN{
		Type:            "sqlserver",
		Scheme:          "jdbc:sqlserver",
		NonSecretConfig: nonSecret,
		Secrets:         secrets,
	}, nil
}

func firstQueryParam(q url.Values, names ...string) string {
	for _, want := range names {
		if v := q.Get(want); v != "" {
			return v
		}
		for k, vals := range q {
			if strings.EqualFold(k, want) && len(vals) > 0 && vals[0] != "" {
				return vals[0]
			}
		}
	}
	return ""
}
