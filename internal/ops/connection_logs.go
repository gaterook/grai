package ops

import (
	"encoding/json"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/catalog"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/mask"
)

// ConnectionLog is the local diagnostic for one explicit test or discovery.
// No worker text, user identity, database names or trust data are retained.
type ConnectionLog struct {
	Time                    time.Time `json:"time"`
	Operation               string    `json:"operation"`
	Type                    string    `json:"type"`
	Database                string    `json:"database,omitempty"`
	SSH                     string    `json:"ssh,omitempty"`
	SSLMode                 string    `json:"sslMode,omitempty"`
	AllowPublicKeyRetrieval *bool     `json:"allowPublicKeyRetrieval,omitempty"`
	DurationMs              int64     `json:"durationMs"`
	Code                    string    `json:"code"`
	Message                 string    `json:"message,omitempty"`
}

// MaxConnectionLogs bounds the in-memory history shared by the page and CLI.
const MaxConnectionLogs = 100

// ConnectionLogs returns up to limit completed operations, newest first.
// A nonpositive limit returns all entries in this daemon's memory.
func (e *Engine) ConnectionLogs(limit int) []ConnectionLog {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if limit <= 0 || limit > len(e.connectionLogs) {
		limit = len(e.connectionLogs)
	}
	out := make([]ConnectionLog, limit)
	copy(out, e.connectionLogs)
	for i, entry := range out {
		if b := entry.AllowPublicKeyRetrieval; b != nil {
			out[i].AllowPublicKeyRetrieval = new(*b)
		}
	}
	return out
}

func newConnectionLog(operation, kind string) *ConnectionLog {
	ct, ok := catalog.FindConnectorType(kind)
	if !ok {
		ct.Type = "unknown"
	}
	return &ConnectionLog{Time: time.Now(), Operation: operation, Type: ct.Type}
}

func (e *Engine) logTest(entry *ConnectionLog, res *gpp.TestResult) {
	e.finishConnectionLog(entry, res.OK, res.NeedsConfirmation, res.Error)
}

func (e *Engine) finishConnectionLog(entry *ConnectionLog, ok bool, confirm *gpp.TestConfirmation, failure *gpp.TestError) {
	if entry == nil {
		return
	}
	switch {
	case ok:
		entry.Code = "OK"
	case confirm != nil:
		entry.Code = "NEEDS_CONFIRMATION"
	default:
		entry.Code = "FAILED"
		if failure != nil && entry.sqlPort() != 0 {
			switch failure.Code {
			case "SQL_TEST_FAILED", "LOCAL_FILE", "RUNTIME_UNAVAILABLE", "INVALID_CONFIG", "TAINT_LIMIT", "DRAFT_TESTS_BUSY", "WORKER_TIMEOUT", "WORKER_MEMORY_CAP", "WORKER_STOPPED":
				entry.Code = failure.Code
			default:
				if gpp.IsSQLProbeCode(failure.Code) {
					entry.Code = failure.Code
					entry.Message = gpp.SQLProbeMessage(entry.Code)
				}
			}
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	entry.DurationMs = now.Sub(entry.Time).Milliseconds()
	entry.Time = now.UTC()
	if len(e.connectionLogs) < MaxConnectionLogs {
		e.connectionLogs = append(e.connectionLogs, ConnectionLog{})
	}
	copy(e.connectionLogs[1:], e.connectionLogs)
	e.connectionLogs[0] = *entry
}

func (entry *ConnectionLog) sqlPort() int {
	switch entry.Type {
	case "mysql":
		return 3306
	case "postgres":
		return 5432
	case "sqlserver":
		return 1433
	case "oracle":
		return 1521
	}
	return 0
}

// Only read the original, pre-TOFU settings. A retry can include a config
// patch from the worker, which must never supply addresses for diagnostics.
func (entry *ConnectionLog) targets(raw json.RawMessage) {
	if entry == nil || entry.sqlPort() == 0 {
		return
	}
	var cfg struct {
		Connection struct {
			Host, SSLMode string
			Port          int
		}
		SSHTunnel struct {
			Host string
			Port int
		}
		Advanced struct{ AllowPublicKeyRetrieval *bool }
	}
	if json.Unmarshal(raw, &cfg) != nil {
		return
	}
	entry.Database = logAddress(cfg.Connection.Host, cfg.Connection.Port, entry.sqlPort())
	entry.SSH = logAddress(cfg.SSHTunnel.Host, cfg.SSHTunnel.Port, 22)
	switch cfg.Connection.SSLMode {
	case "auto", "verify-full", "verify-ca", "require", "disable":
		entry.SSLMode = cfg.Connection.SSLMode
	}
	if entry.Type == "mysql" {
		entry.AllowPublicKeyRetrieval = cfg.Advanced.AllowPublicKeyRetrieval
	}
}

var (
	logHostLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	logDigest    = regexp.MustCompile(`(?i)[a-f0-9]{32,}`)
)

func logAddress(host string, port, defaultPort int) string {
	if port == 0 {
		port = defaultPort
	}
	if host == "" || len(host) > 253 || port < 1 || port > 65535 {
		return ""
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
		host = ip.String()
	} else {
		for _, label := range strings.Split(host, ".") {
			if !logHostLabel.MatchString(label) || logDigest.MatchString(label) {
				return ""
			}
		}
	}
	if mask.Standard().Text(host, nil, mask.SecretsOnly).Outcome.Masked() {
		return ""
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// A valid host label may itself match a secret learned during the probe.
// Drop the whole address before the per-call taint is cleared.
func (entry *ConnectionLog) maskTargets(taint *mask.Taint) {
	if entry == nil || taint.IsEmpty() {
		return
	}
	for _, dst := range []*string{&entry.Database, &entry.SSH} {
		if *dst != "" && mask.Standard().KnownSecrets(*dst, taint).Outcome.Masked() {
			*dst = ""
		}
	}
}
