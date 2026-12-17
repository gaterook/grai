package policy

import (
	"encoding/json"
	"math"

	"github.com/gaterook/grai/internal/gpp"
)

// MaxCellChars is the maximum number of characters kept in a single structured table cell.
const MaxCellChars = 8 * 1024

// LimitsFrom derives effective gpp.Limits from merged policy sections for env and connector section.
// Matches LimitsOf.java:
//   - dev/stage: 1000 rows, 5 s stmt, 1000 lines, 512 KB response, 30 s tool timeout
//   - prod:      100 rows,  3 s stmt, 200 lines,  256 KB response, 5 s tool timeout
//
// A connector section's own maxResponseKb caps only connectors using that section,
// and http.toolTimeoutSeconds caps only connectors using the "http" section.
func LimitsFrom(sections map[string]any, env gpp.Env, section string) gpp.Limits {
	prod := env == gpp.EnvProd
	sqlSec := subMap(sections, "sql")
	sshSec := subMap(sections, "ssh")
	httpSec := subMap(sections, "http")
	logsSec := subMap(sections, "logs")
	limSec := subMap(sections, "limits")

	defaultRespKB := int64(512)
	defaultRows := 1000
	defaultLines := 1000
	defaultStmtMs := int64(5000)
	defaultToolSec := int64(30)
	defaultReqKB := int64(256)
	if prod {
		defaultRespKB = 256
		defaultRows = 100
		defaultLines = 200
		defaultStmtMs = 3000
		defaultToolSec = 5
		defaultReqKB = 64
	}

	respKB := int64Val(limSec, "maxResponseKb", defaultRespKB)
	if section != "" {
		ownRespKB := int64Val(subMap(sections, section), "maxResponseKb", math.MaxInt64)
		if ownRespKB < respKB {
			respKB = ownRespKB
		}
	}

	toolTimeoutSec := int64Val(limSec, "toolTimeoutSeconds", defaultToolSec)
	if section == "http" {
		httpTimeoutSec := int64Val(httpSec, "toolTimeoutSeconds", math.MaxInt64)
		if httpTimeoutSec < toolTimeoutSec {
			toolTimeoutSec = httpTimeoutSec
		}
	}

	maxRangeHours := int64Val(logsSec, "maxRangeHours", 0)
	var maxRangeMs int64
	if maxRangeHours > 0 {
		// Guard against int64 overflow for huge hour counts.
		const msPerHour = 3_600_000
		if maxRangeHours > math.MaxInt64/msPerHour {
			maxRangeMs = math.MaxInt64
		} else {
			maxRangeMs = maxRangeHours * msPerHour
		}
	}

	return gpp.Limits{
		MaxRows:            int(int64Val(sqlSec, "rowLimit", int64(defaultRows))),
		MaxLines:           int(int64Val(limSec, "logLines", int64(defaultLines))),
		MaxResponseBytes:   respKB * 1024,
		MaxRequestBytes:    int64Val(httpSec, "maxRequestKb", defaultReqKB) * 1024,
		MaxOutputBytes:     int64Val(sshSec, "maxOutputKb", 256) * 1024,
		MaxStderrBytes:     int64Val(sshSec, "maxStderrKb", 64) * 1024,
		MaxCellChars:       MaxCellChars,
		StatementTimeoutMs: int64Val(sqlSec, "statementTimeoutMs", defaultStmtMs),
		CommandTimeoutMs:   int64Val(sshSec, "commandTimeoutSeconds", 30) * 1000,
		ToolTimeoutMs:      toolTimeoutSec * 1000,
		MaxRangeMs:         maxRangeMs,
	}
}

// RatePerToken returns per-minute calls allowed for one principal on env.
func RatePerToken(sections map[string]any, env gpp.Env) int {
	def := int64(120)
	if env == gpp.EnvProd {
		def = 60
	}
	return int(int64Val(subMap(sections, "limits"), "rateLimitPerToken", def))
}

// RatePerTool returns per-minute calls allowed for one principal × tool on env.
func RatePerTool(sections map[string]any, env gpp.Env) int {
	def := int64(30)
	if env == gpp.EnvProd {
		def = 20
	}
	return int(int64Val(subMap(sections, "limits"), "rateLimitPerTool", def))
}

func subMap(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	sub, _ := m[key].(map[string]any)
	return sub
}

func int64Val(m map[string]any, key string, def int64) int64 {
	if m == nil {
		return def
	}
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	switch x := v.(type) {
	case int:
		return int64(x)
	case int64:
		return x
	case int32:
		return int64(x)
	case float64:
		return int64(x)
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i
		}
		if f, err := x.Float64(); err == nil {
			return int64(f)
		}
	}
	return def
}
