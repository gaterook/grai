package mask

import (
	"math"
	"regexp"
	"sort"
	"strings"
)

// ── All 18 SecretRules (matching SecretRules.java) ──────────────────────────────────────────────

type secretRegexRule struct {
	id          string
	re          *regexp.Regexp
	group       int
	beforeCheck func(b byte) bool // returns true if byte before match is forbidden
	afterCheck  func(b byte) bool // returns true if byte after match is forbidden
	literals    []string          // fast lowercase ASCII prefilter
	// skip, when set, rejects a match the expression alone can't tell apart: m holds the
	// submatch indexes into text.
	skip func(text string, m []int) bool
}

func isUpperAlnum(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isWordASCII(b byte) bool {
	return isAlpha(b) || (b >= '0' && b <= '9') || b == '_'
}

func isAlnumASCII(b byte) bool {
	return isAlpha(b) || (b >= '0' && b <= '9')
}

func isTokenChar(b byte) bool {
	return isWordASCII(b) || b == '-'
}

func isDotTokenChar(b byte) bool {
	return isTokenChar(b) || b == '.'
}

func isBase64StdChar(b byte) bool {
	return isAlnumASCII(b) || b == '+' || b == '/' || b == '='
}

// Standard 15 regex-backed rules (kv-password, xml-password, cli-password use dedicated O(n) scanners
// to handle Java lookbehinds, backreferences, and multi-option command lines accurately in RE2-free code).
var regexSecretRules = []secretRegexRule{
	{
		id:       "pem-private-key",
		re:       regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]{0,30}PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]{0,30}PRIVATE KEY(?: BLOCK)?-----|\z)`),
		group:    0,
		literals: []string{"private key-----", "private key block-----"},
	},
	{
		id:          "aws-access-key-id",
		re:          regexp.MustCompile(`(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}`),
		group:       0,
		beforeCheck: isUpperAlnum,
		afterCheck:  isUpperAlnum,
		literals:    []string{"akia", "asia", "abia", "acca"},
	},
	{
		id:         "aws-secret-key",
		re:         regexp.MustCompile(`(?i)(aws[\w.-]{0,30}?(?:secret|sk)[\w.-]{0,30}?["']?\s*[:=]\s*["']?)([A-Za-z0-9/+]{40})`),
		group:      2,
		afterCheck: isBase64StdChar,
		literals:   []string{"aws"},
	},
	{
		id:          "jwt",
		re:          regexp.MustCompile(`eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{8,}`),
		group:       0,
		beforeCheck: isTokenChar,
		literals:    []string{"eyj"},
	},
	{
		id:          "gateway-token",
		re:          regexp.MustCompile(`gw[tbor]_[A-Za-z0-9_-]{20,}`),
		group:       0,
		beforeCheck: isWordASCII,
		literals:    []string{"gwt_", "gwb_", "gwo_", "gwr_"},
	},
	{
		id:          "github",
		re:          regexp.MustCompile(`(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})`),
		group:       0,
		beforeCheck: isWordASCII,
		literals:    []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"},
	},
	{
		id:          "gitlab",
		re:          regexp.MustCompile(`gl(?:pat|oas|dt|rt|cbt|ptt|ft|imt|agent|soat|ffct)-[0-9A-Za-z_-]{20,}(?:\.[0-9A-Za-z_-]{1,64}){0,4}`),
		group:       0,
		beforeCheck: isWordASCII,
		literals:    []string{"glpat-", "gloas-", "gldt-", "glrt-", "glcbt-", "glptt-", "glft-", "glimt-", "glagent-", "glsoat-", "glffct-"},
	},
	{
		// A UUID or a long hex value under a key-like name: API, license and signing keys
		// often have these shapes. A bare UUID or hash stays: they are ordinary IDs.
		id:         "key-shaped-value",
		re:         regexp.MustCompile(`(?i)((?:x-)?(?:api|access|secret|private|licen[cs]e|master|encryption|signing|hmac|client|auth|app|service|admin|sdk|integration|webhook|deploy|root|server)[_.-]?key)["']?\s*[:=]\s*["']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32,128})`),
		group:      2,
		afterCheck: isAlnumASCII,
		literals:   []string{"key"},
		skip:       inWord,
	},
	{
		id:          "slack",
		re:          regexp.MustCompile(`(?:xox[abposr]-[A-Za-z0-9-]{10,}|xapp-\d-[A-Za-z0-9-]{10,})`),
		group:       0,
		beforeCheck: isAlnumASCII,
		literals:    []string{"xox", "xapp-"},
	},
	{
		id:          "google-api-key",
		re:          regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`),
		group:       0,
		beforeCheck: isTokenChar,
		afterCheck:  isTokenChar,
		literals:    []string{"aiza"},
	},
	{
		id:          "gcp-oauth",
		re:          regexp.MustCompile(`ya29\.[0-9A-Za-z_-]{20,}`),
		group:       0,
		beforeCheck: isDotTokenChar,
		literals:    []string{"ya29."},
	},
	{
		id:          "vault-token",
		re:          regexp.MustCompile(`hv[sbr]\.[A-Za-z0-9_-]{20,}`),
		group:       0,
		beforeCheck: isDotTokenChar,
		literals:    []string{"hvs.", "hvb.", "hvr."},
	},
	{
		id:          "stripe",
		re:          regexp.MustCompile(`[sr]k_(?:live|test)_[0-9A-Za-z]{16,}`),
		group:       0,
		beforeCheck: isWordASCII,
		literals:    []string{"k_live_", "k_test_"},
	},
	{
		id:          "bearer-token",
		re:          regexp.MustCompile(`(?i)(bearer|token)["']?(\s+|\s*[=:]\s*["']?)([A-Za-z0-9._~+/=-]{20,})`),
		group:       3,
		beforeCheck: isAlpha,
		literals:    []string{"bearer", "token"},
	},
	{
		id:          "basic-auth",
		re:          regexp.MustCompile(`(?i)basic\s+([A-Za-z0-9+/]{8,}={0,2})`),
		group:       1,
		beforeCheck: isAlpha,
		afterCheck:  isBase64StdChar,
		literals:    []string{"basic"},
	},
	{
		// The password may hold "/", "?" or "#" written as is; a port and path before an "@"
		// further on ("host:8080/a?b=c@d") is not a password.
		id:       "url-credentials",
		re:       regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]{1,30}://[^\s/:@?#'"]{1,256}:)([^\s@'"]{1,256})(@)`),
		group:    2,
		literals: []string{"://"},
		skip:     looksLikePortAndPath,
	},
	{
		id:          "sql-password",
		re:          regexp.MustCompile(`(?i)(password|identified\s+by)(\s+|\s*=\s*)('(?:[^']|'')*(?:'|\z)|"(?:[^"]|"")*(?:"|\z))`),
		group:       3,
		beforeCheck: isAlpha,
		literals:    []string{"password", "identified"},
	},
}

// inWord reports whether a key name match starts inside a word ("snapkey"), except at a
// camelCase boundary ("stripeApiKey").
func inWord(text string, m []int) bool {
	start := m[2]
	if start == 0 || !isAlnumASCII(text[start-1]) {
		return false
	}
	prev, first := text[start-1], text[start]
	return !(prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9') || !(first >= 'A' && first <= 'Z')
}

// looksLikePortAndPath reports whether a url-credentials match is a host, a port and a path
// rather than a user and a password: what precedes the first "/", "?" or "#" is a port.
func looksLikePortAndPath(text string, m []int) bool {
	if strings.Contains(text[m[2]:m[3]], "://[") {
		return true // an IPv6 address, not a user name
	}
	password := text[m[4]:m[5]]
	cut := strings.IndexAny(password, "/?#")
	if cut < 0 {
		return false
	}
	for i := 0; i < cut; i++ {
		if password[i] < '0' || password[i] > '9' {
			return false
		}
	}
	return true
}

// RuleIDs lists all 20 secret rule identifiers in canonical order.
var RuleIDs = []string{
	"pem-private-key", "aws-access-key-id", "aws-secret-key", "jwt", "gateway-token",
	"github", "gitlab", "key-shaped-value", "slack", "google-api-key", "gcp-oauth",
	"vault-token", "stripe", "bearer-token", "basic-auth", "url-credentials", "kv-password",
	"xml-password", "cli-password", "sql-password",
}

// ApplySecretRules runs all 20 secret rules over text and replaces every matched secret span
// (merging overlapping spans) with maskStr.
func ApplySecretRules(text, maskStr string, counter *Counter) string {
	if len(text) < 8 {
		return text
	}
	lower := asciiLower(text)
	var ranges []spanRange

	for _, rule := range regexSecretRules {
		if !containsAny(lower, rule.literals) {
			continue
		}
		matches := rule.re.FindAllStringSubmatchIndex(text, -1)
		for _, m := range matches {
			fullStart := m[0]
			if rule.beforeCheck != nil && fullStart > 0 && rule.beforeCheck(text[fullStart-1]) {
				continue
			}
			gStart, gEnd := m[rule.group*2], m[rule.group*2+1]
			if gStart < 0 || gEnd <= gStart {
				continue
			}
			if rule.afterCheck != nil && gEnd < len(text) && rule.afterCheck(text[gEnd]) {
				continue
			}
			if rule.skip != nil && rule.skip(text, m) {
				continue
			}
			if strings.HasPrefix(text[gStart:], maskStr) {
				continue
			}
			ranges = append(ranges, spanRange{start: gStart, end: gEnd})
			if counter != nil {
				counter.Hit(rule.id)
			}
		}
		// Notice: for rules where a forbidden prefix caused the match at fullStart to be skipped
		// (e.g., XAKIA...), FindAllStringSubmatchIndex already advances past non-overlapping matches,
		// which is safe for all fixed-prefix tokens.
	}

	// Rule 15: kv-password
	if containsAny(lower, kvLiterals) {
		ranges = scanKVPasswords(text, lower, maskStr, counter, ranges)
	}
	// Rule 16: xml-password
	if strings.IndexByte(text, '<') >= 0 && containsAny(lower, xmlLiterals) {
		ranges = scanXMLPasswords(text, lower, maskStr, counter, ranges)
	}
	// Rule 17: cli-password
	if containsAny(lower, cliLiterals) {
		ranges = scanCLIPasswords(text, lower, maskStr, counter, ranges)
	}

	if len(ranges) == 0 {
		return text
	}
	// Counter hits were already recorded per rule above, so pass nil counter to replaceRanges.
	return replaceRanges(text, ranges, maskStr, nil, "")
}

// ── Rule 15: kv-password ────────────────────────────────────────────────────────────────────────

var kvLiterals = []string{"pass", "pwd", "secret", "api_key", "apikey", "api-key", "token", "private"}
var kvKeyRe = regexp.MustCompile(`(?i)[a-z0-9_.-]{0,40}?(?:password|passwd|pwd|_pass|passphrase|secret|client_secret|api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key)(\\?["']?\s*[=:]\s*)(\\?["']?)`)

func scanKVPasswords(text, _ string, maskStr string, counter *Counter, ranges []spanRange) []spanRange {
	matches := kvKeyRe.FindAllStringSubmatchIndex(text, -1)
	for _, m := range matches {
		keyStart := m[0]
		if keyStart > 0 && isDotTokenChar(text[keyStart-1]) {
			continue
		}
		valStart := m[1]
		if valStart >= len(text) || strings.HasPrefix(text[valStart:], maskStr) {
			continue
		}

		// Determine if preceded by an opening quote (" or ').
		// Note: m[4]:m[5] is the optional opening quote group (\\?["']?).
		openQuoteStart, openQuoteEnd := m[4], m[5]
		var quote byte
		if openQuoteEnd > openQuoteStart {
			last := text[openQuoteEnd-1]
			if last == '"' || last == '\'' {
				quote = last
			}
		}

		valEnd := -1
		if quote != 0 {
			// Match QUOTED_VALUE: between opening quote and same unescaped closing quote on same line, >= 3 chars.
			if qEnd := scanQuotedSameLine(text, valStart, quote); qEnd >= valStart+3 {
				valEnd = qEnd
			}
		}
		if valEnd < 0 {
			// Unquoted fallback: [^\s"',;&}<>]{3,}
			uEnd := valStart
			for uEnd < len(text) && !isKVStop(text[uEnd]) {
				uEnd++
			}
			if uEnd >= valStart+3 {
				valEnd = uEnd
			}
		}
		if valEnd <= valStart {
			continue
		}
		ranges = append(ranges, spanRange{start: valStart, end: valEnd})
		if counter != nil {
			counter.Hit("kv-password")
		}
	}
	return ranges
}

func scanQuotedSameLine(text string, start int, quote byte) int {
	i := start
	for i < len(text) {
		c := text[i]
		if c == '\r' || c == '\n' {
			return -1
		}
		if c == '\\' {
			if i+1 >= len(text) || text[i+1] == '\r' || text[i+1] == '\n' {
				return -1
			}
			i += 2
			continue
		}
		if c == quote {
			return i
		}
		i++
	}
	return -1
}

func isKVStop(b byte) bool {
	switch b {
	case ' ', '\t', '\r', '\n', '\f', '\v', '"', '\'', ',', ';', '&', '}', '<', '>':
		return true
	}
	return false
}

// ── Rule 16: xml-password ───────────────────────────────────────────────────────────────────────

var xmlLiterals = []string{"password", "passwd", "pwd", "passphrase", "secret", "key", "token"}
var xmlTagNameRe = regexp.MustCompile(`(?i)^[a-z0-9_.:-]*(?:password|passwd|pwd|passphrase|secret|api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|token)$`)

func scanXMLPasswords(text, lower, maskStr string, counter *Counter, ranges []spanRange) []spanRange {
	n := len(text)
	for i := 0; i < n; i++ {
		if text[i] != '<' || i+1 >= n || text[i+1] == '/' || text[i+1] == '!' || text[i+1] == '?' {
			continue
		}
		// Read tag name.
		nameStart := i + 1
		j := nameStart
		for j < n && isXMLNameChar(text[j]) {
			j++
		}
		if j == nameStart {
			continue
		}
		tagName := lower[nameStart:j]
		if !xmlTagNameRe.MatchString(tagName) {
			continue
		}
		// Optional attributes up to '>' (max 512 bytes, no '<' or '>').
		attrEnd := j
		if attrEnd < n && isASCIIWS(text[attrEnd]) {
			limit := attrEnd + 513
			if limit > n {
				limit = n
			}
			foundGT := false
			for attrEnd < limit {
				c := text[attrEnd]
				if c == '<' {
					break
				}
				if c == '>' {
					foundGT = true
					break
				}
				attrEnd++
			}
			if !foundGT {
				continue
			}
		} else if attrEnd >= n || text[attrEnd] != '>' {
			continue
		}
		// Self-closing tag `<secret .../>` has no value.
		if attrEnd > nameStart && text[attrEnd-1] == '/' {
			continue
		}
		bodyStart := attrEnd + 1
		// Skip leading whitespace inside element.
		for bodyStart < n && isASCIIWS(text[bodyStart]) {
			bodyStart++
		}
		if bodyStart >= n || text[bodyStart] == '<' || strings.HasPrefix(text[bodyStart:], maskStr) {
			continue
		}
		// Scan up to '<' (end of text body).
		lt := strings.IndexByte(text[bodyStart:], '<')
		if lt < 0 {
			continue
		}
		closeStart := bodyStart + lt
		// Check closing tag `</tagName>` (case-insensitive).
		if closeStart+2+len(tagName) >= n || text[closeStart+1] != '/' {
			continue
		}
		if lower[closeStart+2:closeStart+2+len(tagName)] != tagName || text[closeStart+2+len(tagName)] != '>' {
			continue
		}
		// Trim trailing whitespace before `</tagName>`.
		bodyEnd := closeStart
		for bodyEnd > bodyStart && isASCIIWS(text[bodyEnd-1]) {
			bodyEnd--
		}
		if bodyEnd-bodyStart < 3 {
			continue
		}
		ranges = append(ranges, spanRange{start: bodyStart, end: bodyEnd})
		if counter != nil {
			counter.Hit("xml-password")
		}
		i = closeStart + 2 + len(tagName)
	}
	return ranges
}

func isXMLNameChar(b byte) bool {
	return isAlnumASCII(b) || b == '_' || b == '.' || b == ':' || b == '-'
}

func isASCIIWS(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

// ── Rule 17: cli-password ───────────────────────────────────────────────────────────────────────

var cliLiterals = []string{"redis-cli", "mysql", "sshpass", "--password"}

var cliPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)redis-cli(?:\s+[^\s;&|]+){0,20}?\s+-a\s+([^\s"';&|]{3,})`),
	regexp.MustCompile(`(?i)mysql(?:admin|dump|sh)?(?:\s+[^\s;&|]+){0,20}?\s+(?-i:-p)([^\s"';&|]{3,})`),
	regexp.MustCompile(`(?i)sshpass\s+(?-i:-p)\s*([^\s"';&|]{3,})`),
	regexp.MustCompile(`(?i)--password\s+([^\s"';&|]{3,})`),
}

func scanCLIPasswords(text, _ string, maskStr string, counter *Counter, ranges []spanRange) []spanRange {
	type span struct{ s, e int }
	seen := make(map[span]struct{})
	for _, re := range cliPatterns {
		// Search repeatedly advancing by 1 after each match start so overlapping CLI flags
		// (e.g. `mysql --password first -psecond`) are all caught.
		offset := 0
		for offset < len(text) {
			loc := re.FindStringSubmatchIndex(text[offset:])
			if loc == nil {
				break
			}
			fullStart := offset + loc[0]
			gStart := offset + loc[2]
			gEnd := offset + loc[3]
			offset = fullStart + 1
			if fullStart > 0 && isTokenChar(text[fullStart-1]) {
				continue
			}
			if gStart < 0 || gEnd <= gStart || strings.HasPrefix(text[gStart:], maskStr) {
				continue
			}
			sp := span{gStart, gEnd}
			if _, dup := seen[sp]; dup {
				continue
			}
			seen[sp] = struct{}{}
			ranges = append(ranges, spanRange{start: gStart, end: gEnd})
			if counter != nil {
				counter.Hit("cli-password")
			}
		}
	}
	return ranges
}

// ── Stage 5: EntropyDetector (matching EntropyDetector.java) ────────────────────────────────────

const (
	// MinEntropyRun is the minimum base64-alphabet token length checked for randomness.
	MinEntropyRun = 32
	// MinEntropyBits is the minimum Shannon entropy (bits/char) for an undeclared token.
	MinEntropyBits = 4.3
)

var handlePrefixes = []string{"lc1.", "rgc.", "rsc.", "k8c.", "gc1.", "ac1."}

// ApplyEntropy scans text for runs of >= 32 base64-alphabet chars with mixed case,
// digits, non-hex, and Shannon entropy >= 4.3 bits/char, skipping gateway opaque handles.
func ApplyEntropy(text, maskStr string, counter *Counter) string {
	n := len(text)
	var out strings.Builder
	copied := 0
	i := 0
	for i < n {
		if !inEntropyAlphabet(text[i]) {
			i++
			continue
		}
		start := i
		if end := gatewayHandleEnd(text, start); end > 0 {
			i = end
			continue
		}
		for i < n && inEntropyAlphabet(text[i]) {
			i++
		}
		if i-start >= MinEntropyRun && isRandomLooking(text[start:i]) {
			if out.Len() == 0 {
				out.Grow(n)
			}
			out.WriteString(text[copied:start])
			out.WriteString(maskStr)
			copied = i
			if counter != nil {
				counter.Hit("entropy")
			}
		}
	}
	if copied == 0 {
		return text
	}
	out.WriteString(text[copied:])
	return out.String()
}

func gatewayHandleEnd(text string, start int) int {
	if start < 4 || !strings.HasPrefix(text[start:], "eyJ") || !hasHandlePrefix(text, start-4) {
		return -1
	}
	end := base64URLRun(text, start)
	if end+1 < len(text) && text[end] == '.' && isBase64URLChar(text[end+1]) {
		end = base64URLRun(text, end+1)
	}
	if end < len(text) {
		next := text[end]
		if next == '+' || next == '/' || next == '=' {
			return -1
		}
	}
	return end
}

func hasHandlePrefix(text string, at int) bool {
	if at > 0 {
		before := text[at-1]
		if isBase64URLChar(before) || before == '.' || before == '+' || before == '/' {
			return false
		}
	}
	for _, p := range handlePrefixes {
		if strings.HasPrefix(text[at:], p) {
			return true
		}
	}
	return false
}

func base64URLRun(text string, from int) int {
	i := from
	for i < len(text) && isBase64URLChar(text[i]) {
		i++
	}
	return i
}

func isBase64URLChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
}

func inEntropyAlphabet(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
		c == '+' || c == '/' || c == '_' || c == '='
}

func isRandomLooking(run string) bool {
	var upper, lower, digit bool
	hexOnly := true
	for i := 0; i < len(run); i++ {
		c := run[i]
		upper = upper || (c >= 'A' && c <= 'Z')
		lower = lower || (c >= 'a' && c <= 'z')
		digit = digit || (c >= '0' && c <= '9')
		hexOnly = hexOnly && ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))
	}
	if !upper || !lower || !digit || hexOnly {
		return false
	}
	var counts [128]int
	for i := 0; i < len(run); i++ {
		counts[run[i]]++
	}
	n := float64(len(run))
	entropy := 0.0
	for _, cnt := range counts {
		if cnt > 0 {
			p := float64(cnt) / n
			entropy -= p * math.Log2(p)
		}
	}
	return entropy >= MinEntropyBits
}

// ── Stage 6: PiiRules (matching PiiRules.java) ──────────────────────────────────────────────────

var (
	emailRe = regexp.MustCompile(`[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}`)
	phoneRe = regexp.MustCompile(`\+\d[\d\s().-]{6,18}\d`)
	ibanRe  = regexp.MustCompile(`[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?`)
)

// ApplyPII masks enabled PII categories (email, phone, IBAN, card) in text.
func ApplyPII(text string, kinds map[Pii]bool, maskStr string, counter *Counter) string {
	if len(kinds) == 0 || len(text) == 0 {
		return text
	}
	out := text
	if kinds[PiiEmail] && strings.IndexByte(out, '@') >= 0 {
		out = replaceRegexBounded(out, emailRe, "pii-email", maskStr, counter,
			func(b byte) bool { return isAlnumASCII(b) || b == '.' || b == '_' || b == '%' || b == '+' || b == '-' },
			func(b byte) bool { return isAlnumASCII(b) || b == '-' },
			nil)
	}
	if kinds[PiiPhone] && strings.IndexByte(out, '+') >= 0 {
		out = replaceRegexBounded(out, phoneRe, "pii-phone", maskStr, counter,
			func(b byte) bool { return isWordASCII(b) || b == '+' },
			isWordASCII,
			isPhoneDigits)
	}
	// IBANs before cards so IBAN digit groups aren't misread as cards.
	if kinds[PiiIBAN] {
		out = replaceRegexBounded(out, ibanRe, "pii-iban", maskStr, counter,
			isUpperAlnum, isUpperAlnum, isValidIBAN)
	}
	if kinds[PiiCard] {
		out = maskCards(out, maskStr, counter)
	}
	return out
}

func replaceRegexBounded(
	text string,
	re *regexp.Regexp,
	rule, maskStr string,
	counter *Counter,
	forbidBefore, forbidAfter func(byte) bool,
	check func(string) bool,
) string {
	matches := re.FindAllStringIndex(text, -1)
	if len(matches) == 0 {
		return text
	}
	var out strings.Builder
	copied := 0
	for _, m := range matches {
		s, e := m[0], m[1]
		if s < copied {
			continue
		}
		if forbidBefore != nil && s > 0 && forbidBefore(text[s-1]) {
			continue
		}
		if forbidAfter != nil && e < len(text) && forbidAfter(text[e]) {
			continue
		}
		if check != nil && !check(text[s:e]) {
			continue
		}
		if out.Len() == 0 {
			out.Grow(len(text))
		}
		out.WriteString(text[copied:s])
		out.WriteString(maskStr)
		copied = e
		if counter != nil {
			counter.Hit(rule)
		}
	}
	if copied == 0 {
		return text
	}
	out.WriteString(text[copied:])
	return out.String()
}

func isPhoneDigits(s string) bool {
	digits := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			digits++
		}
	}
	return digits >= 8 && digits <= 15
}

// IsValidIBAN validates ISO 7064 mod-97 IBAN checksum and length (15..34).
func IsValidIBAN(match string) bool {
	return isValidIBAN(match)
}

func isValidIBAN(match string) bool {
	compact := strings.ReplaceAll(match, " ", "")
	if len(compact) < 15 || len(compact) > 34 {
		return false
	}
	rearranged := compact[4:] + compact[:4]
	rem := 0
	for i := 0; i < len(rearranged); i++ {
		c := rearranged[i]
		var v int
		if c >= '0' && c <= '9' {
			v = int(c - '0')
		} else if c >= 'A' && c <= 'Z' {
			v = int(c-'A') + 10
		} else {
			return false
		}
		if v > 9 {
			rem = (rem*100 + v) % 97
		} else {
			rem = (rem*10 + v) % 97
		}
	}
	return rem == 1
}

// IsValidLuhn validates a 13..19 digit sequence against the Luhn algorithm.
func IsValidLuhn(match string) bool {
	return luhnCheck(match)
}

func luhnCheck(match string) bool {
	sum := 0
	twice := false
	digits := 0
	for i := len(match) - 1; i >= 0; i-- {
		c := match[i]
		if c < '0' || c > '9' {
			continue
		}
		d := int(c - '0')
		if twice {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		twice = !twice
		digits++
	}
	return digits >= 13 && digits <= 19 && sum%10 == 0
}

type digitGroup struct {
	start int
	end   int
}

func maskCards(text, maskStr string, counter *Counter) string {
	// Find runs of >= 13 digits with single spaces or dashes between them.
	type run struct{ start, end int }
	var runs []run
	start := -1
	digits := 0
	end := 0
	for i := 0; i <= len(text); i++ {
		var c byte
		if i < len(text) {
			c = text[i]
		}
		if c >= '0' && c <= '9' {
			if start < 0 {
				start = i
				digits = 0
			}
			digits++
			end = i + 1
		} else if start >= 0 && (c == ' ' || c == '-') && i > 0 && isDigit(text[i-1]) {
			continue
		} else if start >= 0 {
			if digits >= 13 {
				runs = append(runs, run{start, end})
			}
			start = -1
		}
	}
	if len(runs) == 0 {
		return text
	}

	var out strings.Builder
	copied := 0
	var groups []digitGroup
	for _, r := range runs {
		groups = splitDigitGroups(text, r.start, r.end, groups[:0])
		for s := 0; s < len(groups); s++ {
			e := findCardEnd(text, groups, s)
			if e < 0 {
				continue
			}
			if out.Len() == 0 {
				out.Grow(len(text))
			}
			out.WriteString(text[copied:groups[s].start])
			out.WriteString(maskStr)
			copied = groups[e].end
			if counter != nil {
				counter.Hit("pii-card")
			}
			s = e
		}
	}
	if copied == 0 {
		return text
	}
	out.WriteString(text[copied:])
	return out.String()
}

func splitDigitGroups(text string, from, to int, dst []digitGroup) []digitGroup {
	start := -1
	for i := from; i <= to; i++ {
		d := i < to && isDigit(text[i])
		if d && start < 0 {
			start = i
		} else if !d && start >= 0 {
			dst = append(dst, digitGroup{start, i})
			start = -1
		}
	}
	return dst
}

func findCardEnd(text string, groups []digitGroup, s int) int {
	start := groups[s].start
	first := text[start]
	if first < '2' || first > '6' || (groups[s].end-groups[s].start) < 2 {
		return -1
	}
	if s == 0 {
		if isFractionOrRange(text, start) {
			return -1
		}
	} else if text[start-1] != ' ' {
		return -1
	}
	last := -1
	digits := 0
	for e := s; e < len(groups); e++ {
		digits += groups[e].end - groups[e].start
		if digits > 19 {
			break
		}
		last = e
	}
	for e := last; e >= s; e-- {
		cnt := 0
		for g := s; g <= e; g++ {
			cnt += groups[g].end - groups[g].start
		}
		if cnt < 13 {
			break
		}
		whole := s == 0 && e == len(groups)-1
		if (whole || isCardShaped(text, groups, s, e)) && luhnCheck(text[start:groups[e].end]) {
			return e
		}
	}
	return -1
}

func isFractionOrRange(text string, start int) bool {
	if start < 2 {
		return false
	}
	before := text[start-1]
	return (before == '.' || before == '-') && isDigit(text[start-2])
}

func isCardShaped(text string, groups []digitGroup, s, e int) bool {
	if s == e {
		return true
	}
	sep := text[groups[s].end]
	fours := true
	for g := s; g < e; g++ {
		if text[groups[g].end] != sep {
			return false
		}
		fours = fours && (groups[g].end-groups[g].start == 4)
	}
	if fours && (groups[e].end-groups[e].start <= 4) {
		return true
	}
	return e == s+2 &&
		(groups[s].end-groups[s].start == 4) &&
		(groups[s+1].end-groups[s+1].start == 6) &&
		((groups[e].end-groups[e].start == 5) || (groups[e].end-groups[e].start == 4))
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

func asciiLower(s string) string {
	var b []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			if b == nil {
				b = []byte(s)
			}
			b[i] = c + 32
		}
	}
	if b == nil {
		return s
	}
	return string(b)
}

func containsAny(lower string, lits []string) bool {
	for _, lit := range lits {
		if strings.Contains(lower, lit) {
			return true
		}
	}
	return false
}

// sortStringsCopy returns a sorted copy of keys for deterministic traversal.
func sortStringsCopy(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
