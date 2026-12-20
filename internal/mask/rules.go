package mask

import (
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// ── All 21 SecretRules (SecretRules.java plus Go-only rules) ────────────────────────────────────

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

// RuleIDs lists all 21 secret rule identifiers in canonical order.
var RuleIDs = []string{
	"pem-private-key", "aws-access-key-id", "aws-secret-key", "jwt", "gateway-token",
	"github", "gitlab", "key-shaped-value", "slack", "google-api-key", "gcp-oauth",
	"vault-token", "stripe", "bearer-token", "basic-auth", "url-credentials", "kv-password",
	"xml-password", "cli-password", "sql-password", "env-assignment",
}

// ApplySecretRules runs all 21 secret rules over text and replaces every matched secret span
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
	// Rule 21: env-assignment
	if strings.IndexByte(text, '=') >= 0 && containsAny(lower, envLiterals) {
		ranges = scanEnvAssignments(text, maskStr, counter, ranges)
	}

	if len(ranges) == 0 {
		return text
	}
	// Counter hits were already recorded per rule above, so pass nil counter to replaceRanges.
	return replaceRanges(text, ranges, maskStr, nil, "")
}

// ── Rule 15: kv-password ────────────────────────────────────────────────────────────────────────

var kvLiterals = []string{"pass", "pwd", "_pw", "secret", "api_key", "apikey", "api-key", "token", "private"}
var kvKeyRe = regexp.MustCompile(`(?i)[a-z0-9_.-]{0,40}?(?:password|passwd|pwd|_pass|_pw|passphrase|secret[_-]?key[_-]?base|secret|client_secret|api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key)(\\?["']?\s*[=:]\s*)(\\?["']?)`)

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

// ── Rule 21: env-assignment ─────────────────────────────────────────────────────────────────────

// envLiterals prefilter the words IsSensitiveKey and isPWName look for at the end of a name.
var envLiterals = []string{"pass", "pw", "secret", "token", "key", "string", "authorization", "cookie", "credential"}

// envKeywords may precede the first assignment of a command: shell, Dockerfile, Windows.
var envKeywords = []string{"export ", "env ", "ENV ", "ARG ", "set "}

// envFlag is a flag that passes variables to a command. list: its value may hold several
// assignments separated by ",", as gcloud's --set-env-vars=A=1,B=2 and helm's --set a=1,b=2 do.
// prefix, when set: the list stands in "{…}" after prefix and "=", which must follow the flag,
// quoted or not, as in aws lambda's --environment "Variables={A=1, B=2}"; blanks may stand
// around that "=", before the "{", around each assignment and around its "=". ref: see envRef.
type envFlag struct {
	flag   string
	list   bool
	prefix string
	ref    envRef
}

// envRef reports a value that tells a command where to read a secret rather than holding it,
// as vault's "@file" and "-" (its input) or Azure's "keyvaultref:…"; nil when none.
type envRef func(value string) bool

func vaultRef(v string) bool    { return v == "-" || strings.HasPrefix(v, "@") }
func keyVaultRef(v string) bool { return strings.HasPrefix(v, "keyvaultref:") }

// envFlags pass variables to a command: docker run -e and --env, docker build --build-arg,
// kubectl create secret --from-literal, gcloud --set-env-vars and --update-env-vars, az
// --settings and --secrets, helm --set and --set-string (railway's --set too), terraform -var,
// aws lambda --environment.
var envFlags = []envFlag{
	{flag: "-e "}, {flag: "--env "}, {flag: "--env="}, {flag: "--build-arg "}, {flag: "--build-arg="},
	{flag: "--from-literal "}, {flag: "--from-literal="},
	{flag: "--set-env-vars ", list: true}, {flag: "--set-env-vars=", list: true},
	{flag: "--update-env-vars ", list: true}, {flag: "--update-env-vars=", list: true},
	{flag: "--settings "}, {flag: "--settings="},
	{flag: "--secrets ", ref: keyVaultRef}, {flag: "--secrets=", ref: keyVaultRef},
	{flag: "--set ", list: true}, {flag: "--set=", list: true},
	{flag: "--set-string ", list: true}, {flag: "--set-string=", list: true},
	{flag: "-var "}, {flag: "-var="},
	{flag: "--environment ", list: true, prefix: "Variables"}, {flag: "--environment=", list: true, prefix: "Variables"},
}

// envCommand is a command that sets the variables its arguments assign, with other arguments
// such as a resource, an app or a flag among them. ref: see envRef.
type envCommand struct {
	cmd string
	ref envRef
}

// envCommands: kubectl set env deploy/web TOKEN=x, heroku config:set TOKEN=x, fly secrets set
// TOKEN=x, systemctl set-environment TOKEN=x, railway variables set TOKEN=x, vault kv put
// secret/app TOKEN=x and kv patch.
var envCommands = []envCommand{
	{cmd: "set env "}, {cmd: "config:set "}, {cmd: "secrets set "}, {cmd: "set-environment "}, {cmd: "variables set "},
	{cmd: "kv put ", ref: vaultRef}, {cmd: "kv patch ", ref: vaultRef},
}

// envPrefix names an environment variable in PowerShell: $env:API_TOKEN = "x".
const envPrefix = "$env:"

// scanEnvAssignments masks the value a shell, .env file, Dockerfile, systemd unit or command
// line assigns to a secret-named variable: "ADMIN_PW=hunter22", "export API_TOKEN='a b'",
// "docker run -e DB_PASSWORD=x", "app.secret_key = x". The name decides, as a JSON key does,
// so "LOG_LEVEL=debug" stays. Only the start of a line or a command, a flag that passes
// variables, the arguments of a command that sets them and an entry of a one-line JSON list
// count, so "a == b" and an "=" inside a URL are not assignments.
func scanEnvAssignments(text, maskStr string, counter *Counter, ranges []spanRange) []spanRange {
	cover := newSpanCover(ranges)
	var spare []bracket // slots callsCloseLater grew for a line, which later lines reuse
	for start := 0; start < len(text); {
		end := strings.IndexAny(text[start:], "\n\x00")
		if end < 0 {
			end = len(text)
		} else {
			end += start
		}
		line := text[start:end]
		for i := 0; i < len(line); {
			next := i + 1
			if j, ctx, ok := envStart(line, i); ok {
				var found []envValue
				if found, j = envWords(line, j, ctx, counter); j > i {
					next = j
				}
				callsCloseLater(line, found, &spare, counter)
				// The values this rule finds never overlap one another: each comes from a later
				// word. A value another rule masks only in part is masked whole; replaceRanges
				// merges the two. A quote left open runs to the end of the line, a guess about
				// where the value ends that the other rule may know better. Code that names a
				// secret without holding it stays, unless another rule masks part of it: that
				// rule judged it a secret, and the rest of it goes too.
				for _, v := range found {
					r := spanRange{start: start + v.start, end: start + v.end}
					if cover.contains(r.start, r.end, counter) || v.open && cover.overlaps(r.start, r.end, counter) ||
						v.expr && !cover.overlaps(r.start, r.end, counter) || strings.HasPrefix(text[r.start:], maskStr) {
						continue
					}
					ranges = append(ranges, r)
					if counter != nil {
						counter.Hit("env-assignment")
					}
				}
			}
			i = next
		}
		start = end + 1
	}
	return ranges
}

// envContext tells envWords about the words that follow a start.
type envContext struct {
	// args: the arguments of a command of envCommands follow; each word up to the end of the
	// command may be an assignment.
	args bool
	// list: a flag's value may hold further assignments after a ",".
	list bool
	// indented: the words start their line after blanks alone, as code goes on with a
	// statement: keyword arguments, an operand of a comparison.
	indented bool
	// braces: the list ends at "}"; quote: the quote the flag's value opened before it.
	braces bool
	quote  byte
	ref    envRef
}

// envStart reports whether an assignment may begin at line[i] and returns where its first
// word starts: after blanks, a YAML list dash and a keyword at the start of a line or after
// "; ", "&& " or "| "; after a flag; at "$env:"; at a quoted entry of a one-line JSON list.
func envStart(line string, i int) (int, envContext, bool) {
	if i == 0 || strings.HasSuffix(line[:i], "; ") || strings.HasSuffix(line[:i], "&& ") || strings.HasSuffix(line[:i], "| ") {
		j := skipBlanks(line, i)
		indented := i == 0 && j > 0
		if strings.HasPrefix(line[j:], "- ") {
			j, indented = skipBlanks(line, j+2), false
		}
		if k, ref, ok := envCommandEnd(line, j); ok {
			return k, envContext{args: true, ref: ref}, true
		}
		for _, kw := range envKeywords {
			if hasPrefixFold(line[j:], kw) {
				j, indented = skipBlanks(line, j+len(kw)), false
				break
			}
		}
		if strings.HasPrefix(line[j:], "Environment=") {
			j, indented = j+len("Environment="), false
		}
		return j, envContext{indented: indented}, true
	}
	if line[i-1] == ' ' || line[i-1] == '\t' {
		for _, f := range envFlags {
			if !strings.HasPrefix(line[i:], f.flag) {
				continue
			}
			k := skipBlanks(line, i+len(f.flag))
			if f.prefix == "" {
				return k, envContext{list: f.list, ref: f.ref}, true
			}
			var quote byte
			if k < len(line) && (line[k] == '"' || line[k] == '\'') {
				quote = line[k]
				k++
			}
			if k, ok := bracesAfter(line, k, f.prefix); ok {
				return skipBlanks(line, k), envContext{list: f.list, braces: true, quote: quote, ref: f.ref}, true
			}
		}
		if k, ref, ok := envCommandEnd(line, i); ok {
			return k, envContext{args: true, ref: ref}, true
		}
		if hasPrefixFold(line[i:], envPrefix) {
			return i, envContext{}, true
		}
	}
	if line[i] == '"' || line[i] == '\'' {
		prev := strings.TrimRight(line[:i], " ")
		if strings.HasSuffix(prev, "[") || strings.HasSuffix(prev, ",") {
			return i, envContext{}, true
		}
	}
	return 0, envContext{}, false
}

// bracesAfter returns where a list in braces starts when line[k:] holds name, "=" and "{", as in
// aws lambda's "Variables={…}": its shorthand allows blanks around the "=".
func bracesAfter(line string, k int, name string) (int, bool) {
	if !strings.HasPrefix(line[k:], name) {
		return 0, false
	}
	k = skipBlanks(line, k+len(name))
	if k == len(line) || line[k] != '=' {
		return 0, false
	}
	k = skipBlanks(line, k+1)
	if k == len(line) || line[k] != '{' {
		return 0, false
	}
	return k + 1, true
}

// envCommandEnd returns where the arguments of a command of envCommands that starts at line[i]
// begin.
func envCommandEnd(line string, i int) (int, envRef, bool) {
	for _, c := range envCommands {
		if strings.HasPrefix(line[i:], c.cmd) {
			return skipBlanks(line, i+len(c.cmd)), c.ref, true
		}
	}
	return 0, nil, false
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// envWords parses the assignments that start at line[j], several when written without
// blanks around "=" ("A=1 TOKEN=x cmd", systemd's list, a flag's list "A=1,TOKEN=x"), and
// returns the secret values among them and where the last word it read ends (j when there is
// none). With ctx.args, a word that assigns nothing, such as a resource, an app or a flag, is
// passed over up to the end of the command. counter counts the work of telling code from values.
func envWords(line string, j int, ctx envContext, counter *Counter) ([]envValue, int) {
	var found []envValue
	end := j
	w := wordContext{list: ctx.list, indented: ctx.indented, braces: ctx.braces, quote: ctx.quote, ref: ctx.ref, counter: counter}
	for {
		if ctx.args {
			for _, f := range envFlags {
				if f.flag[len(f.flag)-1] == '=' && strings.HasPrefix(line[j:], f.flag) {
					j += len(f.flag)
					break
				}
			}
		}
		a, ok := envWord(line, j, w)
		if !ok {
			if !ctx.args {
				return found, end
			}
			k := j
			for k < len(line) && line[k] != ' ' && line[k] != '\t' {
				if line[k] == ';' || line[k] == '&' || line[k] == '|' {
					return found, end // the command ends here
				}
				k++
			}
			next := skipBlanks(line, k)
			if next == k {
				return found, k // the end of the line
			}
			end, j = k, next
			continue
		}
		if a.secret {
			found = append(found, envValue{start: a.start, end: a.end, open: a.open, expr: a.expr, call: a.call, rest: a.rest})
		}
		w.quote = a.quote
		end = a.next
		next := skipBlanks(line, a.next)
		if a.code || next == a.next && !a.more {
			return found, end
		}
		j = next
	}
}

// envValue is a secret value an assignment holds. open: its quote does not close on the line;
// expr: it is code that names a secret without holding it. call and rest: see envAssignment.
type envValue struct {
	start, end int
	open, expr bool
	call, rest int
}

// wordContext tells envWord where a word stands.
type wordContext struct {
	list     bool     // a "," before another NAME= ends a value
	indented bool     // the line starts with blanks alone before its first word
	braces   bool     // the list stands in "{…}": a "}" ends a value
	quote    byte     // the quote an earlier assignment of the list, or the flag, opened
	ref      envRef   // values that name where a secret is
	counter  *Counter // counts the work of telling code from values
}

type envAssignment struct {
	start, end, next int // the value, and where the word ends
	// code: blanks around "="; more: another assignment may follow right after the value, past
	// "&" or a list's ","; open: its quote does not close on the line; expr: the value is code
	// that names a secret without holding it.
	secret, code, more, open, expr bool
	quote                          byte // the quote a list goes on inside: "A=1,TOKEN=x"
	// A value that left a call open at a "," is code if the call closes further on the line
	// (callsCloseLater): call is the offset of the bracket that must close, rest where the line
	// goes on after the value. rest is 0 for other values.
	call, rest int
}

// envWord parses one NAME=VALUE word at line[j]. A quote may open before the name, as in
// systemd's "VAR=a b" or a JSON list, or before the value; the value then ends at the
// matching quote, or in a list at a "," before another NAME=.
func envWord(line string, j int, w wordContext) (envAssignment, bool) {
	var a envAssignment
	quote, ps := w.quote, false
	if quote == 0 && j < len(line) && (line[j] == '"' || line[j] == '\'') {
		quote = line[j]
		j++
	} else if quote == 0 && hasPrefixFold(line[j:], envPrefix) {
		j += len(envPrefix)
		ps = true
	}
	nameStart := j
	for j < len(line) && (isWordASCII(line[j]) || line[j] == '.' || line[j] == '-') {
		j++
	}
	name := line[nameStart:j]
	eq := skipBlanks(line, j)
	// A quoted NAME=VALUE entry has no blanks around its "=", except in aws lambda's braces,
	// whose shorthand allows them.
	if name == "" || !isAlpha(name[0]) && name[0] != '_' || len(name) > 128 || eq >= len(line) || line[eq] != '=' || quote != 0 && eq != j && !w.braces {
		return a, false
	}
	named := IsSensitiveKey(name) || isPWName(name)
	// Keyword arguments stand on indented lines, as PEP 8 lays them out, and PEP 8 writes their
	// names as lower-case identifiers. A name with an upper-case letter names a variable there,
	// as SECRET_KEY or Api_Token do in an .env file inside a YAML block or the body of a shell if
	// or function, and apiToken in a properties file; so does a name that is no Python
	// identifier, with a "." or a "-" in it, as the keys of a properties file inside a YAML block
	// have: app.api-token=…. The CamelCase keyword arguments some libraries take, as boto3's
	// SecretString=json.dumps(secret), are masked too: no shape of their values, a dotted call
	// or a subscript with a quoted key, tells them from passwords such as Summer['love'].
	kwarg := w.indented && lowerName(name)
	// Where only an assignment can stand (an .env file, a shell, a Compose list, a flag's
	// value, a quoted "NAME=VALUE" entry), a secret-named variable's value starts right after
	// its "=", whatever character comes next: generated keys start with "=", ">" or "&" too.
	// Elsewhere "==" and "=>" compare and map in code: with blanks around them and in a
	// keyword argument they assign nothing. On an indented line, after a name code may have and
	// no environment variable has (operandName), "==" or "===" and an operand that ends where code
	// goes on compare too, as in "self.token==expected)" and "apiToken===expected;": the keys of a
	// properties file that do hold values that go on with other characters.
	envLike := named && (eq == j || w.braces) && (!kwarg || quote != 0)
	if eq+1 < len(line) && (line[eq+1] == '=' || line[eq+1] == '>') &&
		(!envLike || w.indented && quote == 0 && operandName(name) && comparesAt(line, eq, w.counter)) {
		return a, false
	}
	start := eq + 1
	if quote == 0 || w.braces {
		start = skipBlanks(line, start)
	}
	a.code = !w.braces && (eq != j || start != eq+1)
	// A value in quotes of its own inside aws lambda's braces ends at innerEnd, and inner is the
	// width of each of its quotes; 0 for any other value.
	var innerEnd, inner int
	if w.braces {
		innerEnd, inner = innerQuoteAt(line, start, quote, w.counter)
	}
	if inner > 0 {
		start += inner
	} else if quote == 0 && start < len(line) && (line[start] == '"' || line[start] == '\'') {
		quote = line[start]
		start++
	}
	a.start = start
	if inner > 0 {
		// aws lambda's shorthand reads a quoted value whole, with its "," and "}", in whatever
		// quotes the flag's value stands: "Variables={A='x, B=1'}" assigns A one value.
		a.end = innerEnd
		a.next = a.end + inner
		if k := skipBlanks(line, a.next); k < len(line) && line[k] == ',' {
			a.more, a.next = true, k+1
		}
		a.quote = quote // the list goes on inside the flag's quote
	} else if quote != 0 {
		var split bool
		if a.end, split = envQuoteEnd(line, start, quote, w.list, w.braces); split {
			a.more, a.next, a.quote = true, a.end+1, quote
		} else {
			a.next = min(a.end+1, len(line))
			a.open = a.end == len(line) || line[a.end] != quote && line[a.end] != '}'
			if w.list && a.next < len(line) && line[a.next] == ',' {
				a.more = true
				a.next++
			}
		}
		// The AWS CLI strips the blanks around a value in aws lambda's braces: those before a ","
		// or the "}" are no part of it.
		for w.braces && a.end > start && (line[a.end-1] == ' ' || line[a.end-1] == '\t') {
			a.end--
		}
	} else {
		a.end = start
		// A leading "&" belongs to such a value ("SECRET_KEY=&&k3y"), not to a separator.
		for a.end < len(line) && line[a.end] == '&' && envLike && !a.code {
			a.end++
		}
		for a.end < len(line) && !envValueStop(line, a.end, w.list, w.braces) {
			// helm reads "\," in a list as a comma of the value, and the shell "\ " as a
			// blank: a secret's value goes on past them. A value under another name still ends
			// at the ",", so that the assignments after it are read.
			if line[a.end] == '\\' && w.list && named && a.end+1 < len(line) && line[a.end+1] != '\r' {
				a.end++
			}
			a.end++
		}
		a.next = a.end
		if a.end < len(line) && (line[a.end] == ',' || line[a.end] == '&' && envNameAt(line, a.end+1)) {
			a.more = true
			a.next = a.end + 1
		}
		// Code may pass the assignment as an argument of a call: a "," after it ends the
		// argument and stays, as kv-password leaves it. A ")" that may close the call only
		// counts for telling code from a value: a secret value may end in one.
		v := line[start:trimCallTail(line, start, a.end)]
		raw := a.end
		for a.end > start && line[a.end-1] == ',' {
			a.end--
		}
		switch {
		case ps:
			// PowerShell runs a bare word as a command and reads "(", "[", "$", "@", "&", "."
			// and "-" as the start of an expression or an operator: only a single word alone in
			// its statement may be a literal, unless it names a command as cmdlets do (Read-Host,
			// Get-Token). A statement ends at the end of the line, a comment, ";" or the "}"
			// that closes its block.
			rest := skipBlanks(line, a.next)
			alone := rest == len(line) || strings.IndexByte("\r#;}", line[rest]) >= 0
			a.expr = !alone || envExpression(v) || v != "" && strings.IndexByte("([@&.-", v[0]) >= 0 || psCommand(v)
		case a.code:
			a.expr = envExpression(v)
		default:
			// Only a keyword argument may be code; .env files, shell commands and Compose lists
			// start at the margin or after a keyword or "- ". A call's arguments may go on past
			// a blank or on the next line after "(" or "[". After a "," they may go on when they
			// hold a quote or an "=", as in "get_token(scope='x',", or when the call closes
			// further on the line with only Python's argument syntax before its bracket, as in
			// "get_token(a, b),": callsCloseLater decides that once for the whole line, and its
			// comment lists what stops it. A random string left open at a "," does neither. Only
			// a secret's value needs the answer.
			if kwarg && named {
				open := (raw == len(line) || strings.IndexByte(" \t\r", line[raw]) >= 0) &&
					(v != "" && (v[len(v)-1] == '(' || v[len(v)-1] == '[') || raw > a.end && strings.ContainsAny(v, `'"=`))
				a.expr = callShape(v, open, w.counter)
				if !a.expr && raw > a.end && raw < len(line) && (line[raw] == ' ' || line[raw] == '\t') && callShape(v, true, w.counter) {
					a.call, a.rest = start+openBracket(v), raw
				}
			}
		}
	}
	value := line[a.start:a.end]
	// key-shaped-value decides which *key names hold UUIDs and digests as secrets (account_key
	// in a warehouse is a surrogate key).
	idLike := strings.HasSuffix(normalizeKey(name), "key") && idValue.MatchString(value)
	a.secret = value != "" && !idLike && named && (w.ref == nil || !w.ref(value))
	return a, true
}

// envQuoteEnd returns the offset of the quote that closes a value opened before i, or the end
// of the line. In a list, split reports that the value ends earlier, at a "," before another
// NAME=, blanks allowed between them; with braces a "}" ends the value and the list.
func envQuoteEnd(line string, i int, quote byte, list, braces bool) (int, bool) {
	for i < len(line) && line[i] != quote && line[i] != '\r' && !(braces && line[i] == '}') {
		switch {
		case line[i] == '\\':
			i++
		case list && line[i] == ',' && envListNameAt(line, skipBlanks(line, i+1), braces):
			return i, true
		}
		i++
	}
	return min(i, len(line)), false
}

// innerQuoteAt reports whether a value in aws lambda's braces starts at line[i] with a quote of
// its own, as the AWS CLI reads one, and returns where the value ends and how many bytes each of
// its quotes takes, width, which is 0 for any other value. Such a quote is one other than outer,
// the quote the flag's value stands in, if any (the shell ends the flag's value at outer), or a
// backslash and outer, which the shell passes on as a quote, as in "Variables={A=\"x, B=1\"}".
// It must close before outer does, with only blanks between it and the end of the list or the
// flag's value, or a "," before another NAME=. Any other value, a password that starts with a
// quote among them, is read as before: up to the "}", outer or a "," before another NAME=. So is
// an empty pair of quotes, which holds nothing to read whole: a key that starts with the quote
// keeps the mask it had. The search for outer stops at the quote that closes the value, so no
// value's reads go past the next value's quote. counter counts a step for each byte read.
func innerQuoteAt(line string, i int, outer byte, counter *Counter) (end, width int) {
	closed := false
	switch {
	case outer != 0 && i+1 < len(line) && line[i] == '\\' && line[i+1] == outer:
		// The value ends at the next backslash and outer; outer alone ends the flag's value first.
		width = 2
		for end = i + width; end < len(line) && line[end] != outer && line[end] != '\r'; end++ {
			if line[end] == '\\' {
				if end+1 < len(line) && line[end+1] == outer {
					closed = true
					break
				}
				end++
			}
		}
		end = min(end, len(line))
		counter.addWork(end - i)
	case i < len(line) && (line[i] == '"' || line[i] == '\'') && line[i] != outer:
		width = 1
		end, _ = envQuoteEnd(line, i+1, line[i], false, false)
		counter.addWork(end - i)
		closed = end < len(line) && line[end] == line[i] && end > i+1
		if closed && outer != 0 {
			flagEnd, _ := envQuoteEnd(line[:end], i+1, outer, false, false)
			counter.addWork(flagEnd - i)
			closed = flagEnd == end
		}
	}
	if !closed || end == i+width {
		return 0, 0
	}
	k := skipBlanks(line, end+width)
	counter.addWork(k - end)
	if k == len(line) || line[k] == '}' || outer != 0 && line[k] == outer ||
		line[k] == ',' && envListNameAt(line, skipBlanks(line, k+1), true) {
		return end, width
	}
	return 0, 0
}

// envValueStop reports whether an unquoted value ends at line[i]: a blank, "; ", "&&", "&"
// before another NAME=, in a list a "," before another NAME=, with braces a "}".
func envValueStop(line string, i int, list, braces bool) bool {
	switch line[i] {
	case ' ', '\t', '\r':
		return true
	case ';':
		return i+1 == len(line) || line[i+1] == ' ' || line[i+1] == '\t'
	case '&':
		return i+1 < len(line) && (line[i+1] == '&' || envNameAt(line, i+1))
	case ',':
		return list && envListNameAt(line, i+1, braces)
	case '}':
		return braces
	}
	return false
}

// envNameAt reports whether a variable name followed by "=" starts at line[i].
func envNameAt(line string, i int) bool {
	j := i
	for j < len(line) && isWordASCII(line[j]) {
		j++
	}
	return j > i && j < len(line) && line[j] == '=' && (isAlpha(line[i]) || line[i] == '_')
}

// envListNameAt reports whether a name an assignment of a flag's list may have, followed by
// "=", starts at line[i]: helm names a value by its path, as env.API_TOKEN. With braces blanks
// may stand before the "=", as aws lambda's shorthand allows.
func envListNameAt(line string, i int, braces bool) bool {
	j := i
	for j < len(line) && (isWordASCII(line[j]) || line[j] == '.' || line[j] == '-') {
		j++
	}
	if braces {
		j = skipBlanks(line, j)
	}
	return j > i && j < len(line) && line[j] == '=' && (isAlpha(line[i]) || line[i] == '_')
}

// comparesAt reports whether the "=" at line[eq] starts "==" or "===" and an operand follows
// that ends where code goes on, as in "self.token==expected):": a name (dotted or not), a
// decimal number or a quoted string, then ")", "," or ";", or blanks before more of the line.
// A generated value that starts with "=" seldom stops so: it goes on with other characters, or
// ends the line, as a value written alone on its line does. counter counts a step for each byte
// read.
func comparesAt(line string, eq int, counter *Counter) bool {
	if eq+1 >= len(line) || line[eq+1] != '=' {
		return false
	}
	k := eq + 2
	if k < len(line) && line[k] == '=' {
		k++
	}
	operand := k
	switch {
	case k == len(line):
	case line[k] == '\'' || line[k] == '"':
		end := strings.IndexByte(line[k+1:], line[k])
		if end < 0 {
			counter.addWork(len(line) - eq)
			return false
		}
		k += end + 2
	case isAlpha(line[k]) || line[k] == '_':
		for k < len(line) && (isWordASCII(line[k]) || line[k] == '.') {
			k++
		}
	default:
		for k < len(line) && (line[k] >= '0' && line[k] <= '9' || line[k] == '.') {
			k++
		}
	}
	if k > operand && k < len(line) && (line[k] == ' ' || line[k] == '\t') {
		next := skipBlanks(line, k)
		counter.addWork(next - eq)
		return next < len(line) && line[next] != '\r' // "token==token or"
	}
	counter.addWork(k - eq)
	return k > operand && k < len(line) && strings.IndexByte("),;", line[k]) >= 0
}

// envExpression reports whether an unquoted value reads a variable, calls a function, indexes
// or selects, or is a literal such as null: such code names a secret without holding it.
// envWord asks it about values written as code, with blanks around "=" ("token = …"), and
// about the values of PowerShell's $env:NAME, with blanks or without. Any other value written
// without blanks around "=" is code only as a keyword argument, when callShape judges it a
// call or an index. Otherwise it is masked whatever it holds, except a value that tells where
// a secret is read from (envRef) and a UUID or hex digest under a *key name, which the
// key-shaped-value rule judges. Code is masked whole when another rule masks a part of it.
func envExpression(v string) bool {
	if v == "" || v[0] == '$' {
		return true // $NAME, ${…}, $(…)
	}
	if v[0] == '%' {
		return strings.IndexByte(v[1:], '%') > 0 // %NAME%
	}
	i := 0
	for i < len(v) && isWordASCII(v[i]) {
		i++
	}
	if i > 0 && i < len(v) && (isAlpha(v[0]) || v[0] == '_') && (v[i] == '(' || v[i] == '[' || v[i] == '.') {
		return true
	}
	switch strings.ToLower(v) {
	case "none", "null", "nil", "true", "false", "undefined":
		return true
	}
	return false
}

// maxCallName bounds the dotted name a call starts with: code names a function or a method in
// far fewer characters.
const maxCallName = 128

// callShape reports whether an unquoted value written without blanks around "=" calls or
// indexes a name, plain or dotted, as a keyword argument does: get_token(),
// request.cookies.get('s'), headers['Authorization'], vault.read('kv/app')['data']. Between
// the brackets and outside quotes only names, numbers, ".", ",", "=" and "-" may stand;
// brackets pair, quotes close, and after a bracket closes only another call, an index or, when
// the name called reads as code, an attribute may follow. Generated secrets hold other symbols
// or leave a bracket unpaired, so "Pa(ss" and "rwk2(h8$x)" stay values, as does a bare name or
// attribute ("s.abc"): environment files hold such words. open: the arguments may go on past
// a blank or on the next line, as after "load_credentials(" or "get_token(scope='x',"; such a
// call is left unclosed, and its name must then read as code. counter counts the work: one
// step for each byte of v, and codeName's.
func callShape(v string, open bool, counter *Counter) bool {
	counter.addWork(len(v))
	i := 0
	for {
		start := i
		for i < len(v) && isWordASCII(v[i]) {
			i++
		}
		if i == start || !isAlpha(v[start]) && v[start] != '_' || i >= len(v) || i > maxCallName {
			return false
		}
		if v[i] != '.' {
			break
		}
		i++
	}
	if v[i] != '(' && v[i] != '[' {
		return false
	}
	// Judged once: a value may hold an attribute after every call ("f().b.b.b…").
	code := codeName(v[:i], counter)
	var squares uint64 // a bit for each open bracket, set for "["
	depth := 0
	for ; i < len(v); i++ {
		switch c := v[i]; {
		case c == '(' || c == '[':
			if depth == 64 {
				return false
			}
			squares <<= 1
			if c == '[' {
				squares |= 1
			}
			depth++
		case c == ')' || c == ']':
			if depth == 0 || (squares&1 == 1) != (c == ']') {
				return false
			}
			squares >>= 1
			depth--
		case depth == 0:
			// After a call or an index: an attribute, then another call, index or attribute,
			// when the name called reads as code ("YU[P4].m" is a generated string).
			k := i + 1
			for k < len(v) && isWordASCII(v[k]) {
				k++
			}
			if c != '.' || k == i+1 || !isAlpha(v[i+1]) && v[i+1] != '_' || !code {
				return false
			}
			i = k - 1
		case c == '\'' || c == '"':
			k := strings.IndexByte(v[i+1:], c)
			if k < 0 {
				return false
			}
			i += k + 1
		case !isWordASCII(c) && c != '.' && c != ',' && c != '=' && c != '-':
			return false
		}
	}
	return depth == 0 || open && code
}

// maxCallRest bounds how far a call's arguments are followed past the value that left the
// call open: a call that closes on its own line does so within a line's width.
const maxCallRest = 256

// callUnary are the operators an argument may start with: a sign, "~", and the "*" and "**"
// that unpack one.
const callUnary = "+-~*"

// callBinary are the other operators Python writes between the operands of an argument:
// arithmetic and bitwise ones, comparisons, "=" of a keyword argument, ":" of a dict, a lambda,
// ":=" or a slice. "|" and ">" are left out: they pipe and redirect in a shell, and read as
// Python they would let a key whose line goes on with a pipe or a redirection pass for a call
// that closes, as in "token=Abc(def, x | tee log)".
const callBinary = "=/%@&^<!:"

// pairedOperator reports whether the operator at line[i] ends one of Python's two-byte operators
// that start with another operator: "//", "<<", "<=", "==", "!=", ":=" and an augmented "=", as
// in "+=". Only there may an operator follow another; a third byte of a run starts no such
// operator. It reads line[i-2] only when line[i-1] is an operator, which callsCloseLater's walk
// meets only past the bracket it starts at.
func pairedOperator(line string, i int) bool {
	prev, c := line[i-1], line[i]
	switch {
	case c == '=':
		if strings.IndexByte("<=!:@%&^/*+-", prev) < 0 {
			return false
		}
	case c != prev || c != '/' && c != '<':
		return false
	}
	return strings.IndexByte(callUnary+callBinary, line[i-2]) < 0
}

// The places of callsCloseLater's walk in an argument: where an operand comes next (after a
// bracket that opens or a ",", after an operator), and where one ended (a name, a number, a
// string, a bracket that closed).
const (
	argStart    = iota // an operand or a unary operator comes next
	argUnary           // after a unary operator at an argument's start: an operand comes next
	argOperand         // after an operand
	argOperator        // after a binary operator: an operand or a unary operator comes next
)

// openCalls is how many open brackets callsCloseLater keeps. While a value's call can still
// close in time, the brackets open above it are those the value opened after it, fewer than 64
// (callShape caps the depth), and those opened in the maxCallRest bytes after the value, at most
// one a byte: a bracket with openCalls brackets above it can no longer close a call in time, so
// dropping it changes nothing.
const openCalls = 512

// startSlots is how many brackets a walk's ring holds before it doubles: few calls nest deeper.
const startSlots = 8

var _ [openCalls - 64 - maxCallRest]struct{} // compiles only while openCalls >= 64 + maxCallRest

// The ring picks slots by masking: both sizes are powers of two, and doubling reaches openCalls.
var _ = [1]struct{}{}[openCalls&(openCalls-1)|startSlots&(startSlots-1)]

// bracket is a bracket open at callsCloseLater's walk: its kind, the value whose call it
// closes (-1 for none) and the lambdas inside it whose ":" has yet to come.
type bracket struct {
	value   int32
	kind    byte
	lambdas uint8
}

// callsCloseLater decides for the values of found that left a call open at a "," (rest > 0)
// whether the call closes further on the line, and marks those that do as code. The bracket
// that closes it must stand within maxCallRest bytes of where the value ends, and only Python's
// argument syntax before it: names, numbers, blanks, brackets that pair and quotes that close;
// an argument starts with an operand or with unary operators (callUnary) before one; a binary
// operator (callBinary, or one of callUnary but "~" after an operand) stands singly between
// operands, except inside the two-byte operators of pairedOperator, and unary ones may follow
// it, as in "x=-1"; "!" stands only before "="; a ":" in "{…}" follows a dict's key, and one
// in "(…)" ends the parameters of a lambda before it or starts ":="; "." joins an attribute or
// a number; "," ends an argument, and a ":" in "[…]" ends a slice's bound the same way, so a
// bound may be left out, as in "b[:2]" and "a[::2]". The walk stops deciding the calls open
// before it wherever the line breaks that syntax: at any other byte ("#", ";", "|", ">", "$", a
// non-ASCII byte), at "&&", at an argument that starts with a binary operator, at an operator
// right before a "," or a bracket that closes, and at a bracket of another kind than the one
// open. One walk, from the first such call, decides them all and reads each byte once, but for
// the few it reads again to tell whether a word is "lambda": a later value's rest lies inside
// an earlier one's, and asking each value on its own would read the same bytes again for every
// value on the line. Only the words at the start of a line are keyword arguments, so the walk
// runs once a line.
//
// The walk pairs quotes from the first call on, where a value read on its own would pair them
// from its own end. The two differ only for a value whose call lies inside a string that the
// walk opened at a quote an earlier word left unpaired: the walk passes over that call, and the
// value stays a secret.
//
// The walk keeps its brackets in startSlots slots of its own and moves them to twice as many
// when they are full, up to openCalls; *spare keeps the larger slots for the next lines, so a
// text makes them once. counter counts the work: each byte the walk reads, those it reads again
// to find "lambda", each slot it zeroes or makes and each bracket it moves.
func callsCloseLater(line string, found []envValue, spare *[]bracket, counter *Counter) {
	first, end := -1, 0
	for k, v := range found {
		if v.rest > 0 {
			if first < 0 {
				first = k
			}
			end = v.rest + maxCallRest
		}
	}
	if first < 0 {
		return
	}
	end = min(end, len(line))
	// open holds the brackets open at the walk, innermost at top-1, in a ring: depth counts those
	// still held, and older ones drop off the bottom once it holds openCalls. Only the slots of
	// held brackets are read, each written by this walk, so slots an earlier line left in
	// *spare need no zeroing.
	var slots [startSlots]bracket
	open := slots[:]
	counter.addWork(len(open))
	top, depth := 0, 0
	at := argStart // the walk starts at a bracket
	next, start := first, found[first].call
	i := start
	for ; i < end; i++ {
		c := line[i]
		switch {
		case c == '(' || c == '[' || c == '{':
			value := int32(-1)
			for next < len(found) && (found[next].rest == 0 || found[next].call < i) {
				next++ // no call, or one the walk passed inside a string
			}
			if next < len(found) && found[next].call == i {
				value = int32(next)
				next++
			}
			if depth == len(open) && len(open) < openCalls {
				open = grownRing(open, top, depth, spare, counter)
			}
			open[top&(len(open)-1)] = bracket{value: value, kind: c}
			top++
			depth = min(depth+1, len(open))
			at = argStart
		case c == ')' || c == ']' || c == '}':
			if depth == 0 || open[(top-1)&(len(open)-1)].kind != openerOf(c) || at == argUnary || at == argOperator {
				depth = 0 // a bracket of another kind, or an operator before it: no call open before it closes
				continue
			}
			top--
			depth--
			if k := open[top&(len(open)-1)].value; k >= 0 && i < found[k].rest+maxCallRest {
				found[k].expr = true
			}
			at = argOperand
		case c == '\'' || c == '"':
			k := strings.IndexByte(line[i+1:end], c)
			if k < 0 {
				i = end // the rest of the walk is inside the string
				break
			}
			i += k + 1
			at = argOperand
		case c == ' ' || c == '\t':
		case isWordASCII(c) || c == '.':
			// A lambda's parameters end at a ":" in the bracket it stands in.
			if c == 'l' && depth > 0 && !isWordASCII(line[i-1]) && line[i-1] != '.' {
				n := 1 // the bytes that spell the start of "lambda"
				for n < len("lambda") && i+n < len(line) && line[i+n] == "lambda"[n] {
					n++
				}
				counter.addWork(n + 1) // and the byte after them
				b := &open[(top-1)&(len(open)-1)]
				if n == len("lambda") && (i+n == len(line) || !isWordASCII(line[i+n])) && b.lambdas < math.MaxUint8 {
					b.lambdas++
				}
			}
			at = argOperand
		case c == ',' || c == ':' && depth > 0 && open[(top-1)&(len(open)-1)].kind == '[':
			if at == argUnary || at == argOperator {
				depth = 0 // an operator ends no argument
			}
			at = argStart // a slice's bound may be left out: b[:2], b[1:], a[:, 0]
		case strings.IndexByte(callUnary, c) >= 0:
			switch {
			case at == argStart:
				at = argUnary
			case at == argOperand && c == '~':
				depth = 0 // "~" stands only before an operand, as in "x & ~y"
			case at == argOperand:
				at = argOperator
			} // after another operator: "**", "--x", "x=-1"
		case strings.IndexByte(callBinary, c) >= 0:
			var after byte
			if i+1 < len(line) {
				after = line[i+1]
			}
			b := &open[(top-1)&(len(open)-1)]
			switch {
			case at == argOperator && pairedOperator(line, i):
			case at != argOperand || c == '!' && after != '=':
				depth = 0 // an operator where an operand belongs, or a "!" Python has not
				continue
			case c == ':' && after != '=' && depth > 0 && b.kind == '(':
				if b.lambdas == 0 {
					depth = 0 // Python writes such a ":" in "(…)" only after a lambda's parameters
					continue
				}
				b.lambdas--
			}
			at = argOperator
		default:
			depth = 0 // no call closes past a byte arguments do not hold
		}
	}
	counter.addWork(min(i, end) - start)
}

// grownRing returns a ring of twice as many slots as open that holds the depth brackets below
// top in the slots top picks. It takes the slots from *spare, and makes them there when it holds
// fewer. open may be the first half of those slots: a bracket then moves to its own slot or to
// one of the second half, which holds none of open's, since k&(n-1) < n/2 means k&(n-1) ==
// k&(n/2-1).
func grownRing(open []bracket, top, depth int, spare *[]bracket, counter *Counter) []bracket {
	n := 2 * len(open)
	if len(*spare) < n {
		*spare = make([]bracket, n)
		counter.addWork(n)
	}
	grown := (*spare)[:n]
	for k := top - depth; k < top; k++ {
		grown[k&(n-1)] = open[k&(len(open)-1)]
	}
	counter.addWork(depth)
	return grown
}

// openerOf returns the bracket that the closing bracket c closes.
func openerOf(c byte) byte {
	switch c {
	case ')':
		return '('
	case ']':
		return '['
	}
	return '{'
}

// openBracket returns the offset in v of the bracket whose closing closes every bracket v leaves
// open, the last one opened outside all others, or -1 when v leaves none open.
func openBracket(v string) int {
	at, depth := -1, 0
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '(', '[':
			if depth == 0 {
				at = i
			}
			depth++
		case ')', ']':
			depth--
		}
	}
	if depth <= 0 {
		return -1
	}
	return at
}

// psVerbs are PowerShell's approved verbs, as Get-Verb lists them.
var psVerbs = []string{
	"Add", "Approve", "Assert", "Backup", "Block", "Build", "Checkpoint", "Clear", "Close", "Compare",
	"Complete", "Compress", "Confirm", "Connect", "Convert", "ConvertFrom", "ConvertTo", "Copy", "Debug",
	"Deny", "Deploy", "Disable", "Disconnect", "Dismount", "Edit", "Enable", "Enter", "Exit", "Expand",
	"Export", "Find", "Format", "Get", "Grant", "Group", "Hide", "Import", "Initialize", "Install",
	"Invoke", "Join", "Limit", "Lock", "Measure", "Merge", "Mount", "Move", "New", "Open", "Optimize",
	"Out", "Ping", "Pop", "Protect", "Publish", "Push", "Read", "Receive", "Redo", "Register", "Remove",
	"Rename", "Repair", "Request", "Reset", "Resize", "Resolve", "Restart", "Restore", "Resume", "Revoke",
	"Save", "Search", "Select", "Send", "Set", "Show", "Skip", "Split", "Start", "Step", "Stop", "Submit",
	"Suspend", "Switch", "Sync", "Test", "Trace", "Unblock", "Undo", "Uninstall", "Unlock", "Unprotect",
	"Unpublish", "Unregister", "Update", "Use", "Wait", "Watch", "Write",
}

// psCommand reports whether a word names a command as cmdlets are named: an approved verb, "-"
// and a noun of letters and digits, as Read-Host and Get-Token.
func psCommand(v string) bool {
	verb, noun, ok := strings.Cut(v, "-")
	if !ok || noun == "" || !isAlpha(noun[0]) {
		return false
	}
	for i := 1; i < len(noun); i++ {
		if !isAlpha(noun[i]) && (noun[i] < '0' || noun[i] > '9') {
			return false
		}
	}
	return slices.ContainsFunc(psVerbs, func(p string) bool { return strings.EqualFold(p, verb) })
}

// lowerName reports whether a name holds only letters a-z, digits and "_", as PEP 8 writes the
// names of keyword arguments: no upper-case letter, no "." or "-".
func lowerName(name string) bool {
	for i := 0; i < len(name); i++ {
		if c := name[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// operandName reports whether a name may be code's and is no environment variable's: a
// lower-case letter or a "." in it, as in apiToken and self.token, and no "-", which no
// identifier holds and the keys of properties files do (app.api-token).
func operandName(name string) bool {
	code := false
	for i := 0; i < len(name); i++ {
		switch c := name[i]; {
		case c == '-':
			return false
		case c >= 'a' && c <= 'z' || c == '.':
			code = true
		}
	}
	return code
}

// codeName reports whether a dotted name reads as code rather than as a generated string: in
// code an upper-case letter starts a word, as in loadCredentials and Client, so a lower-case
// letter follows it. counter counts a step for each byte of name.
func codeName(name string, counter *Counter) bool {
	counter.addWork(len(name))
	for i := 0; i < len(name); i++ {
		if c := name[i]; c >= 'A' && c <= 'Z' && (i+1 == len(name) || name[i+1] < 'a' || name[i+1] > 'z') {
			return false
		}
	}
	return true
}

// trimCallTail returns where an unquoted value ends once the "," and the unmatched ")" that may
// close a call around it are left out: "    token=get_token())," holds "get_token()".
func trimCallTail(line string, start, end int) int {
	open := 0
	for i := start; i < end; i++ {
		switch line[i] {
		case '(':
			open++
		case ')':
			open--
		}
	}
	for end > start {
		switch {
		case line[end-1] == ',':
			end--
		case line[end-1] == ')' && open < 0:
			end--
			open++
		default:
			return end
		}
	}
	return end
}

// spanCover answers whether one of the ranges earlier rules found holds a span: sorted by start,
// with the furthest end among each prefix, a lookup costs a binary search however many
// assignments a text holds.
type spanCover struct {
	ranges []spanRange
	reach  []int
}

// newSpanCover sorts ranges by start in place; replaceRanges sorts them again anyway.
func newSpanCover(ranges []spanRange) spanCover {
	if len(ranges) == 0 {
		return spanCover{}
	}
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].start < ranges[j].start })
	reach := make([]int, len(ranges))
	furthest := ranges[0].end
	for i, r := range ranges {
		furthest = max(furthest, r.end)
		reach[i] = furthest
	}
	return spanCover{ranges: ranges, reach: reach}
}

// contains reports whether one range holds all of [start, end). The ranges that start at or
// before start come first; one of them reaches end exactly when the furthest of them does.
func (c spanCover) contains(start, end int, counter *Counter) bool {
	k := c.before(start, true, counter)
	return k > 0 && c.reach[k-1] >= end
}

// overlaps reports whether a range holds part of [start, end): one that starts before end
// reaches past start.
func (c spanCover) overlaps(start, end int, counter *Counter) bool {
	k := c.before(end, false, counter)
	return k > 0 && c.reach[k-1] > start
}

// before returns how many ranges start before pos, or at it too when at is set. Each step of
// the search counts as work on counter.
func (c spanCover) before(pos int, at bool, counter *Counter) int {
	lo, hi := 0, len(c.ranges)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if counter != nil {
			counter.work++
		}
		if s := c.ranges[mid].start; s < pos || at && s == pos {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo
}

func skipBlanks(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i
}

var idValue = regexp.MustCompile(`(?i)^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32,128})$`)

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
