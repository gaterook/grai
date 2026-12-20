// Package mask implements GateRook's 6-stage secret and PII redaction engine:
//  1. Per-call Taint (raw, case, reversed, Base64/Base64url across 3 alignments,
//     hex, URL encodings, JSON escape styles, user:pass Basic, cut-prefix before …‹)
//  2. Process-wide SecretFingerprints (keyed 64-bit hashes, bounded replacing sources)
//  3. Sensitive JSON key names (SecretKeyNames), the name a sibling field of a
//     name/value pair holds, "NAME=VALUE" environment entries, policy field
//     suffix/wildcard patterns, and connector-declared maskPaths JSON Pointers
//  4. All 21 SecretRules (PEM, AWS, JWT, gateway-token, GitHub, GitLab, key-shaped
//     values, Slack, Google, GCP, Vault, Stripe, Bearer, Basic, URL credentials,
//     kv-password, xml-password, cli-password, sql-password, env-assignment)
//  5. EntropyDetector (min run 32, min 4.3 bits/char, skipping opaque cursor keys & handles)
//  6. PiiRules (email, phone, credit card with Luhn, IBAN with ISO 7064 mod-97)
package mask

import (
	"strings"

	"github.com/gaterook/grai/internal/gpp"
)

// Mask is the replacement placeholder used everywhere by GateRook and GRAI.
const Mask = "‹masked›"

// CutMark is the truncation sentinel prefix emitted by connectors (e.g. …‹truncated 12 chars›).
const CutMark = "…‹"

// Pii identifies a personal data category masked by policy.
type Pii string

const (
	PiiEmail Pii = "email"
	PiiPhone Pii = "phone"
	PiiCard  Pii = "card"
	PiiIBAN  Pii = "iban"
)

// AllPii lists every supported PII kind.
var AllPii = []Pii{PiiEmail, PiiPhone, PiiCard, PiiIBAN}

// MaskPolicy controls entropy detection, PII redaction, and forced field patterns.
type MaskPolicy struct {
	Entropy bool
	PII     map[Pii]bool
	Fields  []string
}

// SecretsOnly masks secrets and high-entropy tokens, without PII or custom fields.
var SecretsOnly = MaskPolicy{Entropy: true}

// DefaultPolicy returns the environment default MaskPolicy:
// prod masks all PII by default; dev and stage mask secrets only.
func DefaultPolicy(env gpp.Env) MaskPolicy {
	if env == gpp.EnvProd {
		pii := make(map[Pii]bool, len(AllPii))
		for _, k := range AllPii {
			pii[k] = true
		}
		return MaskPolicy{Entropy: true, PII: pii}
	}
	return SecretsOnly
}

// PolicyFromSection parses policy.sections.masking overlaid on base.
func PolicyFromSection(section map[string]any, base MaskPolicy) MaskPolicy {
	if section == nil {
		return base
	}
	out := MaskPolicy{
		Entropy: base.Entropy,
		PII:     make(map[Pii]bool, len(base.PII)),
		Fields:  append([]string(nil), base.Fields...),
	}
	for k, v := range base.PII {
		if v {
			out.PII[k] = true
		}
	}
	if e, ok := section["entropy"].(bool); ok {
		out.Entropy = e
	}
	if rawPii, ok := section["pii"]; ok {
		out.PII = make(map[Pii]bool)
		switch list := rawPii.(type) {
		case []any:
			for _, item := range list {
				if s, ok := item.(string); ok {
					addPiiKind(out.PII, s)
				}
			}
		case []string:
			for _, s := range list {
				addPiiKind(out.PII, s)
			}
		}
	}
	if rawFields, ok := section["fields"]; ok {
		out.Fields = nil
		switch list := rawFields.(type) {
		case []any:
			for _, item := range list {
				if s, ok := item.(string); ok && s != "" {
					out.Fields = append(out.Fields, s)
				}
			}
		case []string:
			for _, s := range list {
				if s != "" {
					out.Fields = append(out.Fields, s)
				}
			}
		}
	}
	return out
}

func addPiiKind(dst map[Pii]bool, s string) {
	switch Pii(strings.ToLower(strings.TrimSpace(s))) {
	case PiiEmail:
		dst[PiiEmail] = true
	case PiiPhone:
		dst[PiiPhone] = true
	case PiiCard:
		dst[PiiCard] = true
	case PiiIBAN:
		dst[PiiIBAN] = true
	}
}

// HasPII reports whether kind is enabled in the policy.
func (p MaskPolicy) HasPII(kind Pii) bool {
	return p.PII != nil && p.PII[kind]
}

// Outcome reports how many fields/values changed and hit counts per rule id.
type Outcome struct {
	Fields int
	ByRule map[string]int
}

// Masked reports whether anything was modified.
func (o Outcome) Masked() bool { return o.Fields > 0 }

// Counter tracks rule hits across a masking pass.
type Counter struct {
	byRule       map[string]int
	replacements int
	// work counts the steps the env-assignment rule takes to compare its values with the
	// ranges earlier rules found, to tell code from values and to read the quotes of values in
	// aws lambda's braces, so tests can check they grow with a text and not its square.
	work int
}

// addWork counts n steps of work.
func (c *Counter) addWork(n int) {
	if c != nil {
		c.work += n
	}
}

func NewCounter() *Counter {
	return &Counter{byRule: make(map[string]int)}
}

func (c *Counter) Hit(rule string) {
	if c == nil {
		return
	}
	c.replacements++
	c.byRule[rule]++
}

func (c *Counter) Replacements() int {
	if c == nil {
		return 0
	}
	return c.replacements
}

func (c *Counter) ByRule() map[string]int {
	if c == nil || len(c.byRule) == 0 {
		return nil
	}
	out := make(map[string]int, len(c.byRule))
	for k, v := range c.byRule {
		out[k] = v
	}
	return out
}

// ── SecretKeyNames (SecretKeyNames.java plus Go-only names) ─────────────────────────────────────
//
// Go also counts secret_key_base (Rails) and, for text values only, names ending in "pw"
// (isPWName). SecretKeyNames.java has neither: the JVM connectors keep their own list.

var secretKeyWords = []string{
	"password", "passwd", "passphrase", "pwd", "secret", "token",
	"privatekey", "clientkey", "secretkey", "apikey", "accesskey", "accountkey",
	"signingkey", "authkey", "connectionstring", "authstring", "secretstring",
	"authorization", "cookie", "secretkeybase",
}

var secretKeyGroups = []string{"credential", "credentials"}

var cursorKeySuffixes = []string{
	"pagetoken", "nexttoken", "continuationtoken", "synctoken", "resumetoken", "cursortoken",
}

var opaqueKeySuffixes = []string{
	"cursor", "pagetoken", "nexttoken", "continuationtoken", "synctoken",
	"resumetoken", "handle", "requeststate", "etag", "digest", "sha256", "checksum",
}

// IsSensitiveKey reports whether a scalar value under key is a secret.
func IsSensitiveKey(key string) bool {
	return matchSecretKey(key, true)
}

// IsSensitiveContainerKey reports whether an object or array under key holds secrets only
// (excludes credential groups like "credentials": {"user": "app", "password": "..."}).
func IsSensitiveContainerKey(key string) bool {
	return matchSecretKey(key, false)
}

func matchSecretKey(key string, includeGroups bool) bool {
	lower := strings.ToLower(key)
	if strings.HasSuffix(lower, "_pass") || strings.HasSuffix(lower, "-pass") {
		return true
	}
	norm := normalizeKey(key)
	for _, cursor := range cursorKeySuffixes {
		if strings.HasSuffix(norm, cursor) {
			return false
		}
	}
	for _, w := range secretKeyWords {
		if strings.HasSuffix(norm, w) {
			return true
		}
	}
	if includeGroups {
		for _, g := range secretKeyGroups {
			if strings.HasSuffix(norm, g) {
				return true
			}
		}
	}
	return false
}

// isPWName reports whether key names a password the short way: pw, ADMIN_PW, db-pw. It
// decides for text values only: a number under such a name is a measure, such as gpu_pw.
func isPWName(key string) bool {
	n := len(key)
	if n < 2 || key[n-2]|0x20 != 'p' || key[n-1]|0x20 != 'w' {
		return false
	}
	return n == 2 || key[n-3] == '_' || key[n-3] == '-'
}

// secretUnder reports whether val, stored under key, is a secret.
func secretUnder(key string, val any) bool {
	switch val.(type) {
	case map[string]any, []any:
		return IsSensitiveContainerKey(key)
	case string:
		return IsSensitiveKey(key) || isPWName(key)
	}
	return IsSensitiveKey(key)
}

// Name/value pairs keep the name of a value in a sibling field: {"name": "DB_PASSWORD",
// "value": "…"}, {"Key": "…", "Value": "…"}, CloudFormation's {"ParameterKey",
// "ParameterValue"} and {"OutputKey", "OutputValue"}, HTTP header lists. Keys are compared
// normalized (lower case, no "-", "_", " " or ".").
var (
	pairNameKeys  = []string{"name", "key", "variable", "variablename", "parameterkey", "parametername", "optionname", "headername", "envname", "outputkey"}
	pairValueKeys = []string{"value", "values", "stringvalue", "parametervalue", "headervalue", "defaultvalue", "resolvedvalue", "outputvalue"}
	envListKeys   = []string{"env", "envs", "environment"}
)

// pairSecretNames returns the secret names that the name fields of a name/value pair object
// (m, with its keys) hold. Only identifier-like names count: a display name with spaces is
// a label.
func pairSecretNames(m map[string]any, keys []string) []string {
	pair := false
	for _, k := range keys {
		pair = pair || oneOfNorm(k, pairValueKeys)
	}
	if !pair {
		return nil
	}
	var names []string
	for _, k := range keys {
		s, ok := m[k].(string)
		if ok && identifierLike(s) && oneOfNorm(k, pairNameKeys) && (IsSensitiveKey(s) || isPWName(s)) {
			names = append(names, s)
		}
	}
	return names
}

// identifierLike reports whether s can be a variable, parameter, header or path-like key name.
func identifierLike(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isAlnumASCII(c) && c != '_' && c != '-' && c != '.' && c != ':' && c != '/' {
			return false
		}
	}
	return true
}

// oneOfNorm reports whether key, normalized as normalizeKey does, is one of list. It
// allocates nothing: the masker asks it for every key of every object.
func oneOfNorm(key string, list []string) bool {
	last := len(key) - 1
	for last >= 0 && (key[last] == '-' || key[last] == '_' || key[last] == ' ' || key[last] == '.') {
		last--
	}
	if last < 0 {
		return false
	}
	for _, target := range list {
		if target[len(target)-1] != key[last]|0x20 {
			continue
		}
		j := 0
		for i := 0; i < len(key) && j >= 0; i++ {
			c := key[i]
			if c == '-' || c == '_' || c == ' ' || c == '.' {
				continue
			}
			if c >= 'A' && c <= 'Z' {
				c += 32
			}
			if j < len(target) && target[j] == c {
				j++
			} else {
				j = -1
			}
		}
		if j == len(target) {
			return true
		}
	}
	return false
}

// isEnvListKey reports whether key holds environment entries written as "NAME=VALUE":
// Docker's Env, Compose's environment, Cloud Build's env.
func isEnvListKey(key string) bool {
	if oneOfNorm(key, envListKeys) {
		return true
	}
	norm := normalizeKey(key)
	return strings.HasSuffix(norm, "envvars") || strings.HasSuffix(norm, "envvariables") || strings.HasSuffix(norm, "environmentvariables")
}

// IsOpaqueKey reports whether key names a cursor, handle, or digest exempt from entropy masking.
func IsOpaqueKey(key string) bool {
	norm := normalizeKey(key)
	for _, suffix := range opaqueKeySuffixes {
		if strings.HasSuffix(norm, suffix) {
			return true
		}
	}
	return false
}

func normalizeKey(key string) string {
	var b strings.Builder
	b.Grow(len(key))
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		if c != '-' && c != '_' && c != ' ' && c != '.' {
			b.WriteByte(c)
		}
	}
	return b.String()
}
