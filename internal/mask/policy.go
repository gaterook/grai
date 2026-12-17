// Package mask implements GateRook's 6-stage secret and PII redaction engine:
//  1. Per-call Taint (raw, case, reversed, Base64/Base64url across 3 alignments,
//     hex, URL encodings, JSON escape styles, user:pass Basic, cut-prefix before …‹)
//  2. Process-wide SecretFingerprints (keyed 64-bit hashes, bounded replacing sources)
//  3. Sensitive JSON key names (SecretKeyNames), policy field suffix/wildcard patterns,
//     and connector-declared maskPaths JSON Pointers
//  4. All 18 SecretRules (PEM, AWS, JWT, gateway-token, GitHub, Slack, Google, GCP,
//     Vault, Stripe, Bearer, Basic, URL credentials, kv-password, xml-password,
//     cli-password, sql-password)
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

// ── SecretKeyNames (exact parity with SecretKeyNames.java) ──────────────────────────────────────

var secretKeyWords = []string{
	"password", "passwd", "passphrase", "pwd", "secret", "token",
	"privatekey", "clientkey", "secretkey", "apikey", "accesskey", "accountkey",
	"signingkey", "authkey", "connectionstring", "authstring", "secretstring",
	"authorization", "cookie",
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
