package cassandra

import (
	"math"
	"strconv"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/mask"
)

// textCell is the most characters that the core shows of a cell in the text of
// a table, as its TextCellMaxRunes says: past it, the core shows the first 199
// characters and ….
const textCell = 200

// measure walks a value that readValue returns as JSON, without writing it: a
// cell can hold thousands of values, and JSON writes a control character in
// six bytes. json counts the bytes that encoding/json writes, as the frame to
// the core carries them. runes counts the characters of the core's own writing
// of the value, which the model receives, and extra the bytes past one that
// those characters take: the core reads every number as a float64 and spells
// it out in plain notation, and escapes no HTML. The walk stops once a count
// passes its limit, json maxJSON, runes and extra together maxCore, or runes
// maxRunes, so a value costs no more than the room it may take. With masks,
// runes and extra count what the core shows once it masks the values that a
// key marks secret, as walk says.
type measure struct {
	maxJSON, maxCore, maxRunes int64
	json, runes, extra         int64
	masks                      bool
}

// unbounded returns a measure without limits, for the caller to set the one
// that applies.
func unbounded() measure {
	return measure{maxJSON: math.MaxInt64, maxCore: math.MaxInt64, maxRunes: math.MaxInt64}
}

func (m *measure) over() bool {
	return m.json > m.maxJSON || m.runes+m.extra > m.maxCore || m.runes > m.maxRunes
}

// size returns the length of v in JSON, or a length past limit once it is sure
// to pass it.
func size(v any, limit int64) int64 {
	m := unbounded()
	m.maxJSON = limit
	m.value(v)
	return m.json
}

// written returns the length of v as the core writes it, or a length past
// limit once it is sure to pass it.
func written(v any, limit int64) int64 {
	m := unbounded()
	m.maxCore = limit
	m.value(v)
	return m.runes + m.extra
}

func (m *measure) value(v any) { m.walk(v, false) }

// walk measures v, whose texts and numbers the core shows as ‹masked› when
// secret holds. Such a value counts as the larger of its own writing and that
// of ‹masked›, in characters and in bytes past one, so that masking never
// lowers the count, and as itself in the frame, which carries it unmasked.
// With masks, an entry of an object is secret too when its key, or the name
// of the name/value pair that holds it, marks it so, as secretEntry says.
func (m *measure) walk(v any, secret bool) {
	if secret && hidden(v) {
		runes, extra := m.runes, m.extra
		m.walk(v, false)
		m.runes, m.extra = runes+max(m.runes-runes, maskedRunes), extra+max(m.extra-extra, maskedExtra)
		return
	}
	switch v := v.(type) {
	case nil:
		m.plain(len("null"))
	case bool:
		m.plain(len(strconv.FormatBool(v)))
	case string:
		m.text(v)
	case int:
		m.integer(int64(v))
	case int8:
		m.integer(int64(v))
	case int16:
		m.integer(int64(v))
	case int32:
		m.integer(int64(v))
	case int64:
		m.integer(v)
	case float32:
		m.float(float64(v), 32)
	case float64:
		m.float(v, 64)
	case []any:
		m.plain(len("[]"))
		for i, item := range v {
			if m.over() {
				return
			}
			if i > 0 {
				m.plain(len(","))
			}
			m.walk(item, secret)
		}
	case object:
		var names []string
		if m.masks {
			names = pairNames(v)
		}
		m.plain(len("{}"))
		i := 0
		for key, item := range v {
			if m.over() {
				return
			}
			if i > 0 {
				m.plain(len(","))
			}
			m.text(key)
			m.plain(len(":"))
			m.walk(item, secret || m.masks && secretEntry(key, item, names))
			i++
		}
	default:
		// readValue returns no other type; such a value is measured as
		// written.
		m.plain(len(raw(v)))
	}
}

// plain counts n characters of one byte that both writings share.
func (m *measure) plain(n int) {
	m.json += int64(n)
	m.runes += int64(n)
}

// text counts s as a JSON string.
func (m *measure) text(s string) {
	m.plain(len(`""`))
	for i := 0; i < len(s) && !m.over(); {
		c := s[i]
		if c < utf8.RuneSelf {
			i++
			switch {
			case c == '<' || c == '>' || c == '&':
				// encoding/json writes \u003c, the core the character.
				m.json += 6
				m.runes++
			case c == '"' || c == '\\' || c == '\b' || c == '\f' || c == '\n' || c == '\r' || c == '\t':
				m.plain(2)
			case c < 0x20:
				m.plain(len(`\u0001`))
			default:
				m.plain(1)
			}
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		i += n
		switch {
		case r == utf8.RuneError && n == 1:
			// encoding/json writes an invalid byte as U+FFFD, in three bytes.
			m.json += 3
			m.runes++
			m.extra += 2
		case r == '\u2028' || r == '\u2029':
			m.json += int64(len(`\u2028`))
			m.runes++
			m.extra += int64(n - 1)
		default:
			m.json += int64(n)
			m.runes++
			m.extra += int64(n - 1)
		}
	}
}

func (m *measure) integer(n int64) {
	var buf [24]byte
	m.plain(len(strconv.AppendInt(buf[:0], n, 10)))
}

// float counts f, a float of bits bits, as encoding/json writes it, in the
// shortest digits and with an exponent below 1e-6 and from 1e21, and as the
// core writes it, in plain notation.
func (m *measure) float(f float64, bits int) {
	var buf [32]byte
	abs, format := math.Abs(f), byte('f')
	if abs != 0 && (bits == 64 && (abs < 1e-6 || abs >= 1e21) || bits == 32 && (float32(abs) < 1e-6 || float32(abs) >= 1e21)) {
		format = 'e'
	}
	s := strconv.AppendFloat(buf[:0], f, format, -1, bits)
	n := len(s)
	if format == 'e' && n >= 4 && s[n-4] == 'e' && s[n-3] == '-' && s[n-2] == '0' {
		// encoding/json writes e-7, not e-07.
		n--
	}
	m.json += int64(n)
	m.runes += int64(plainFloat(f, bits))
}

// plainFloat returns the length of f in plain notation, as the core writes a
// number: the digits of its shortest form and every zero that its exponent
// adds.
func plainFloat(f float64, bits int) int {
	if f == 0 {
		return 1
	}
	var buf [32]byte
	s := strconv.AppendFloat(buf[:0], f, 'e', -1, bits)
	sign := 0
	if s[0] == '-' {
		sign, s = 1, s[1:]
	}
	// s is d.ddde±x: digits before the e, less the point if there is one.
	at := 0
	for s[at] != 'e' {
		at++
	}
	digits := at
	if digits > 1 {
		digits--
	}
	exp := 0
	for _, c := range s[at+2:] {
		exp = exp*10 + int(c-'0')
	}
	if s[at+1] == '-' {
		exp = -exp
	}
	switch {
	case exp >= digits-1:
		return sign + exp + 1
	case exp >= 0:
		return sign + digits + 1
	}
	return sign + digits + 1 - exp
}

// tableText returns the characters and bytes of the text that the core shows
// for s in a table: s up to textCell characters, or the first textCell-1 and …
// past that. JSON carries an invalid byte to the core as U+FFFD.
func tableText(s string) (runes, bytes int) {
	kept := 0
	for i := 0; i < len(s); runes++ {
		if runes == textCell {
			return textCell, kept + len("…")
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		i += n
		if r == utf8.RuneError && n == 1 {
			n = len(string(utf8.RuneError))
		}
		bytes += n
		if runes < textCell-1 {
			kept = bytes
		}
	}
	return runes, bytes
}

// shownText returns the characters and bytes of the text that the core shows
// in a table for a value of the given characters and bytes past one, cut as
// tableText cuts. The core writes the members of a value in an order of its
// own, so the bytes of a cut value are bounded: its first textCell-1
// characters take one byte each and at most all the bytes past one.
func shownText(runes, extra int64) (int, int) {
	if runes <= textCell {
		return int(runes), int(runes + extra)
	}
	return textCell, int(min(4*(textCell-1), textCell-1+extra)) + len("…")
}

// maskedRunes and maskedExtra are what ‹masked›, which the core shows in place
// of a value it holds secret, takes as a JSON string: its characters, quotes
// included, and the bytes past one that they take.
var maskedRunes, maskedExtra = func() (int64, int64) {
	m := unbounded()
	m.text(mask.Mask)
	return m.runes, m.extra
}()

// The functions below decide, as the core's masker does in its maskNode and
// the predicates it calls, which values the core masks by the key that holds
// them, whatever they hold: the worker charges what that adds to the answer
// before the core sees it. What the core masks by its content, such as a
// value its secret, entropy or PII rules match, or by the fields of a policy,
// which the worker is not told, is left to the share of the response limit
// that maskRoom keeps.

// hidden reports whether the core shows v as ‹masked› once v is secret: a
// text that is not empty, or a number. It keeps nulls, booleans and, item by
// item, lists and objects.
func hidden(v any) bool {
	switch v := v.(type) {
	case nil, bool, []any, object:
		return false
	case string:
		return v != ""
	}
	return true
}

// secretEntry reports whether the core masks item, the value of key in an
// object whose name/value pair names are names: when the key marks it secret,
// or when the key names the value of a pair whose name does.
func secretEntry(key string, item any, names []string) bool {
	if secretUnder(key, item) {
		return true
	}
	if len(names) > 0 && oneOfNorm(key, pairValueKeys) {
		for _, name := range names {
			if secretUnder(name, item) {
				return true
			}
		}
	}
	return false
}

// secretUnder reports whether key marks v, held under it, secret: a list or
// an object when it holds secrets only, a text also under a short password
// name.
func secretUnder(key string, v any) bool {
	switch v.(type) {
	case object, []any:
		return mask.IsSensitiveContainerKey(key)
	case string:
		return mask.IsSensitiveKey(key) || pwName(key)
	}
	return mask.IsSensitiveKey(key)
}

// pwName reports whether key names a password the short way: pw, ADMIN_PW,
// db-pw.
func pwName(key string) bool {
	n := len(key)
	if n < 2 || key[n-2]|0x20 != 'p' || key[n-1]|0x20 != 'w' {
		return false
	}
	return n == 2 || key[n-3] == '_' || key[n-3] == '-'
}

// The keys of a name/value pair, such as {"name": "DB_PASSWORD", "value": …},
// compared with keys as oneOfNorm normalizes them.
var (
	pairNameKeys  = []string{"name", "key", "variable", "variablename", "parameterkey", "parametername", "optionname", "headername", "envname", "outputkey"}
	pairValueKeys = []string{"value", "values", "stringvalue", "parametervalue", "headervalue", "defaultvalue", "resolvedvalue", "outputvalue"}
)

// pairNames returns the secret names that the name fields of v hold when v is
// a name/value pair: the core masks its value fields by them. Only names like
// identifiers count.
func pairNames(v object) []string {
	pair := false
	for key := range v {
		pair = pair || oneOfNorm(key, pairValueKeys)
	}
	if !pair {
		return nil
	}
	var names []string
	for key, item := range v {
		s, ok := item.(string)
		if ok && identifierLike(s) && oneOfNorm(key, pairNameKeys) && (mask.IsSensitiveKey(s) || pwName(s)) {
			names = append(names, s)
		}
	}
	return names
}

// identifierLike reports whether s can be a variable, parameter, header or
// path-like key name.
func identifierLike(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') && c != '_' && c != '-' && c != '.' && c != ':' && c != '/' {
			return false
		}
	}
	return true
}

// oneOfNorm reports whether key is one of list once lower-cased without "-",
// "_", " " and ".". It allocates nothing: a measure asks it for every key.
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
