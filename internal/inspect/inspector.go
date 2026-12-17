// Package inspect implements GateRook's ActionInspector for prompt-injection-safe
// approval previews (matching ActionInspector.java):
//   - "invisible": control chars (excl. LF/CRLF), bidi controls, every Unicode
//     Default_Ignorable_Code_Point, surrogates, private-use, unassigned,
//     non-ASCII spaces, U+2800 braille blank, orphan combining marks, and
//     trailing line spaces (shown as ‹U+XXXX›, or original escape if escaped)
//   - "confusable": non-ASCII letters outside multi-dialect string literals;
//     UTS #39 look-alikes (Cyrillic/Greek/Armenian/Cherokee/small-caps/NFKC
//     compatibility forms) inside literals when mixed with ASCII words or
//     comprising the entire literal's non-ASCII letters
//   - "text": ordinary visible text
//
// Multi-dialect string/comment lexers cover SQL (ANSI, PostgreSQL, MySQL,
// SQL Server, SQLite intersection), shell (POSIX sh & bash intersection),
// JSON, HTTP bodies, and YAML, plus JSON/HTTP/YAML Unicode escape decoding.
package inspect

import (
	"fmt"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// Segment is one contiguous run of inspected action text.
// T is "text", "invisible", or "confusable".
type Segment struct {
	T string `json:"t"`
	V string `json:"v"`
}

// Inspection is the output of Inspect(text, language).
type Inspection struct {
	Segments    []Segment `json:"segments"`
	HiddenChars int       `json:"hiddenChars"`
	Confusables int       `json:"confusables"`
}

// Clean reports whether no hidden characters or confusable letters were found.
func (i Inspection) Clean() bool {
	return i.HiddenChars == 0 && i.Confusables == 0
}

// Warning returns the human-readable warning banner, or "" when Clean().
func (i Inspection) Warning() string {
	if i.Clean() {
		return ""
	}
	var parts []string
	if i.HiddenChars > 0 {
		if i.HiddenChars == 1 {
			parts = append(parts, "1 hidden character")
		} else {
			parts = append(parts, fmt.Sprintf("%d hidden characters", i.HiddenChars))
		}
	}
	if i.Confusables > 0 {
		if i.Confusables == 1 {
			parts = append(parts, "1 letter that looks like another")
		} else {
			parts = append(parts, fmt.Sprintf("%d letters that look like others", i.Confusables))
		}
	}
	return "Contains " + strings.Join(parts, " and ") +
		". They are shown as codes and highlighted: check the action before you approve it."
}

// Inspect segments action text into text, invisible, and confusable runs.
func Inspect(text, language string) Inspection {
	if text == "" {
		return Inspection{Segments: []Segment{}}
	}

	// Decode non-ASCII escapes for json/http/yaml while preserving original escape text.
	runes, written := decodeEscapes(text, language)
	lit := computeLiterals(runes, language)
	lookAlikes := computeLiteralLookAlikes(runes, lit)

	var out []Segment
	var run strings.Builder
	flush := func() {
		if run.Len() > 0 {
			out = append(out, Segment{T: "text", V: run.String()})
			run.Reset()
		}
	}

	hidden := 0
	confusable := 0
	trailingFrom := trailingSpacesStart(runes)
	var base rune = -1

	for i := 0; i < len(runes); i++ {
		cp := runes[i]
		var orig string
		if written != nil {
			orig = written[i]
		}
		isNewline := cp == '\n' || (cp == '\r' && i+1 < len(runes) && runes[i+1] == '\n')
		isTrailingSpace := cp == ' ' && isTrailing(runes, i, trailingFrom)

		if !isNewline && (isInvisibleWithBase(cp, base) || isTrailingSpace) {
			flush()
			val := orig
			if val == "" {
				val = fmt.Sprintf("‹U+%04X›", cp)
			}
			out = append(out, Segment{T: "invisible", V: val})
			hidden++
		} else if unicode.IsLetter(cp) && cp > 0x7f && (!lit[i] || lookAlikes[i]) {
			flush()
			val := orig
			if val == "" {
				val = string(cp)
			}
			out = append(out, Segment{T: "confusable", V: val})
			confusable++
		} else if orig != "" {
			run.WriteString(orig)
		} else {
			run.WriteRune(cp)
		}

		if !isMark(cp) {
			base = cp
		}
	}
	flush()
	if out == nil {
		out = []Segment{}
	}
	return Inspection{
		Segments:    out,
		HiddenChars: hidden,
		Confusables: confusable,
	}
}

// ── Escape Decoding (JSON, HTTP, YAML) ──────────────────────────────────────────────────────────

func decodeEscapes(text, language string) ([]rune, []string) {
	lang := strings.ToLower(language)
	isYAML := lang == "yaml" || lang == "yml"
	if !(isYAML || lang == "json" || lang == "http") || strings.IndexByte(text, '\\') < 0 {
		return []rune(text), nil
	}

	src := []rune(text)
	n := len(src)
	read := make([]rune, 0, n)
	written := make([]string, 0, n)
	anyEsc := false

	i := 0
	for i < n {
		c := src[i]
		if c != '\\' || i+1 >= n {
			read = append(read, c)
			written = append(written, "")
			i++
			continue
		}
		digits := 0
		switch src[i+1] {
		case 'u':
			digits = 4
		case 'U':
			if isYAML {
				digits = 8
			}
		case 'x':
			if isYAML {
				digits = 2
			}
		}
		cp := -1
		if digits > 0 {
			cp = parseHexRunes(src, i+2, digits)
		}
		if cp < 0 || cp > unicode.MaxRune {
			read = append(read, c, src[i+1])
			written = append(written, "", "")
			i += 2
			continue
		}
		end := i + 2 + digits
		// Combine JSON/YAML UTF-16 surrogate escape pairs (\uD800..\uDBFF followed by \uDC00..\uDFFF).
		if digits == 4 && cp >= 0xD800 && cp <= 0xDBFF && end+1 < n && src[end] == '\\' && src[end+1] == 'u' {
			low := parseHexRunes(src, end+2, 4)
			if low >= 0xDC00 && low <= 0xDFFF {
				cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00)
				end += 6
			}
		}
		if cp <= 0x7f {
			for k := i; k < end; k++ {
				read = append(read, src[k])
				written = append(written, "")
			}
		} else {
			read = append(read, rune(cp))
			written = append(written, string(src[i:end]))
			anyEsc = true
		}
		i = end
	}
	if !anyEsc {
		return []rune(text), nil
	}
	return read, written
}

func parseHexRunes(src []rune, at, digits int) int {
	if at+digits > len(src) {
		return -1
	}
	val := 0
	for k := at; k < at+digits; k++ {
		c := src[k]
		var d int
		switch {
		case c >= '0' && c <= '9':
			d = int(c - '0')
		case c >= 'a' && c <= 'f':
			d = int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = int(c-'A') + 10
		default:
			return -1
		}
		val = val*16 + d
		if val > unicode.MaxRune {
			return unicode.MaxRune + 1
		}
	}
	return val
}

// ── Multi-Dialect String & Comment Lexer ────────────────────────────────────────────────────────

type hashMode int

const (
	hashNone hashMode = iota
	hashWordStart
	hashAnywhere
)

type lexer struct {
	dashComments         bool
	dashNeedsSpace       bool
	blockComments        bool
	nestedBlocks         bool
	hash                 hashMode
	doubleStrings        bool
	singleEscapes        bool
	doubleEscapes        bool
	prefixEscapes        rune
	dollarQuotes         bool
	escapeOutside        bool
	runnableComments     bool
	substitutions        bool
	sqlServerIdentifiers bool
	keys                 bool
	backtickIdentifiers  bool
}

var (
	ansiSQL = lexer{dashComments: true, blockComments: true}
	pgSQL   = lexer{dashComments: true, blockComments: true, nestedBlocks: true, prefixEscapes: 'E', dollarQuotes: true}
	mySQL   = lexer{dashComments: true, dashNeedsSpace: true, blockComments: true, hash: hashAnywhere, doubleStrings: true, singleEscapes: true, doubleEscapes: true, runnableComments: true}
	sqlite  = lexer{dashComments: true, blockComments: true, sqlServerIdentifiers: true, backtickIdentifiers: true}
	mssql   = lexer{dashComments: true, blockComments: true, nestedBlocks: true, sqlServerIdentifiers: true}
	posixSH = lexer{hash: hashWordStart, doubleStrings: true, doubleEscapes: true, escapeOutside: true, substitutions: true}
	bashSH  = lexer{hash: hashWordStart, doubleStrings: true, doubleEscapes: true, prefixEscapes: '$', escapeOutside: true, substitutions: true}
	yamlLx  = lexer{hash: hashWordStart, doubleStrings: true, doubleEscapes: true, keys: true}
	jsonLx  = lexer{doubleStrings: true, doubleEscapes: true, keys: true}
	plainLx = lexer{doubleStrings: true, doubleEscapes: true}
)

func computeLiterals(text []rune, language string) []bool {
	lang := strings.ToLower(language)
	var dialects []lexer
	switch lang {
	case "sql":
		dialects = []lexer{ansiSQL, pgSQL, mySQL, mssql, sqlite}
	case "sh", "bash", "shell":
		dialects = []lexer{posixSH, bashSH}
	case "yaml", "yml":
		dialects = []lexer{yamlLx}
	case "json", "http":
		dialects = []lexer{jsonLx}
	default:
		dialects = []lexer{plainLx}
	}

	var in []bool
	for _, lx := range dialects {
		one := lexLiterals(text, lx)
		if in == nil {
			in = one
		} else {
			for i := range in {
				in[i] = in[i] && one[i]
			}
		}
	}
	return in
}

func lexLiterals(text []rune, lx lexer) []bool {
	n := len(text)
	in := make([]bool, n)
	i := 0
	for i < n {
		c := text[i]
		var next rune
		if i+1 < n {
			next = text[i+1]
		}
		switch {
		case lx.escapeOutside && c == '\\':
			i += 2
		case lx.dashComments && c == '-' && next == '-' &&
			(!lx.dashNeedsSpace || i+2 >= n || unicode.IsSpace(text[i+2])):
			i = endOfLine(text, i)
		case c == '#' && (lx.hash == hashAnywhere ||
			(lx.hash == hashWordStart && (i == 0 || unicode.IsSpace(text[i-1])))):
			i = endOfLine(text, i)
		case lx.runnableComments && c == '/' && next == '*' && i+2 < n && text[i+2] == '!':
			i += 3
		case lx.blockComments && c == '/' && next == '*':
			i = endOfBlock(text, i, lx.nestedBlocks)
		case lx.dollarQuotes && c == '$' && dollarTagLen(text, i) > 0:
			tagLen := dollarTagLen(text, i)
			tag := text[i : i+tagLen]
			closeIdx := findRuneSlice(text, tag, i+tagLen)
			if closeIdx < 0 {
				return in
			}
			for k := i + tagLen; k < closeIdx; k++ {
				in[k] = true
			}
			i = closeIdx + tagLen
		case lx.sqlServerIdentifiers && (c == '[' || c == '"'):
			closeChar := '"'
			if c == '[' {
				closeChar = ']'
			}
			i = endOfIdentifier(text, i, closeChar)
		case lx.backtickIdentifiers && c == '`':
			i = endOfIdentifier(text, i, '`')
		case c == '\'' || (c == '"' && lx.doubleStrings):
			escapes := lx.doubleEscapes
			if c == '\'' {
				escapes = lx.singleEscapes || hasPrefixRune(text, i, lx.prefixEscapes)
			}
			j := i + 1
			for j < n && text[j] != c {
				if c == '"' && lx.substitutions && isSubstitution(text, j) {
					for k := i + 1; k < j; k++ {
						in[k] = true
					}
					return in
				}
				if escapes && text[j] == '\\' {
					j += 2
				} else {
					j++
				}
			}
			if j >= n {
				return in
			}
			if !lx.keys || !isKeyEnd(text, j+1) {
				for k := i + 1; k < j; k++ {
					in[k] = true
				}
			}
			i = j + 1
		default:
			i++
		}
	}
	return in
}

func endOfIdentifier(text []rune, from int, closeChar rune) int {
	i := from + 1
	for i < len(text) {
		ch := text[i]
		i++
		if ch == closeChar {
			if i < len(text) && text[i] == closeChar {
				i++
			} else {
				return i
			}
		}
	}
	return len(text)
}

func isSubstitution(text []rune, at int) bool {
	c := text[at]
	var next rune
	if at+1 < len(text) {
		next = text[at+1]
	}
	return c == '`' || (c == '$' && (next == '(' || next == '{'))
}

func endOfLine(text []rune, from int) int {
	for i := from; i < len(text); i++ {
		if text[i] == '\n' {
			return i
		}
	}
	return len(text)
}

func endOfBlock(text []rune, from int, nested bool) int {
	depth := 0
	i := from
	for i+1 < len(text) {
		if text[i] == '/' && text[i+1] == '*' && (nested || depth == 0) {
			depth++
			i += 2
		} else if text[i] == '*' && text[i+1] == '/' {
			depth--
			if depth == 0 {
				return i + 2
			}
			i += 2
		} else {
			i++
		}
	}
	return len(text)
}

func dollarTagLen(text []rune, at int) int {
	if at > 0 {
		prev := text[at-1]
		if unicode.IsLetter(prev) || unicode.IsDigit(prev) || prev == '_' || prev == '$' {
			return 0
		}
	}
	j := at + 1
	for j < len(text) && (unicode.IsLetter(text[j]) || text[j] == '_' || (j > at+1 && unicode.IsDigit(text[j]))) {
		j++
	}
	if j < len(text) && text[j] == '$' {
		return j - at + 1
	}
	return 0
}

func findRuneSlice(haystack, needle []rune, from int) int {
	limit := len(haystack) - len(needle)
	for i := from; i <= limit; i++ {
		match := true
		for j := range needle {
			if haystack[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func hasPrefixRune(text []rune, at int, prefix rune) bool {
	if prefix == 0 || at == 0 || unicode.ToUpper(text[at-1]) != prefix {
		return false
	}
	if at == 1 {
		return true
	}
	prev := text[at-2]
	return !(unicode.IsLetter(prev) || unicode.IsDigit(prev) || prev == '_')
}

func isKeyEnd(text []rune, from int) bool {
	i := from
	for i < len(text) && (text[i] == ' ' || text[i] == '\t') {
		i++
	}
	return i < len(text) && text[i] == ':'
}

// ── Invisible Character Classification ──────────────────────────────────────────────────────────

// IsInvisible reports whether cp is inherently invisible/hidden.
func IsInvisible(cp rune) bool {
	if cp == '\n' {
		return false
	}
	if cp >= 0xD800 && cp <= 0xDFFF {
		return true // surrogate
	}
	if IsDefaultIgnorable(cp) || cp == 0x2800 {
		return true
	}
	if unicode.Is(unicode.Cc, cp) || unicode.Is(unicode.Cf, cp) ||
		unicode.Is(unicode.Zl, cp) || unicode.Is(unicode.Zp, cp) ||
		(unicode.Is(unicode.Zs, cp) && cp != ' ') ||
		unicode.Is(unicode.Co, cp) || unicode.Is(unicode.Cs, cp) {
		return true
	}
	// Check unassigned (Cn): not in any assigned General Category.
	if !unicode.In(cp, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z,
		unicode.Cc, unicode.Cf, unicode.Co, unicode.Cs) {
		return true
	}
	return false
}

func isInvisibleWithBase(cp, base rune) bool {
	if cp == 0xFE0E || cp == 0xFE0F {
		return base < 0 || !unicode.Is(unicode.So, base)
	}
	if IsInvisible(cp) {
		return true
	}
	return isMark(cp) && (base < 0 || !(unicode.IsLetter(base) || unicode.IsDigit(base)))
}

func isMark(cp rune) bool {
	return unicode.Is(unicode.Mn, cp) || unicode.Is(unicode.Me, cp) || unicode.Is(unicode.Mc, cp)
}

// IsDefaultIgnorable matches Unicode Default_Ignorable_Code_Point (4,174 code points).
func IsDefaultIgnorable(cp rune) bool {
	return cp == 0x00AD || cp == 0x034F || cp == 0x061C ||
		(cp >= 0x115F && cp <= 0x1160) ||
		(cp >= 0x17B4 && cp <= 0x17B5) ||
		(cp >= 0x180B && cp <= 0x180F) ||
		(cp >= 0x200B && cp <= 0x200F) ||
		(cp >= 0x202A && cp <= 0x202E) ||
		(cp >= 0x2060 && cp <= 0x206F) ||
		cp == 0x3164 ||
		(cp >= 0xFE00 && cp <= 0xFE0F) ||
		cp == 0xFEFF ||
		cp == 0xFFA0 ||
		(cp >= 0xFFF0 && cp <= 0xFFF8) ||
		(cp >= 0x1BCA0 && cp <= 0x1BCA3) ||
		(cp >= 0x1D173 && cp <= 0x1D17A) ||
		(cp >= 0xE0000 && cp <= 0xE0FFF)
}

// ── Confusables & Look-Alikes (UTS #39) ─────────────────────────────────────────────────────────

var lookAlikes = map[rune]struct{}{
	0x0405: {}, 0x0406: {}, 0x0408: {}, 0x0410: {}, 0x0412: {}, 0x0415: {}, 0x041A: {}, 0x041C: {},
	0x041D: {}, 0x041E: {}, 0x0420: {}, 0x0421: {}, 0x0422: {}, 0x0423: {}, 0x0425: {}, 0x0430: {},
	0x0435: {}, 0x043E: {}, 0x0440: {}, 0x0441: {}, 0x0443: {}, 0x0445: {}, 0x0455: {}, 0x0456: {},
	0x0458: {}, 0x04AE: {}, 0x04AF: {}, 0x04BA: {}, 0x04BB: {}, 0x04C0: {}, 0x04CF: {}, 0x0500: {},
	0x0501: {}, 0x051A: {}, 0x051B: {}, 0x051C: {}, 0x051D: {},
	0x0391: {}, 0x0392: {}, 0x0395: {}, 0x0396: {}, 0x0397: {}, 0x0399: {}, 0x039A: {}, 0x039C: {},
	0x039D: {}, 0x039F: {}, 0x03A1: {}, 0x03A4: {}, 0x03A5: {}, 0x03A7: {}, 0x03B1: {}, 0x03B3: {},
	0x03B9: {}, 0x03BA: {}, 0x03BD: {}, 0x03BF: {}, 0x03C1: {}, 0x03C5: {}, 0x03C7: {}, 0x03C9: {},
	0x03F2: {}, 0x03F3: {}, 0x03F9: {},
	0x0566: {}, 0x0570: {}, 0x0578: {}, 0x057D: {}, 0x0585: {},
	0x017F: {}, 0x01C0: {}, 0x0237: {}, 0x0251: {}, 0x0261: {}, 0x0269: {}, 0x026A: {}, 0x0274: {},
	0x0280: {}, 0x028F: {}, 0x029F: {},
}

// IsLookAlike reports whether cp is a non-ASCII letter visually confusable with ASCII.
func IsLookAlike(cp rune) bool {
	if cp < 0x80 || (cp >= 0xD800 && cp <= 0xDFFF) {
		return false
	}
	if _, ok := lookAlikes[cp]; ok {
		return true
	}
	if (cp >= 0x13A0 && cp <= 0x13F5) || (cp >= 0xAB70 && cp <= 0xABBF) || (cp >= 0x1D00 && cp <= 0x1D2B) {
		return true
	}
	folded := norm.NFKC.String(string(cp))
	if folded == "" {
		return false
	}
	for _, r := range folded {
		if r >= 0x80 || !(unicode.IsLetter(r) || unicode.IsDigit(r)) {
			return false
		}
	}
	return true
}

func computeLiteralLookAlikes(text []rune, literal []bool) []bool {
	out := make([]bool, len(text))
	i := 0
	for i < len(text) {
		if !literal[i] {
			i++
			continue
		}
		start := i
		all := true
		for i < len(text) && literal[i] {
			c := text[i]
			if unicode.IsLetter(c) && c >= 0x80 && !IsLookAlike(c) {
				all = false
			}
			i++
		}
		markLookAlikeWords(text, start, i, all, out)
	}
	return out
}

func markLookAlikeWords(text []rune, from, to int, all bool, out []bool) {
	i := from
	for i < to {
		runEnd := i
		asciiRun := false
		for runEnd < to && !unicode.IsSpace(text[runEnd]) {
			c := text[runEnd]
			if c < 0x80 && unicode.IsLetter(c) {
				asciiRun = true
			}
			runEnd++
		}
		for i < runEnd {
			start := i
			ascii := false
			onlyLookAlikes := true
			for i < runEnd && isWordPart(text[i]) {
				c := text[i]
				if unicode.IsLetter(c) {
					if c < 0x80 {
						ascii = true
					} else if !IsLookAlike(c) {
						onlyLookAlikes = false
					}
				}
				i++
			}
			suspect := all || ascii || (onlyLookAlikes && asciiRun)
			for j := start; j < i; j++ {
				out[j] = suspect && IsLookAlike(text[j])
			}
			if i == start {
				i++
			}
		}
		for i < to && unicode.IsSpace(text[i]) {
			i++
		}
	}
}

func isWordPart(cp rune) bool {
	return unicode.IsLetter(cp) || unicode.IsDigit(cp) || cp == '_' || isMark(cp)
}

func trailingSpacesStart(text []rune) int {
	end := len(text)
	for end > 0 && text[end-1] == ' ' {
		end--
	}
	return end
}

func isTrailing(text []rune, at, lastLineTrailing int) bool {
	if at >= lastLineTrailing {
		return true
	}
	j := at
	for j < len(text) && text[j] == ' ' {
		j++
	}
	return j < len(text) && (text[j] == '\n' || text[j] == '\r')
}
