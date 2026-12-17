package mask

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

const (
	// MinTaintLength is the shortest secret form tracked by Taint.
	MinTaintLength = 4
	// MinCutPrefix is the shortest prefix of a form masked before a CutMark (…‹).
	MinCutPrefix = 8
)

type jsonEscapeStyle struct {
	asciiOnly   bool
	upperHex    bool
	escapeSlash bool
	htmlChars   string
}

var jsonEscapeStyles = []jsonEscapeStyle{
	{false, true, false, ""},                  // minimal (Jackson, JSON.stringify)
	{true, false, false, ""},                  // ensure_ascii (Python json.dumps)
	{true, true, false, ""},                   // ESCAPE_NON_ASCII (Jackson)
	{false, true, true, ""},                   // escaped slash
	{true, false, true, ""},                   // json_encode (PHP)
	{false, false, false, "<>&\u2028\u2029"},  // HTML-safe (Go encoding/json)
	{false, false, false, "<>&='"},            // HTML-safe (Gson)
}

const (
	rfc3986Kept      = "-._~"
	uriComponentKept = "-._~!*'()"
	javaURLKept      = "-._*"
	upperHexChars    = "0123456789ABCDEF"
)

// Taint holds all secret values resolved or derived during a single call in every
// common encoding (raw, case variants, reversed, Base64/Base64url across all 3 byte
// alignments, hex, URL encodings, JSON escape styles, user:password Basic).
// Safe for concurrent use. Call Clear() when the call ends to zero buffers.
type Taint struct {
	mu    sync.RWMutex
	forms [][]byte // UTF-8 byte slices, longest first after rebuild
	index *taintIndex
}

type taintIndex struct {
	sorted [][]byte
	ascii  [128][][]byte
	second [128]uint64
	other  map[byte][][]byte
}

var emptyTaintIndex = &taintIndex{}

// NewTaint creates an empty per-call Taint set.
func NewTaint() *Taint {
	return &Taint{index: emptyTaintIndex}
}

// Add registers a text secret and all of its derived encodings.
func (t *Taint) Add(value string) {
	if t == nil || len([]rune(value)) < MinTaintLength {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	t.addStringForm(value)
	t.addStringForm(strings.ToUpper(value))
	t.addStringForm(strings.ToLower(value))
	t.addStringForm(reverseRunes(value))

	raw := []byte(value)
	defer zeroSlice(raw)

	t.addByteEncodings(raw)
	t.addPercentEitherCase(percentEncode(raw, rfc3986Kept, "%20"))
	t.addPercentEitherCase(percentEncode(raw, rfc3986Kept, "+"))
	t.addPercentEitherCase(percentEncode(raw, uriComponentKept, "%20"))
	t.addPercentEitherCase(percentEncode(raw, javaURLKept, "+"))
	t.addPercentEitherCase(percentEncode(raw, javaURLKept, "%20"))

	for _, style := range jsonEscapeStyles {
		t.addStringForm(jsonEscaped(value, style))
	}
	t.rebuildLocked()
}

// AddBytes registers a raw binary secret (Base64, Base64url across 3 alignments, hex).
func (t *Taint) AddBytes(data []byte) {
	if t == nil || len(data) < MinTaintLength {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	t.addByteEncodings(data)
	t.rebuildLocked()
}

// AddLogin registers password via Add and also Base64(username + ":" + password).
func (t *Taint) AddLogin(username, password string) {
	if t == nil {
		return
	}
	t.Add(password)
	if username == "" || len([]rune(password)) < MinTaintLength {
		return
	}
	pair := []byte(username + ":" + password)
	defer zeroSlice(pair)

	t.mu.Lock()
	defer t.mu.Unlock()
	t.addStringForm(base64.RawStdEncoding.EncodeToString(pair))
	t.rebuildLocked()
}

func (t *Taint) addByteEncodings(raw []byte) {
	t.addStringForm(base64.RawStdEncoding.EncodeToString(raw))
	t.addStringForm(base64.RawURLEncoding.EncodeToString(raw))
	for offset := 0; offset < 3; offset++ {
		t.addBytesForm(base64Groups(base64.RawStdEncoding, raw, offset))
		t.addBytesForm(base64Groups(base64.RawURLEncoding, raw, offset))
	}
	hexLower := make([]byte, hex.EncodedLen(len(raw)))
	hex.Encode(hexLower, raw)
	hexUpper := bytes.ToUpper(hexLower)
	t.addBytesForm(hexLower)
	t.addBytesForm(hexUpper)
}

func (t *Taint) addPercentEitherCase(upper []byte) {
	lower := make([]byte, len(upper))
	copy(lower, upper)
	for i := 0; i+2 < len(lower); i++ {
		if lower[i] == '%' {
			lower[i+1] = toLowerASCII(lower[i+1])
			lower[i+2] = toLowerASCII(lower[i+2])
			i += 2
		}
	}
	t.addBytesForm(upper)
	t.addBytesForm(lower)
}

func (t *Taint) addStringForm(s string) {
	if len(s) < MinTaintLength {
		return
	}
	b := []byte(s)
	t.addBytesForm(b)
}

func (t *Taint) addBytesForm(form []byte) {
	if len(form) < MinTaintLength || utf8.RuneCount(form) < MinTaintLength {
		zeroSlice(form)
		return
	}
	for _, existing := range t.forms {
		if bytes.Equal(existing, form) {
			zeroSlice(form)
			return
		}
	}
	t.forms = append(t.forms, form)
}

func (t *Taint) rebuildLocked() {
	sorted := make([][]byte, len(t.forms))
	copy(sorted, t.forms)
	sort.Slice(sorted, func(i, j int) bool {
		return len(sorted[i]) > len(sorted[j])
	})

	idx := &taintIndex{sorted: sorted}
	var other map[byte][][]byte
	for _, f := range sorted {
		first := f[0]
		if first < 128 {
			idx.ascii[first] = append(idx.ascii[first], f)
			idx.second[first] |= 1 << (f[1] & 63)
		} else {
			if other == nil {
				other = make(map[byte][][]byte)
			}
			other[first] = append(other[first], f)
		}
	}
	idx.other = other
	t.index = idx
}

// IsEmpty reports whether no secret forms are tracked.
func (t *Taint) IsEmpty() bool {
	if t == nil {
		return true
	}
	t.mu.RLock()
	empty := len(t.index.sorted) == 0
	t.mu.RUnlock()
	return empty
}

// FormCount returns how many unique encoded forms are currently tracked.
func (t *Taint) FormCount() int {
	if t == nil {
		return 0
	}
	t.mu.RLock()
	n := len(t.index.sorted)
	t.mu.RUnlock()
	return n
}

func (t *Taint) snapshot() *taintIndex {
	if t == nil {
		return emptyTaintIndex
	}
	t.mu.RLock()
	idx := t.index
	t.mu.RUnlock()
	return idx
}

// OccursIn reports whether any tainted form appears as a substring of text.
func (t *Taint) OccursIn(text string) bool {
	idx := t.snapshot()
	n := len(text)
	if len(idx.sorted) == 0 || n < MinTaintLength {
		return false
	}
	for i := 0; i+1 < n; i++ {
		c0, c1 := text[i], text[i+1]
		var cands [][]byte
		if c0 < 128 {
			if idx.second[c0]&(1<<(c1&63)) == 0 {
				continue
			}
			cands = idx.ascii[c0]
		} else if idx.other != nil {
			cands = idx.other[c0]
		}
		for _, form := range cands {
			if i+len(form) <= n && matchesAt(text, i, form) {
				return true
			}
		}
	}
	return false
}

// CutPrefix finds the longest byte length before end in text that is a proper prefix
// of at least MinCutPrefix runes (and bytes) of any tainted form.
func (t *Taint) CutPrefix(text string, end int) int {
	idx := t.snapshot()
	if len(idx.sorted) == 0 || end < MinCutPrefix {
		return 0
	}
	longest := 0
	for _, form := range idx.sorted {
		maxLen := len(form) - 1
		if end < maxLen {
			maxLen = end
		}
		for length := maxLen; length > longest && length >= MinCutPrefix; length-- {
			if !utf8.RuneStart(form[length]) {
				continue
			}
			if utf8.RuneCount(form[:length]) < MinCutPrefix {
				break
			}
			if matchesBytes(text[end-length:end], form[:length]) {
				longest = length
				break
			}
		}
	}
	return longest
}

// Clear zeroes every tracked secret form buffer and resets the taint.
func (t *Taint) Clear() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, f := range t.forms {
		zeroSlice(f)
	}
	t.forms = nil
	t.index = emptyTaintIndex
}

func matchesAt(text string, at int, form []byte) bool {
	for j := 0; j < len(form); j++ {
		if text[at+j] != form[j] {
			return false
		}
	}
	return true
}

func matchesBytes(s string, b []byte) bool {
	if len(s) != len(b) {
		return false
	}
	for i := 0; i < len(b); i++ {
		if s[i] != b[i] {
			return false
		}
	}
	return true
}

func base64Groups(enc *base64.Encoding, raw []byte, offset int) []byte {
	shifted := make([]byte, offset+len(raw))
	copy(shifted[offset:], raw)
	defer zeroSlice(shifted)

	encoded := enc.EncodeToString(shifted)
	groups := len(shifted) / 3
	from := 0
	switch offset {
	case 1:
		from = 2
	case 2:
		from = 3
	}
	to := groups * 4
	if to <= from {
		return nil
	}
	return []byte(encoded[from:to])
}

func percentEncode(raw []byte, kept, space string) []byte {
	out := make([]byte, 0, len(raw)*3)
	for _, b := range raw {
		switch {
		case b == ' ':
			out = append(out, space...)
		case isASCIIAlnum(b) || strings.IndexByte(kept, b) >= 0:
			out = append(out, b)
		default:
			out = append(out, '%', upperHexChars[b>>4], upperHexChars[b&0x0f])
		}
	}
	return out
}

func jsonEscaped(value string, style jsonEscapeStyle) string {
	var out strings.Builder
	out.Grow(len(value) + 8)
	for _, r := range value {
		switch r {
		case '"':
			out.WriteString(`\"`)
		case '\\':
			out.WriteString(`\\`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '\t':
			out.WriteString(`\t`)
		case '\b':
			out.WriteString(`\b`)
		case '\f':
			out.WriteString(`\f`)
		case '/':
			if style.escapeSlash {
				out.WriteString(`\/`)
			} else {
				out.WriteByte('/')
			}
		default:
			if r < 0x20 || (style.asciiOnly && r > 0x7e) || strings.ContainsRune(style.htmlChars, r) {
				if r <= 0xFFFF {
					if style.upperHex {
						fmt.Fprintf(&out, `\u%04X`, r)
					} else {
						fmt.Fprintf(&out, `\u%04x`, r)
					}
				} else {
					// Surrogate pair for supplementary code points.
					cp := r - 0x10000
					hi := 0xD800 + (cp >> 10)
					lo := 0xDC00 + (cp & 0x3FF)
					if style.upperHex {
						fmt.Fprintf(&out, `\u%04X\u%04X`, hi, lo)
					} else {
						fmt.Fprintf(&out, `\u%04x\u%04x`, hi, lo)
					}
				}
			} else {
				out.WriteRune(r)
			}
		}
	}
	return out.String()
}

func reverseRunes(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func toLowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + 32
	}
	return b
}

func zeroSlice(b []byte) {
	if len(b) == 0 {
		return
	}
	clear(b)
	runtime.KeepAlive(b)
}
