package mongodb

import (
	"bytes"
	"encoding/binary"
	"math"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/worker"
	"go.mongodb.org/mongo-driver/v2/bson"
)

const (
	// maxNesting is how deep a reply document may nest, in embedded documents
	// and arrays below its top level. MongoDB stores documents of at most 100
	// levels and by default refuses any BSON nested deeper than 200, so replies
	// that carry stored documents, query plans or pipelines fit. The decoder
	// recurses with about 1 KB of stack per level. Workers run with Go's
	// default 1e9-byte maximum stack, of which 512 MiB is usable because
	// stacks grow by doubling, so about 500,000 levels, a reply of about
	// 4 MB, overflow it: that is fatal and ends every call the worker serves.
	// Tests use an 8 MiB stack to catch a regression cheaply.
	maxNesting = 200
	// maxElements caps the fields and array items of a document that GRAI
	// decodes, all levels counted. Decoding allocates 186 to 338 bytes per
	// element depending on its type (null to code with scope), so one document
	// at the cap allocates at most about 85 MiB and holds 9 to 23 MiB, where a
	// 16 MiB reply of nulls would allocate 1.5 GB. This caps one document, not
	// a call: rows that GRAI reads field by field are never decoded whole and
	// have no element cap.
	maxElements = 1 << 18
	// maxText is the most bytes kept of a server string that a test or a
	// description returns, such as a version, a replica set name or a role.
	// Real ones are under 256 bytes.
	maxText = 1024
	// maxListed caps the roles and privilege scopes a test lists. The
	// permission level still counts every privilege.
	maxListed = 100
)

var errNested = worker.PublicError("MongoDB sent a document nested more than 200 levels deep. GRAI does not read it.")
var errWide = worker.PublicError("MongoDB sent a document with more than 262,144 fields and array items, more than GRAI reads.")
var errMalformed = worker.PublicError("MongoDB sent a malformed document.")
var errKeys = worker.PublicError("MongoDB sent index keys with more than 262,144 fields and array items in all, more than GRAI reads.")

// unmarshal checks a reply document before decoding it. The driver checks
// only the outer length of a reply, the decoder recurses once per nesting
// level, and the driver's own Decode allocates whatever length an embedded
// string claims before reading it.
func unmarshal(raw bson.Raw, doc *bson.D) error {
	if err := checkDoc(raw); err != nil {
		return err
	}
	return bson.Unmarshal(raw, doc)
}

// refused reports whether GRAI refused the reply. Those refusals keep their
// own message where a failed command reports errRead.
func refused(err error) bool {
	return err == errNested || err == errWide || err == errMalformed || err == errKeys
}

func readErr(err error) error {
	if refused(err) {
		return err
	}
	return errRead
}

// checkDoc checks a document that GRAI decodes whole.
func checkDoc(b []byte) error {
	_, err := walk(b, maxElements, nil)
	return err
}

// checkRow checks a cursor row that GRAI reads field by field and never
// decodes whole, so the element cap does not apply. Malformed and
// over-nested rows are still refused.
func checkRow(b []byte) error {
	_, err := walk(b, math.MaxInt, nil)
	return err
}

// walk checks a raw BSON document with its own stack, so nesting costs it no
// recursion. It refuses nesting beyond maxNesting, more than limit elements,
// unknown types, and any length that leaves its enclosing document, and
// returns the number of elements, all levels counted. When top is set, walk
// passes it the name and type of each top-level element, possibly of a
// document it then refuses.
func walk(b []byte, limit int, top func(name []byte, kind byte)) (int, error) {
	size := i32(b, 0, len(b))
	if size < 5 || size > len(b) || b[size-1] != 0 {
		return 0, errMalformed
	}
	// ends holds the offset of the closing zero of each open document.
	ends := append(make([]int, 0, 16), size-1)
	elements := 0
	for i := 4; ; {
		end := ends[len(ends)-1]
		if i == end {
			if ends = ends[:len(ends)-1]; len(ends) == 0 {
				return elements, nil
			}
			i++
			continue
		}
		kind := b[i]
		key := bytes.IndexByte(b[i+1:end], 0)
		if key < 0 {
			return 0, errMalformed
		}
		if elements++; elements > limit {
			return 0, errWide
		}
		if top != nil && len(ends) == 1 {
			top(b[i+1:i+1+key], kind)
		}
		i += key + 2
		n := -1 // bytes of the value, or -1 when they cannot be read
		switch kind {
		case 0x06, 0x0A, 0x7F, 0xFF: // undefined, null, max key, min key
			n = 0
		case 0x08: // boolean
			n = 1
		case 0x10: // int32
			n = 4
		case 0x01, 0x09, 0x11, 0x12: // double, date, timestamp, int64
			n = 8
		case 0x07: // ObjectID
			n = 12
		case 0x13: // decimal128
			n = 16
		case 0x02, 0x0D, 0x0E: // string, JavaScript, symbol
			n = textLen(b, i, end)
		case 0x0C: // DBPointer: a string, then an ObjectID
			if n = textLen(b, i, end); n >= 0 {
				n += 12
			}
		case 0x05: // binary: length, subtype, data
			if l := i32(b, i, end); l >= 0 {
				n = 5 + l
				// For an old binary value (subtype 2) longer than 4 bytes,
				// the decoder reads the first four data bytes as the data's
				// length and then only that many bytes, as bson's
				// valueReader.ReadBinary does. Unless that length is l-4, it
				// would read bytes this walk skipped as fields, or read on
				// into the next element. Drivers write only l-4. At worst
				// b[i+4] is the enclosing document's closing zero, and i32
				// checks its own bounds.
				if l > 4 && b[i+4] == 2 && i32(b, i+5, end) != l-4 {
					return 0, errMalformed
				}
			}
		case 0x0B: // regular expression: pattern and options as C strings
			if p := bytes.IndexByte(b[i:end], 0); p >= 0 {
				if o := bytes.IndexByte(b[i+p+1:end], 0); o >= 0 {
					n = p + o + 2
				}
			}
		case 0x03, 0x04: // embedded document or array
			n = i32(b, i, end)
			if n < 5 || n > end-i || b[i+n-1] != 0 {
				return 0, errMalformed
			}
			if len(ends) > maxNesting {
				return 0, errNested
			}
			ends = append(ends, i+n-1)
			i += 4
			continue
		case 0x0F: // code with scope: total length, code string, scope document
			total := i32(b, i, end)
			if total > end-i {
				return 0, errMalformed
			}
			code := textLen(b, i+4, i+total)
			scope := i + 4 + code
			rest := i + total - scope
			if code < 0 || rest < 5 || i32(b, scope, i+total) != rest || b[i+total-1] != 0 {
				return 0, errMalformed
			}
			if len(ends) > maxNesting {
				return 0, errNested
			}
			ends = append(ends, i+total-1)
			i = scope + 4
			continue
		default:
			return 0, errMalformed
		}
		if n < 0 || n > end-i {
			return 0, errMalformed
		}
		i += n
	}
}

// i32 reads the little-endian int32 at b[i:], or returns -1 when fewer than
// four bytes remain before end.
func i32(b []byte, i, end int) int {
	if end-i < 4 {
		return -1
	}
	return int(int32(binary.LittleEndian.Uint32(b[i:])))
}

// textLen returns the size of the BSON string at b[i:], its length prefix
// included, or -1 when it does not end with a zero byte before end.
func textLen(b []byte, i, end int) int {
	l := i32(b, i, end)
	if l < 1 || l > end-i-4 || b[i+3+l] != 0 {
		return -1
	}
	return 4 + l
}

// clip keeps at most maxText bytes of a server string, cut at a character
// boundary and marked with an ellipsis. The concatenation copies, so a clipped
// string never holds the decoded reply in memory.
func clip(s string) string {
	return clipBytes(s, maxText)
}

// clipBytes keeps at most n bytes of s, as clip does for maxText.
func clipBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n - len("…")
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// text returns a server value as a clipped string, or nil when it is absent or
// is not a string, which no real server sends where GRAI reads one.
func text(v any) any {
	if s, ok := v.(string); ok {
		return clip(s)
	}
	return nil
}

// rowText returns a top-level string field of a raw row, clipped, or "" when
// it is absent or not a string. The string is a copy, so keeping it never
// keeps the reply.
func rowText(row bson.Raw, key string) string {
	s, _ := row.Lookup(key).StringValueOK()
	return clip(s)
}

// rowNumber returns a top-level numeric field of a raw row as number does for
// a decoded one, or 0 when it is absent or not a number.
func rowNumber(row bson.Raw, key string) int64 {
	v := row.Lookup(key)
	if n, ok := v.Int32OK(); ok {
		return int64(n)
	}
	if n, ok := v.Int64OK(); ok {
		return n
	}
	if f, ok := v.DoubleOK(); ok {
		return int64(f)
	}
	return 0
}

// listing keeps the first maxListed distinct entries of a list a server
// controls, such as roles or privilege scopes.
type listing struct {
	items []string
	seen  map[[2]string]bool
	more  bool
}

// add lists a+sep+b once. The separator is the same for every entry of a
// list, so the key leaves it out. The parts are joined only for an entry that
// is kept, so a repeated entry costs no copy.
func (l *listing) add(a, sep, b string) {
	key := [2]string{a, b}
	switch {
	case l.seen[key]:
	case len(l.items) == maxListed:
		l.more = true
	default:
		if l.seen == nil {
			l.seen = map[[2]string]bool{}
		}
		l.seen[key] = true
		l.items = append(l.items, clip(a+sep+b))
	}
}

// list returns the entries, ending with an ellipsis when some were left out.
func (l *listing) list() []string {
	out := append([]string{}, l.items...)
	if l.more {
		out = append(out, "…")
	}
	return out
}
