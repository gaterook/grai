package mask

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"math"
	"math/bits"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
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
	{false, true, false, ""},                 // minimal (Jackson, JSON.stringify)
	{true, false, false, ""},                 // ensure_ascii (Python json.dumps)
	{true, true, false, ""},                  // ESCAPE_NON_ASCII (Jackson)
	{false, true, true, ""},                  // escaped slash
	{true, false, true, ""},                  // json_encode (PHP)
	{false, false, false, "<>&\u2028\u2029"}, // HTML-safe (Go encoding/json)
	{false, false, false, "<>&='"},           // HTML-safe (Gson)
}

const (
	rfc3986Kept      = "-._~"
	uriComponentKept = "-._~!*'()"
	javaURLKept      = "-._*"
	upperHexChars    = "0123456789ABCDEF"
	lowerHexChars    = "0123456789abcdef"
)

// Taint holds all secret values resolved or derived during a single call in every
// common encoding (raw, case variants, reversed, Base64/Base64url across all 3 byte
// alignments, hex, URL encodings, JSON escape styles, user:password Basic).
// Safe for concurrent use. Call Clear() when the call ends to zero buffers.
type Taint struct {
	mu    sync.RWMutex
	forms [][]byte // UTF-8 byte slices, longest first after rebuild
	index *taintIndex
	// valueForms holds the forms of the value being added. Most encodings leave most values as
	// they are: dropping such copies at once keeps a Result's thousands of hidden values from
	// holding many times their size until the rebuild.
	valueForms [][]byte
}

type taintIndex struct {
	sorted [][]byte
	ascii  [128][][]byte
	second [128]uint64
	other  map[byte][][]byte
	quads  map[uint32]*formBucket // forms by their first 4 bytes; for large sets

	cutOnce sync.Once
	cut     *cutIndex // built by cuts when a text first holds a CutMark
	// cutState counts the searches that use the cut index, which holds hashes of the forms'
	// bytes, and has the cutRetired bit set once a newer index or Clear replaces this one. A
	// search under way must not lose its index, and an index no search can reach any more must
	// not keep the hashes until the call ends: the cut index is zeroed when the state becomes
	// exactly cutRetired, retired with no search counted.
	//
	// Why no search ever uses a zeroed cut index: every change of cutState is one atomic
	// operation that also tells what the state was or became, and leaveZeroes and retireZeroes
	// decide from that answer alone, never from a look at the state apart from the change they
	// decide on: a search may enter between the two. A search uses the index only between enter
	// and leave, and is counted all that time. enter counts it only by a compare-and-swap from a
	// state without cutRetired, so once retire has set the bit no search is counted again. A
	// search that loaded this index just before retire was either counted before retire's Or,
	// which then sees it and leaves the zeroing to the last search, or fails to enter and takes
	// the taint's index again, by then a newer one. After the bit is set the count only falls,
	// and the state becomes exactly cutRetired once: at retire's Or when no search is counted,
	// or at the leave of the last search. That one change zeroes the cut index, when every
	// search that was counted has left and none can enter.
	cutState atomicCutState
}

// cutRetired is the bit of taintIndex.cutState that retire sets; the bits below count searches.
const cutRetired = 1 << 63

// atomicCutState holds taintIndex.cutState. Each of its operations is one operation of an
// atomic.Uint64, after which testHookCutStep runs, so tests can run other searches and retire
// between any two operations on the state, and between the last one and the decision taken from
// it, wherever a change to the code puts them.
type atomicCutState struct{ v atomic.Uint64 }

func (s *atomicCutState) Load() uint64 {
	v := s.v.Load()
	afterCutStep()
	return v
}

func (s *atomicCutState) Store(v uint64) {
	s.v.Store(v)
	afterCutStep()
}

func (s *atomicCutState) Add(delta uint64) uint64 {
	v := s.v.Add(delta)
	afterCutStep()
	return v
}

func (s *atomicCutState) Or(mask uint64) uint64 {
	old := s.v.Or(mask)
	afterCutStep()
	return old
}

func (s *atomicCutState) CompareAndSwap(old, next uint64) bool {
	swapped := s.v.CompareAndSwap(old, next)
	afterCutStep()
	return swapped
}

// testHookCutStep, nil outside tests, runs after each operation on a cut index's state.
var testHookCutStep func()

func afterCutStep() {
	if testHookCutStep != nil {
		testHookCutStep()
	}
}

// quadForms is the form count from which a scan looks forms up by their first 4 bytes: one
// lookup per offset, however many values a set holds (a Result's hidden values can be
// thousands).
const quadForms = 256

// formBucket holds the forms that share their first 4 bytes in byte order, with the index of
// each form's longest proper prefix among them (-1 for none). Thousands of hidden values can
// share a long prefix, as tokens of one issuer do: a binary search keeps the cost of an offset
// near the length of one form rather than the sum of all of them.
type formBucket struct {
	forms  [][]byte
	parent []int32
}

func newFormBucket(forms [][]byte) *formBucket {
	slices.SortFunc(forms, bytes.Compare)
	parent := make([]int32, len(forms))
	// chain holds the forms that are prefixes of the current one, the longest last: a form's
	// prefixes come before it, and every form between a prefix and it starts with that prefix.
	var chain []int32
	for i, f := range forms {
		for len(chain) > 0 && !bytes.HasPrefix(f, forms[chain[len(chain)-1]]) {
			chain = chain[:len(chain)-1]
		}
		parent[i] = -1
		if len(chain) > 0 {
			parent[i] = chain[len(chain)-1]
		}
		chain = append(chain, int32(i))
	}
	return &formBucket{forms: forms, parent: parent}
}

// longest returns the length of the longest form t starts with, or 0. ok is false when b ran
// out first.
func (fb *formBucket) longest(t string, b *scanBudget) (n int, ok bool) {
	// The last form at or before t in byte order is t's longest form if t starts with it;
	// otherwise the longest is among that form's prefixes no longer than what the two share.
	at, common := -1, 0
	lo, hi := 0, len(fb.forms)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		f := fb.forms[mid]
		c := commonPrefix(t, f, b.limit())
		if !b.spend(c + 1) {
			return 0, false
		}
		if c == len(f) || c < len(t) && f[c] < t[c] {
			at, common = mid, c
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	for at >= 0 && len(fb.forms[at]) > common {
		at = int(fb.parent[at])
		if !b.spend(1) {
			return 0, false
		}
	}
	if at < 0 {
		return 0, true
	}
	return len(fb.forms[at]), true
}

// scanBudget bounds the byte comparisons a scan makes; a nil budget never runs out. Values a
// backend chooses can share long prefixes with a text it also chooses, and each offset of the
// text then compares up to the whole prefix: without a bound the cost is the text's length
// times the prefix's.
type scanBudget struct {
	left int
}

// limit returns how many bytes one comparison may still look at.
func (b *scanBudget) limit() int {
	if b == nil {
		return math.MaxInt
	}
	return b.left
}

// spend charges n comparisons and reports whether the budget covered them.
func (b *scanBudget) spend(n int) bool {
	if b == nil {
		return true
	}
	b.left -= n
	return b.left >= 0
}

// commonPrefix returns how many leading bytes s and f share, looking at no more than max.
func commonPrefix(s string, f []byte, max int) int {
	n := min(len(s), len(f), max)
	i := 0
	for i < n && s[i] == f[i] {
		i++
	}
	return i
}

var emptyTaintIndex = &taintIndex{}

// NewTaint creates an empty per-call Taint set.
func NewTaint() *Taint {
	return &Taint{index: emptyTaintIndex}
}

// Add registers a text secret and all of its derived encodings.
func (t *Taint) Add(value string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.addLocked(value) {
		t.rebuildLocked()
	}
}

// AddAll registers several text secrets as Add does, rebuilding the index once.
func (t *Taint) AddAll(values []string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	added := false
	for _, v := range values {
		added = t.addLocked(v) || added
	}
	if added {
		t.rebuildLocked()
	}
}

func (t *Taint) addLocked(value string) bool {
	if utf8.RuneCountInString(value) < MinTaintLength {
		return false
	}
	defer t.endValue()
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
	return true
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

// addBytesForm keeps form until rebuildLocked drops duplicates: comparing each new form
// with all others would be quadratic in the number of values. A copy of another form of the
// same value is dropped here.
func (t *Taint) addBytesForm(form []byte) {
	if len(form) < MinTaintLength || utf8.RuneCount(form) < MinTaintLength || slices.ContainsFunc(t.valueForms, func(f []byte) bool { return bytes.Equal(f, form) }) {
		zeroSlice(form)
		return
	}
	t.forms = append(t.forms, form)
	t.valueForms = append(t.valueForms, form)
}

// endValue forgets the forms of the value just added, or of the forms added since the last
// rebuild; they stay in forms.
func (t *Taint) endValue() {
	clear(t.valueForms)
	t.valueForms = t.valueForms[:0]
}

func (t *Taint) rebuildLocked() {
	t.endValue()
	// Longest first. Equal forms become neighbours, the older one first: an index a reader
	// still holds may point to it, so it stays and the newer copy is zeroed.
	sort.SliceStable(t.forms, func(i, j int) bool {
		a, b := t.forms[i], t.forms[j]
		if len(a) != len(b) {
			return len(a) > len(b)
		}
		return bytes.Compare(a, b) < 0
	})
	unique := t.forms[:0]
	for _, f := range t.forms {
		if n := len(unique); n > 0 && bytes.Equal(unique[n-1], f) {
			zeroSlice(f)
			continue
		}
		unique = append(unique, f)
	}
	clear(t.forms[len(unique):])
	t.forms = unique
	sorted := make([][]byte, len(unique))
	copy(sorted, unique)

	idx := &taintIndex{sorted: sorted}
	if len(sorted) >= quadForms {
		groups := make(map[uint32][][]byte)
		for _, f := range sorted {
			q := quadOf(f[0], f[1], f[2], f[3])
			groups[q] = append(groups[q], f)
		}
		idx.quads = make(map[uint32]*formBucket, len(groups))
		for q, forms := range groups {
			idx.quads[q] = newFormBucket(forms)
		}
	}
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
	old := t.index
	t.index = idx
	old.retire()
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

// cutSnapshot returns the current index for a search for cut-off secrets, counted as a search
// that uses it; the caller calls cutDone on it when the search ends. Until then the index
// keeps its cut index, whatever replaces it in the meantime (see taintIndex.cutState).
func (t *Taint) cutSnapshot() *taintIndex {
	return t.enterSearch(t.snapshot())
}

// enterSearch counts a search on idx, an index the taint held, or else on a newer one: retire
// may come between the load of idx and the count, and a retired index takes no more searches.
// It tries again only after an Add or Clear replaced the index it loaded.
func (t *Taint) enterSearch(idx *taintIndex) *taintIndex {
	for !idx.enter() {
		idx = t.snapshot()
	}
	return idx
}

// enter counts a search on idx unless idx is retired.
func (idx *taintIndex) enter() bool {
	for {
		s := idx.cutState.Load()
		if s&cutRetired != 0 {
			return false
		}
		if idx.cutState.CompareAndSwap(s, s+1) {
			return true
		}
	}
}

// cutDone ends a search cutSnapshot started.
func (idx *taintIndex) cutDone() {
	if idx.leave() {
		idx.zeroCuts()
	}
}

// leave ends a search on idx and reports whether it was the last search on a retired index,
// which then zeroes the cut index. The answer comes from the same atomic step that ends the
// search, never from a later look at the state.
func (idx *taintIndex) leave() bool {
	return leaveZeroes(idx.cutState.Add(^uint64(0)))
}

// leaveZeroes decides from s, the state leave's decrement returned, whether that leave ended
// the last search on a retired index: the cut index is zeroed then.
func leaveZeroes(s uint64) bool {
	return s == cutRetired
}

// retireZeroes decides from old, the state retire's Or returned, whether the index was retired
// with no search counted: the cut index is zeroed at once then. An index retired before keeps
// the decision its first retire or last search took.
func retireZeroes(old uint64) bool {
	return old == 0
}

// retire marks idx replaced; rebuildLocked and Clear call it when idx stops being the taint's
// index. Its cut index is zeroed now when no search uses it, or else by the last search when it
// ends. The shared empty index holds no forms and stands for every new or cleared taint: it is
// never retired, so searches always enter it, and nothing of it is ever zeroed.
func (idx *taintIndex) retire() {
	if idx == emptyTaintIndex {
		return
	}
	if retireZeroes(idx.cutState.Or(cutRetired)) {
		idx.zeroCuts()
	}
}

// zeroCuts zeroes the cut index; it runs once for each index, when no search uses it (see
// taintIndex.cutState). Taking cutOnce keeps a cut index from being built after, if none was.
func (idx *taintIndex) zeroCuts() {
	idx.cutOnce.Do(func() {})
	if idx.cut != nil {
		clear(idx.cut.places)
	}
}

// OccursIn reports whether any tainted form appears as a substring of text.
func (t *Taint) OccursIn(text string) bool {
	idx := t.snapshot()
	n := len(text)
	if len(idx.sorted) == 0 || n < MinTaintLength {
		return false
	}
	if idx.quads != nil {
		for i := 0; i+MinTaintLength <= n; i++ {
			if fb := idx.quads[quadOf(text[i], text[i+1], text[i+2], text[i+3])]; fb != nil {
				if found, _ := fb.longest(text[i:], nil); found > 0 {
					return true
				}
			}
		}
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

// spans returns where forms occur in s, as scan does without a bound.
func (idx *taintIndex) spans(s string) []spanRange {
	ranges, _ := idx.scan(s, nil)
	return ranges
}

// scan returns where forms occur in s, overlapping occurrences merged as replaceRanges merges
// them; ok is false when b ran out before the end of s. The longest form at an offset covers
// every occurrence that starts there, so these spans cover every occurrence of every form.
func (idx *taintIndex) scan(s string, b *scanBudget) (ranges []spanRange, ok bool) {
	if len(idx.sorted) == 0 {
		return nil, true
	}
	for i := 0; i+MinTaintLength <= len(s); i++ {
		if !b.spend(1) {
			return nil, false
		}
		n := 0
		if idx.quads != nil {
			if fb := idx.quads[quadOf(s[i], s[i+1], s[i+2], s[i+3])]; fb != nil {
				if n, ok = fb.longest(s[i:], b); !ok {
					return nil, false
				}
			}
		} else if n, ok = idx.longestSmall(s, i, b); !ok {
			return nil, false
		}
		if n == 0 {
			continue
		}
		// Merged as they are found: a text full of one short form would otherwise hold a span
		// for every offset.
		if last := len(ranges) - 1; last >= 0 && i < ranges[last].end {
			ranges[last].end = max(ranges[last].end, i+n)
		} else {
			ranges = append(ranges, spanRange{start: i, end: i + n})
		}
	}
	return ranges, true
}

// longestSmall returns the length of the longest form at offset i of s, or 0, in a set too
// small for quads; ok is false when b ran out first.
func (idx *taintIndex) longestSmall(s string, i int, b *scanBudget) (n int, ok bool) {
	var cands [][]byte
	if c := s[i]; c < 128 {
		if idx.second[c]&(1<<(s[i+1]&63)) == 0 {
			return 0, true
		}
		cands = idx.ascii[c]
	} else {
		cands = idx.other[c]
	}
	t := s[i:]
	for _, f := range cands { // longest first
		if len(f) > len(t) {
			continue
		}
		c := commonPrefix(t, f, b.limit())
		if !b.spend(c + 1) {
			return 0, false
		}
		if c == len(f) {
			return c, true
		}
	}
	return 0, true
}

func quadOf(a, b, c, d byte) uint32 {
	return uint32(a) | uint32(b)<<8 | uint32(c)<<16 | uint32(d)<<24
}

// cutWindow is how many bytes before a cut the cut index looks places up by. A cut follows at
// least MinCutPrefix runes, which take at least as many bytes.
const cutWindow = 8

var _ [MinCutPrefix - cutWindow]struct{} // MinCutPrefix >= cutWindow

// maxCutBytes bounds the bytes of the forms the cut index covers. The index takes 8 bytes for
// each of them: a per-call set holds a few secrets, far fewer bytes than this.
const maxCutBytes = 2 << 20

// cutIndex lists every place where a form may be cut before a CutMark: after at least
// MinCutPrefix runes, as utf8.RuneCount counts them, before the form's last byte, at the
// start of a rune. A backend chooses how many marks a text holds, so a mark looks up only the
// places whose cutWindow bytes before them hash as the text's do, rather than trying every
// length of every form.
type cutIndex struct {
	// places holds a key for each place, sorted: the hash of the cutWindow bytes before it,
	// then maxK minus its offset in the form, then the form's index in sorted. The places
	// of one hash thus come longest first.
	places         []uint64
	maxK           int
	kBits, idxBits uint
	over           bool // the forms hold more than maxCutBytes and have no index
}

// cuts returns the cut index, building it once.
func (idx *taintIndex) cuts() *cutIndex {
	idx.cutOnce.Do(func() { idx.cut = newCutIndex(idx.sorted) })
	return idx.cut
}

func newCutIndex(forms [][]byte) *cutIndex {
	total, maxK := 0, 0
	for _, f := range forms {
		total += len(f)
		maxK = max(maxK, len(f)-1)
	}
	if total > maxCutBytes {
		return &cutIndex{over: true}
	}
	// Within maxCutBytes, forms of at least MinTaintLength bytes need at most 21 bits for an
	// offset and 19 for an index, which leaves the hash 24 bits or more.
	c := &cutIndex{maxK: maxK, kBits: uint(bits.Len(uint(maxK))), idxBits: uint(bits.Len(uint(len(forms) - 1)))}
	places := make([]uint64, 0, total)
	for i, f := range forms {
		k, runes := 0, 0
		for runes < MinCutPrefix && k < len(f) {
			_, w := utf8.DecodeRune(f[k:])
			k += w
			runes++
		}
		for ; runes == MinCutPrefix && k < len(f); k++ {
			if utf8.RuneStart(f[k]) {
				places = append(places, c.key(cutHash(f[k-cutWindow:k]), k)|uint64(i))
			}
		}
	}
	slices.Sort(places)
	c.places = places
	return c
}

// key returns the part of a place's key that its window's hash and its offset k make.
func (c *cutIndex) key(hash uint64, k int) uint64 {
	low := c.kBits + c.idxBits
	return hash>>low<<low | uint64(c.maxK-k)<<c.idxBits
}

// cutHash hashes the cutWindow bytes of s.
func cutHash[T string | []byte](s T) uint64 {
	_ = s[cutWindow-1]
	x := uint64(s[0]) | uint64(s[1])<<8 | uint64(s[2])<<16 | uint64(s[3])<<24 |
		uint64(s[4])<<32 | uint64(s[5])<<40 | uint64(s[6])<<48 | uint64(s[7])<<56
	return x * 0x9E3779B97F4A7C15
}

// cutPrefix returns the byte length of the longest proper prefix of a form, at least
// MinCutPrefix runes long and cut at the start of a rune, that text[:end] ends with, or 0. ok
// is false when b ran out first or the forms are too large to index.
func (idx *taintIndex) cutPrefix(text string, end int, b *scanBudget) (n int, ok bool) {
	if len(idx.sorted) == 0 || end < MinCutPrefix {
		return 0, true
	}
	c := idx.cuts()
	if c == nil { // cleared before the index was built
		return 0, true
	}
	if c.over {
		return 0, false
	}
	// The first place of the text's hash no longer than end, then the others, shorter: the
	// first that matches is the longest.
	low := c.kBits + c.idxBits
	first := c.key(cutHash(text[end-cutWindow:end]), min(end, c.maxK))
	lo, hi := 0, len(c.places)
	for lo < hi {
		if !b.spend(1) {
			return 0, false
		}
		mid := int(uint(lo+hi) >> 1)
		if c.places[mid] < first {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	kMask, idxMask := uint64(1)<<c.kBits-1, uint64(1)<<c.idxBits-1
	for i := lo; i < len(c.places) && c.places[i]>>low == first>>low; i++ {
		k := c.maxK - int(c.places[i]>>c.idxBits&kMask)
		f := idx.sorted[c.places[i]&idxMask]
		same := commonPrefix(text[end-k:end], f[:k], b.limit())
		if !b.spend(same + 1) {
			return 0, false
		}
		if same == k {
			return k, true
		}
	}
	return 0, true
}

// Clear zeroes every tracked secret form buffer and resets the taint.
func (t *Taint) Clear() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	// A build of the current cut index in progress reads the forms: it finishes before they
	// are zeroed, and none starts after. Indexes that newer ones replaced were zeroed then, or
	// are zeroed when the searches still using them end.
	idx := t.index
	if idx != emptyTaintIndex {
		idx.cutOnce.Do(func() {})
	}
	t.index = emptyTaintIndex
	idx.retire()
	for _, f := range t.forms {
		zeroSlice(f)
	}
	t.forms = nil
}

func matchesAt(text string, at int, form []byte) bool {
	for j := 0; j < len(form); j++ {
		if text[at+j] != form[j] {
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
				digits := lowerHexChars
				if style.upperHex {
					digits = upperHexChars
				}
				if r <= 0xFFFF {
					writeUnicodeEscape(&out, r, digits)
				} else {
					// Surrogate pair for supplementary code points.
					cp := r - 0x10000
					writeUnicodeEscape(&out, 0xD800+(cp>>10), digits)
					writeUnicodeEscape(&out, 0xDC00+(cp&0x3FF), digits)
				}
			} else {
				out.WriteRune(r)
			}
		}
	}
	return out.String()
}

// writeUnicodeEscape writes \uXXXX for a code unit. A Result's hidden values can be half a
// megabyte of characters that need escaping, in seven styles: formatting each one would cost
// far more than the bytes it writes.
func writeUnicodeEscape(out *strings.Builder, u rune, digits string) {
	out.WriteString(`\u`)
	out.WriteByte(digits[u>>12&0xF])
	out.WriteByte(digits[u>>8&0xF])
	out.WriteByte(digits[u>>4&0xF])
	out.WriteByte(digits[u&0xF])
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
