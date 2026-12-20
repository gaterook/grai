package mask

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
)

// cutPrefixByLength is the search the cut index replaced: every length of every form, longest
// first, counting the runes of each prefix. It took len(form)²/2 steps per form and mark.
func cutPrefixByLength(forms [][]byte, text string, end int) int {
	if len(forms) == 0 || end < MinCutPrefix {
		return 0
	}
	longest := 0
	for _, form := range forms {
		for length := min(len(form)-1, end); length > longest && length >= MinCutPrefix; length-- {
			if !utf8.RuneStart(form[length]) {
				continue
			}
			if utf8.RuneCount(form[:length]) < MinCutPrefix {
				break
			}
			if text[end-length:end] == string(form[:length]) {
				longest = length
				break
			}
		}
	}
	return longest
}

// cutPrefixByLengthWork counts the bytes cutPrefixByLength's rune counts read for a text with
// nothing cut before end.
func cutPrefixByLengthWork(forms [][]byte, end int) int {
	work := 0
	for _, form := range forms {
		for length := min(len(form)-1, end); length >= MinCutPrefix; length-- {
			work += length
		}
	}
	return work
}

// pemKey returns a PEM-shaped private key of about n bytes in 64-character lines, the same
// for the same seed.
func pemKey(seed int64, n int) string {
	r := rand.New(rand.NewSource(seed))
	raw := make([]byte, n*3/4)
	r.Read(raw)
	b64 := base64.StdEncoding.EncodeToString(raw)
	var sb strings.Builder
	sb.WriteString("-----BEGIN PRIVATE KEY-----\n")
	for len(b64) > 64 {
		sb.WriteString(b64[:64] + "\n")
		b64 = b64[64:]
	}
	sb.WriteString(b64 + "\n-----END PRIVATE KEY-----\n")
	return sb.String()
}

func TestCutPrefixMatchesLengthByLengthSearch(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	// Multi-byte runes, an invalid byte and a lone continuation byte: a cut must fall at the
	// start of a rune, after MinCutPrefix runes as utf8.RuneCount counts them.
	alphabets := []string{
		"ab",
		"abcdefghijklmnopqrstuvwxyz0123456789",
		"aé€😀b",
		"ab\xff\x80é",
	}
	word := func(alphabet string, n int) string {
		runes := []rune(alphabet)
		if !utf8.ValidString(alphabet) {
			runes = nil
			for i := 0; i < len(alphabet); i++ {
				runes = append(runes, rune(alphabet[i]))
			}
			b := make([]byte, n)
			for i := range b {
				b[i] = byte(runes[r.Intn(len(runes))])
			}
			return string(b)
		}
		var sb strings.Builder
		for i := 0; i < n; i++ {
			sb.WriteRune(runes[r.Intn(len(runes))])
		}
		return sb.String()
	}
	checked, found := 0, 0
	for round := 0; round < 300; round++ {
		alphabet := alphabets[round%len(alphabets)]
		taint := NewTaint()
		for v := 0; v < 1+r.Intn(3); v++ {
			taint.Add(word(alphabet, 4+r.Intn(40)))
		}
		idx := taint.snapshot()
		for text := 0; text < 20; text++ {
			// Fragments of forms, whole or cut at any byte, among random words.
			var sb strings.Builder
			for part := 0; part < 1+r.Intn(4); part++ {
				if r.Intn(2) == 0 {
					f := idx.sorted[r.Intn(len(idx.sorted))]
					sb.Write(f[:r.Intn(len(f)+1)])
				} else {
					sb.WriteString(word(alphabet, r.Intn(12)))
				}
			}
			s := sb.String()
			for end := 0; end <= len(s); end++ {
				want := cutPrefixByLength(idx.sorted, s, end)
				got, ok := idx.cutPrefix(s, end, nil)
				if !ok || got != want {
					t.Fatalf("cutPrefix(%q, %d) = %d, %v; the length-by-length search finds %d", s, end, got, ok, want)
				}
				checked++
				if want > 0 {
					found++
				}
			}
		}
	}
	if found < checked/20 {
		t.Fatalf("only %d of %d ends had a cut prefix: the comparison proves little", found, checked)
	}
}

func TestCutPrefixWorkStaysLowWithManyMarks(t *testing.T) {
	key := pemKey(1, 3*1024)
	taint := NewTaint()
	taint.Add(key)
	forms := taint.snapshot().sorted
	r := rand.New(rand.NewSource(8))
	var cells strings.Builder
	cells.WriteString(strings.Repeat("x", 20000))
	for i := 0; i < 200; i++ {
		cells.WriteString("\n" + randomWord(r, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", 64) + CutMark + "truncated›")
	}
	for _, text := range []string{
		strings.Repeat("x", 20000) + strings.Repeat("ab"+CutMark, 200),
		cells.String(),
	} {
		p := newPass(nil, taint, MaskPolicy{})
		if out := p.maskTaint(text); out != text {
			t.Fatalf("a text with nothing cut changed: %q", out[len(out)-60:])
		}
		work := cutWorkSlack + cutWorkPerByte*len(text) - p.cut.left
		// A binary search over the forms' places, and rarely a candidate, per mark.
		if low, high := 200, 200*32; work < low || work > high {
			t.Fatalf("200 marks cost %d steps, want %d to %d", work, low, high)
		}
		if old := cutPrefixByLengthWork(forms, 20000); work*1000 > old {
			t.Fatalf("200 marks cost %d steps, not far below the %d of one mark before", work, old)
		}

		res := NewMasker(nil).Result(gpp.ToolResult{Content: []gpp.Content{gpp.TextContent(text)}}, taint, MaskPolicy{})
		if got := *res.Result.Content[0].Text; got != text {
			t.Fatalf("Result changed a text with nothing cut: %q", got[len(got)-60:])
		}
		if res.Outcome.Fields != 0 {
			t.Fatalf("Result reported %d masked fields", res.Outcome.Fields)
		}
	}
}

func TestCutPrefixStillMasksCutSecrets(t *testing.T) {
	key := pemKey(2, 3*1024)
	password := "correct-h0rse-battery"
	taint := NewTaint()
	taint.Add(key)
	taint.Add(password)
	idx := taint.snapshot()

	// Each piece ends at a mark: cut secrets in their forms, short and missing cuts, and plain
	// text, among many other marks.
	raw := []byte(password)
	jsonKey := jsonEscaped(key, jsonEscapeStyles[0])
	pieces := []struct {
		before string
		masked bool
	}{
		{"cell " + key[:100], true},
		{"cell " + key[:len(key)-1], true},
		{"x" + password[:8], true},
		{"x" + password[:7], false}, // shorter than MinCutPrefix
		{"x" + strings.ToUpper(password[:12]), true},
		{"x" + hex.EncodeToString(raw)[:20], true},
		{"x" + base64.StdEncoding.EncodeToString(raw)[:16], true},
		{"x" + jsonKey[:40], true},
		{"x" + reverseRunes(password)[:9], true},
		{"cell " + key[1:100], false}, // not a prefix
		{"plain text", false},
	}
	var sb, want strings.Builder
	for i := 0; i < 50; i++ {
		piece := pieces[i%len(pieces)]
		tail := CutMark + "truncated›\n"
		sb.WriteString(piece.before + tail)
		n := cutPrefixByLength(idx.sorted, piece.before, len(piece.before))
		if (n > 0) != piece.masked {
			t.Fatalf("the length-by-length search finds %d before %q", n, piece.before)
		}
		want.WriteString(piece.before[:len(piece.before)-n])
		if n > 0 {
			want.WriteString(Mask)
		}
		want.WriteString(tail)
	}
	res := NewMasker(nil).Result(gpp.ToolResult{Content: []gpp.Content{gpp.TextContent(sb.String())}}, taint, MaskPolicy{})
	if got := *res.Result.Content[0].Text; got != want.String() {
		t.Fatalf("got\n%s\nwant\n%s", got, want.String())
	}
}

// A backend that knows a secret can put text before each mark that shares long prefixes with
// it: the search stops at the budget and the text is withheld, not left in part unsearched.
func TestCutPrefixWithheldWhenBudgetRunsOut(t *testing.T) {
	taint := NewTaint()
	taint.AddBytes(make([]byte, 3000)) // hex "000…", base64 "AAA…"
	// Each "1" ends a candidate's match: every place of the zeros' window is compared up to it.
	piece := strings.Repeat(strings.Repeat("0", 99)+"1", 20) + strings.Repeat("0", 8)
	text := strings.Repeat(piece+CutMark, 200)

	p := newPass(nil, taint, MaskPolicy{})
	if out := p.maskTaint(text); out != cutWithheld {
		t.Fatalf("got %d bytes, want the withheld notice", len(out))
	}
	if p.counter.byRule["stored-secret"] == 0 {
		t.Fatalf("no stored-secret hit: %v", p.counter.byRule)
	}
	// The search stops at the step that overdraws the budget.
	if p.cut.left < -1 {
		t.Fatalf("the budget was overdrawn by %d steps", -p.cut.left)
	}

	res := NewMasker(nil).Result(gpp.ToolResult{Content: []gpp.Content{gpp.TextContent(text), gpp.TextContent("next block")}}, taint, MaskPolicy{})
	if got := *res.Result.Content[0].Text; got != cutWithheld {
		t.Fatalf("Result kept %d bytes of the text", len(got))
	}
	if got := *res.Result.Content[1].Text; got != "next block" {
		t.Fatalf("the next block became %q", got)
	}
	if res.Outcome.Fields == 0 {
		t.Fatal("the withheld text was not counted")
	}

	// A single mark can cost more than the slack and its share: nothing is masked before it.
	big := NewTaint()
	big.AddBytes(make([]byte, 24000))
	one := strings.Repeat(strings.Repeat("0", 999)+"1", 48) + strings.Repeat("0", 8) + CutMark
	p = newPass(nil, big, MaskPolicy{})
	if out := p.maskTaint(one); out != cutWithheld || p.counter.byRule["stored-secret"] != 1 {
		t.Fatalf("got %d bytes, %v", len(out), p.counter.byRule)
	}

	// The same pieces with fewer marks fit the budget, and the zeros before each mark are a
	// cut secret.
	short := strings.Repeat(piece+CutMark, 3)
	out := newPass(nil, taint, MaskPolicy{}).maskTaint(short)
	if out == cutWithheld || strings.Count(out, Mask) != 3 {
		t.Fatalf("got %q", out)
	}
}

// A text cut in many places, each after a little text, costs more than the slack: each value's
// share pays for its marks.
func TestCutPrefixManyMarksFitTheirShare(t *testing.T) {
	taint := NewTaint()
	taint.Add(pemKey(9, 3*1024))
	text := strings.Repeat("abcdefgh"+CutMark, 80000)
	p := newPass(nil, taint, MaskPolicy{})
	if out := p.maskTaint(text); out != text {
		t.Fatalf("got %d bytes, want the text unchanged", len(out))
	}
	if work := cutWorkSlack + cutWorkPerByte*len(text) - p.cut.left; work <= cutWorkSlack {
		t.Fatalf("80000 marks cost %d steps: the test needs more than the slack", work)
	}
}

// A secret that holds a CutMark is still found when a later mark cuts it.
func TestCutPrefixAcrossAnEarlierMark(t *testing.T) {
	taint := NewTaint()
	taint.Add("ab" + CutMark + "cdefghijkl")
	text := "x ab" + CutMark + "cdefghij" + CutMark + "truncated›"
	if got, want := newPass(nil, taint, MaskPolicy{}).maskTaint(text), "x "+Mask+CutMark+"truncated›"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// A prefix never reaches back into a secret masked before an earlier mark.
	taint = NewTaint()
	taint.Add("abcdefgh" + CutMark + "abcdefghXY")
	text = "abcdefgh" + CutMark + "abcdefgh" + CutMark + "tail"
	if got, want := newPass(nil, taint, MaskPolicy{}).maskTaint(text), Mask+CutMark+Mask+CutMark+"tail"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// Sets of secrets too large to index fail closed for texts with marks, and stay as they were
// for texts without.
func TestCutPrefixWithheldWhenSetTooLarge(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	taint := NewTaint()
	for taint.FormCount() == 0 || totalFormBytes(taint) <= maxCutBytes {
		v := make([]byte, 16*1024)
		r.Read(v)
		taint.AddBytes(v)
	}
	p := newPass(nil, taint, MaskPolicy{})
	if out := p.maskTaint("plain text"); out != "plain text" {
		t.Fatalf("got %q", out)
	}
	if out := p.maskTaint("row 1 abc" + CutMark + "truncated›"); out != cutWithheld {
		t.Fatalf("got %q", out)
	}
}

func totalFormBytes(t *Taint) int {
	n := 0
	for _, f := range t.snapshot().sorted {
		n += len(f)
	}
	return n
}

// Clear zeroes the cut index with the forms, and a reader that still holds the cleared index
// finds nothing in it.
func TestTaintClearZeroesCutIndex(t *testing.T) {
	taint := NewTaint()
	taint.Add(pemKey(4, 1024))
	idx := taint.snapshot()
	key := string(idx.sorted[0][:40])
	if n, ok := idx.cutPrefix(key, len(key), nil); !ok || n != len(key) {
		t.Fatalf("cutPrefix = %d, %v before Clear", n, ok)
	}
	places := idx.cut.places
	taint.Clear()
	for i, p := range places {
		if p != 0 {
			t.Fatalf("place %d kept %#x after Clear", i, p)
		}
	}

	// Cleared before any text held a mark: the index is never built.
	taint = NewTaint()
	taint.Add(pemKey(5, 1024))
	idx = taint.snapshot()
	taint.Clear()
	if n, ok := idx.cutPrefix(key, len(key), nil); !ok || n != 0 || idx.cut != nil {
		t.Fatalf("cutPrefix = %d, %v after Clear; index %v", n, ok, idx.cut)
	}
}

// Readers that share a set build its cut index once and all find the same prefixes.
func TestCutIndexSharedByConcurrentReaders(t *testing.T) {
	taint := NewTaint()
	taint.Add(pemKey(6, 2048))
	idx := taint.snapshot()
	form := string(idx.sorted[0])
	done := make(chan int)
	for g := 0; g < 8; g++ {
		go func(g int) {
			n, _ := idx.cutPrefix(form[:100+g], 100+g, nil)
			done <- n - (100 + g)
		}(g)
	}
	for g := 0; g < 8; g++ {
		if diff := <-done; diff != 0 {
			t.Fatalf("a reader found a prefix %d bytes off", diff)
		}
	}
}

// zeroPlaces reports whether an index has no cut index or one that holds only zeros.
func zeroPlaces(idx *taintIndex) bool {
	if idx.cut == nil {
		return true
	}
	for _, p := range idx.cut.places {
		if p != 0 {
			return false
		}
	}
	return true
}

// An index a newer one replaced is zeroed at once when no search uses it, and Clear zeroes the
// current one: the hashes of a call's secrets do not outlive the indexes that need them.
func TestReplacedCutIndexZeroed(t *testing.T) {
	const secret = "hunter2-correct-horse-battery-staple"
	taint := NewTaint()
	taint.Add(secret)
	text := "row " + secret[:20] + CutMark + "truncated›"
	first := taint.snapshot()
	if out := newPass(nil, taint, MaskPolicy{}).maskTaint(text); out != "row "+Mask+CutMark+"truncated›" {
		t.Fatalf("got %q", out)
	}
	if first.cut == nil || zeroPlaces(first) {
		t.Fatal("the pass built no cut index")
	}
	taint.Add("another-secret-value-42")
	if !zeroPlaces(first) {
		t.Fatal("the replaced index kept its cut index")
	}
	// The newer index finds the cut secret and is zeroed by Clear.
	second := taint.snapshot()
	if out := newPass(nil, taint, MaskPolicy{}).maskTaint(text); out != "row "+Mask+CutMark+"truncated›" {
		t.Fatalf("got %q", out)
	}
	if zeroPlaces(second) {
		t.Fatal("the pass built no cut index")
	}
	taint.Clear()
	if !zeroPlaces(second) {
		t.Fatal("Clear kept the current cut index")
	}
	// An index replaced before any text held a mark is never built.
	taint = NewTaint()
	taint.Add(secret)
	unused := taint.snapshot()
	taint.Add("another-secret-value-42")
	if n, ok := unused.cutPrefix(text, len(text)-len(CutMark+"truncated›"), nil); !ok || n != 0 || unused.cut != nil {
		t.Fatalf("cutPrefix = %d, %v on a replaced index; index %v", n, ok, unused.cut)
	}
}

// A search under way keeps its index when a newer one or Clear replaces it, and the last
// search zeroes it when it ends.
func TestCutIndexKeptForSearchUnderWay(t *testing.T) {
	const secret = "hunter2-correct-horse-battery-staple"
	text := secret[:20]
	taint := NewTaint()
	taint.Add(secret)
	s := taint.cutSnapshot()
	other := taint.cutSnapshot()
	if n, _ := s.cutPrefix(text, len(text), nil); n != len(text) {
		t.Fatalf("cutPrefix = %d", n)
	}
	taint.Add("another-secret-value-42")
	if n, _ := s.cutPrefix(text, len(text), nil); n != len(text) || zeroPlaces(s) {
		t.Fatalf("cutPrefix = %d after a newer index replaced the one in use", n)
	}
	s.cutDone()
	if zeroPlaces(s) {
		t.Fatal("zeroed while another search still used it")
	}
	other.cutDone()
	if !zeroPlaces(s) {
		t.Fatal("the last search left the replaced index as it was")
	}

	// A search that ends while its index is still current leaves it for the next one.
	s = taint.cutSnapshot()
	if n, _ := s.cutPrefix(text, len(text), nil); n != len(text) {
		t.Fatalf("cutPrefix = %d", n)
	}
	s.cutDone()
	if zeroPlaces(s) {
		t.Fatal("a current index was zeroed")
	}
	// Clear during a search: zeroed when the search ends.
	s = taint.cutSnapshot()
	taint.Clear()
	if zeroPlaces(s) {
		t.Fatal("Clear zeroed an index a search still used")
	}
	s.cutDone()
	if !zeroPlaces(s) {
		t.Fatal("the search left the cleared index as it was")
	}
	// Clear before a search under way built its index: none is built from the zeroed forms.
	taint = NewTaint()
	taint.Add(secret)
	s = taint.cutSnapshot()
	taint.Clear()
	if n, ok := s.cutPrefix(text, len(text), nil); !ok || n != 0 || s.cut != nil {
		t.Fatalf("cutPrefix = %d, %v after Clear; index %v", n, ok, s.cut)
	}
	s.cutDone()
	// A nil taint holds no secret.
	var none *Taint
	s = none.cutSnapshot()
	if n, ok := s.cutPrefix(text, len(text), nil); !ok || n != 0 {
		t.Fatalf("cutPrefix = %d, %v on a nil taint", n, ok)
	}
	s.cutDone()
}

// runAtCutStep runs during after the step-th operation that op makes on a cut index's state,
// with no hook while during runs, and reports whether op made that many. Every operation on the
// state runs the hook, so a test that tries each step reaches every interleaving of during with
// op's operations, wherever op makes them.
func runAtCutStep(step int, op, during func()) bool {
	defer func() { testHookCutStep = nil }()
	n, ran := 0, false
	testHookCutStep = func() {
		if n++; n == step {
			testHookCutStep = nil
			ran = true
			during()
		}
	}
	op()
	return ran
}

// Every operation on a cut index's state passes its result on and runs testHookCutStep once,
// after it, so the tests that try each step reach every interleaving.
func TestCutStateRunsHookAfterEachOperation(t *testing.T) {
	var s atomicCutState
	for _, c := range []struct {
		name          string
		op            func() uint64
		result, state uint64
	}{
		{"Store", func() uint64 { s.Store(5); return 0 }, 0, 5},
		{"Load", s.Load, 5, 5},
		{"Add", func() uint64 { return s.Add(1) }, 6, 6},
		{"Or", func() uint64 { return s.Or(8) }, 6, 14},
		{"CompareAndSwap", func() uint64 {
			if s.CompareAndSwap(14, 15) {
				return 1
			}
			return 0
		}, 1, 15},
	} {
		calls := 0
		testHookCutStep = func() {
			if calls++; s.v.Load() != c.state {
				t.Errorf("%s: the hook ran before the operation", c.name)
			}
		}
		result := c.op()
		testHookCutStep = nil
		if result != c.result || s.v.Load() != c.state || calls != 1 {
			t.Errorf("%s = %d, state %d, hook ran %d times", c.name, result, s.v.Load(), calls)
		}
	}
}

// A search that ends decides whether to zero its index from the step that ends it. After any
// operation that search makes on the index's state, before or after the one the decision comes
// from, as other goroutines may run them, a second search enters the same index and a newer index
// replaces it: the first search must leave the index to the second, whose end zeroes it. A
// decision that looked at the state again would see the index retired and zero it under the
// second search.
func TestCutIndexKeptWhenSearchesOverlap(t *testing.T) {
	const secret = "hunter2-correct-horse-battery-staple"
	text := secret[:20]
	for _, built := range []bool{true, false} {
		for step := 1; ; step++ {
			taint := NewTaint()
			taint.Add(secret)
			first := taint.cutSnapshot()
			if built {
				if n, _ := first.cutPrefix(text, len(text), nil); n != len(text) {
					t.Fatalf("cutPrefix = %d", n)
				}
			}
			var second *taintIndex
			if !runAtCutStep(step, first.cutDone, func() {
				second = taint.cutSnapshot()
				taint.Add("another-secret-value-42")
			}) {
				if step == 1 {
					t.Fatal("ending a search made no operation on the state")
				}
				break
			}
			if second != first {
				t.Fatalf("built %v, step %d: the second search took another index", built, step)
			}
			if built && zeroPlaces(first) {
				t.Fatalf("built %v, step %d: the first search zeroed the index the second one uses", built, step)
			}
			if n, ok := second.cutPrefix(text, len(text), nil); !ok || n != len(text) {
				t.Fatalf("built %v, step %d: the second search found %d, %v (want %d)", built, step, n, ok, len(text))
			}
			second.cutDone()
			if second.cut == nil || !zeroPlaces(second) {
				t.Fatalf("built %v, step %d: the last search left the replaced index as it was", built, step)
			}
		}
	}
}

// Retire may run after any operation a leave makes on the state, and then find no search
// counted: retire zeroes the cut index, and the leave, whose step left the index unretired, does
// not zero it again, though the state it would find by then is exactly cutRetired. The change
// that leaves that state zeroes the index, once.
func TestCutIndexZeroedOnceWhenRetireComesBetween(t *testing.T) {
	for step := 1; ; step++ {
		taint := NewTaint()
		taint.Add("hunter2-correct-horse-battery-staple")
		idx := taint.cutSnapshot()
		idx.cuts()
		if idx.cut == nil || zeroPlaces(idx) {
			t.Fatal("no cut index was built")
		}
		if !runAtCutStep(step, idx.cutDone, func() {
			taint.Add("another-secret-value-42")
			if !zeroPlaces(idx) {
				t.Fatalf("step %d: retire with no search counted left the cut index as it was", step)
			}
			idx.cut.places[0] = 1 // a mark only a second zeroing would clear
		}) {
			if step == 1 {
				t.Fatal("ending a search made no operation on the state")
			}
			break
		}
		if s := idx.cutState.Load(); s != cutRetired || idx.cut.places[0] != 1 {
			t.Fatalf("step %d: state %#x, mark %d: the leave zeroed the index retire had zeroed", step, s, idx.cut.places[0])
		}
	}
}

// A newer index may replace the one a search loaded after any operation the search makes on its
// state to enter it. Counted before retire, the search keeps the index whole until it ends, and
// its end zeroes it; retired first, the index takes no search and the search takes the newer one.
// Either way the search finds a cut secret, and the replaced index is zeroed once no search uses
// it.
func TestCutSearchFindsCutSecretWhenRetireComesBetween(t *testing.T) {
	const secret = "hunter2-correct-horse-battery-staple"
	text := secret[:20]
	for step := 1; ; step++ {
		taint := NewTaint()
		taint.Add(secret)
		old := taint.snapshot()
		old.cuts()
		var s *taintIndex
		if !runAtCutStep(step, func() { s = taint.cutSnapshot() }, func() { taint.Add("another-secret-value-42") }) {
			if step == 1 {
				t.Fatal("entering a search made no operation on the state")
			}
			break
		}
		if n, ok := s.cutPrefix(text, len(text), nil); !ok || n != len(text) {
			t.Fatalf("step %d: the search found %d, %v (want %d)", step, n, ok, len(text))
		}
		s.cutDone()
		if !zeroPlaces(old) || old.cutState.Load() != cutRetired || s != old && s != taint.snapshot() {
			t.Fatalf("step %d: the replaced index kept its cut index or its searches, or the search took neither index", step)
		}
	}
}

// A search may load an index that a newer one replaces before the search enters it. Whenever
// the last search counted on the replaced index ends, before or after any operation the new
// search makes on a state, the new search takes the newer index and leaves no trace in the
// replaced index's state, and the end of that last search zeroes the replaced cut index.
func TestCutSearchLeavesReplacedIndexToItsLastSearch(t *testing.T) {
	for step := 1; ; step++ {
		taint := NewTaint()
		taint.Add("hunter2-correct-horse-battery-staple")
		old := taint.cutSnapshot()
		old.cuts()
		taint.Add("another-secret-value-42")
		var s *taintIndex
		if !runAtCutStep(step, func() { s = taint.enterSearch(old) }, old.cutDone) {
			if step == 1 {
				t.Fatal("entering a search made no operation on the state")
			}
			break
		}
		if s == old || s != taint.snapshot() || old.cutState.Load() != cutRetired || !zeroPlaces(old) {
			t.Fatalf("step %d: the search took the replaced index, or the last search on it left it as it was", step)
		}
		s.cutDone()
	}
}

// The decisions to zero a cut index over every kind of state: only the end of the last search
// on a retired index, and a retire with no search counted, zero it.
func TestCutStateDecisions(t *testing.T) {
	const counts = cutRetired - 1
	states := []struct {
		s      uint64
		leave  bool // leaveZeroes(s): a leave's decrement returned s
		retire bool // retireZeroes(s): retire's Or returned s
	}{
		{0, false, true},
		{1, false, false},
		{2, false, false},
		{1 << 62, false, false},
		{counts, false, false},
		{cutRetired, true, false},
		{cutRetired | 1, false, false},
		{cutRetired | 2, false, false},
		{cutRetired | 1<<62, false, false},
		{cutRetired | counts, false, false},
	}
	for _, c := range states {
		if got := leaveZeroes(c.s); got != c.leave {
			t.Errorf("leaveZeroes(%#x) = %v", c.s, got)
		}
		if got := retireZeroes(c.s); got != c.retire {
			t.Errorf("retireZeroes(%#x) = %v", c.s, got)
		}
	}
	// cutDone and retire on an index in each state: the state they leave, and whether they
	// zero its cut index.
	index := func() *taintIndex {
		taint := NewTaint()
		taint.Add("hunter2-correct-horse-battery-staple")
		idx := taint.snapshot()
		idx.cuts()
		if idx.cut == nil || zeroPlaces(idx) {
			t.Fatal("no cut index was built")
		}
		return idx
	}
	for _, c := range states {
		if c.s&counts != counts { // one more search counted stays below the retired bit
			idx := index()
			idx.cutState.Store(c.s + 1)
			idx.cutDone()
			if got := idx.cutState.Load(); got != c.s || zeroPlaces(idx) != c.leave {
				t.Errorf("cutDone from %#x: state %#x, zeroed %v", c.s+1, got, zeroPlaces(idx))
			}
		}
		idx := index()
		idx.cutState.Store(c.s)
		idx.retire()
		if got := idx.cutState.Load(); got != c.s|cutRetired || zeroPlaces(idx) != c.retire {
			t.Errorf("retire from %#x: state %#x, zeroed %v", c.s, got, zeroPlaces(idx))
		}
	}
}

// A search that loaded an index just before a newer one replaced it is not counted on the
// replaced index, which may be zeroed already, and searches the newer one instead.
func TestCutSearchTakesNewerIndexAfterRetire(t *testing.T) {
	const secret = "hunter2-correct-horse-battery-staple"
	text := secret[:20]
	taint := NewTaint()
	taint.Add(secret)
	loaded := taint.snapshot()
	if n, _ := loaded.cutPrefix(text, len(text), nil); n != len(text) {
		t.Fatalf("cutPrefix = %d", n)
	}
	taint.Add("another-secret-value-42")
	if !zeroPlaces(loaded) {
		t.Fatal("the replaced index kept its cut index with no search counted")
	}
	if loaded.enter() {
		t.Fatal("a search was counted on a retired index")
	}
	s := taint.enterSearch(loaded)
	if s == loaded || s != taint.snapshot() {
		t.Fatal("the search did not take the taint's current index")
	}
	if n, ok := s.cutPrefix(text, len(text), nil); !ok || n != len(text) {
		t.Fatalf("cutPrefix = %d, %v on the newer index", n, ok)
	}
	s.cutDone()
	if zeroPlaces(s) {
		t.Fatal("a current index was zeroed")
	}
	// Clear retires the current index the same way.
	loaded = taint.snapshot()
	taint.Clear()
	if loaded.enter() || !zeroPlaces(loaded) {
		t.Fatal("a cleared index took a search or kept its cut index")
	}
	s = taint.enterSearch(loaded)
	if s != emptyTaintIndex {
		t.Fatal("a search after Clear did not take the empty index")
	}
	s.cutDone()
}

// A secret added while a pass searches for cut-off secrets replaces the index the pass took:
// the pass still finds the secret cut off in the text, and the replaced index is zeroed when
// the pass ends. Built or not before the pass, the index stays whole until then.
func TestCutSearchKeepsIndexReplacedDuringPass(t *testing.T) {
	const secret = "hunter2-correct-horse-battery-staple"
	text := "row " + secret[:20] + CutMark + "truncated›"
	defer func() { testHookCutSearch = nil }()
	for _, built := range []bool{true, false} {
		taint := NewTaint()
		taint.Add(secret)
		used := taint.snapshot()
		if built {
			used.cuts()
		}
		replaced := 0
		testHookCutSearch = func() {
			taint.Add("another-secret-value-42")
			replaced++
		}
		out := newPass(nil, taint, MaskPolicy{}).maskTaint(text)
		testHookCutSearch = nil
		if out != "row "+Mask+CutMark+"truncated›" {
			t.Fatalf("built %v: got %q", built, out)
		}
		if replaced != 1 || taint.snapshot() == used {
			t.Fatalf("built %v: the index was replaced %d times during the pass", built, replaced)
		}
		if used.cut == nil || !zeroPlaces(used) {
			t.Fatalf("built %v: the replaced index was not zeroed when the pass ended", built)
		}
	}
}

// Passes that search for cut-off secrets while secrets are added: once they end and the taint
// is cleared, every index that was current holds no hashes.
func TestCutIndexesZeroedAfterConcurrentAdds(t *testing.T) {
	taint := NewTaint()
	taint.Add("hunter2-correct-horse-battery-staple")
	indexes := []*taintIndex{taint.snapshot()}
	m := NewMasker(nil)
	text := "row hunter2-correct-horse" + CutMark + "truncated›"
	done := make(chan struct{})
	for g := 0; g < 4; g++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for i := 0; i < 200; i++ {
				if out := m.Text(text, taint, SecretsOnly).Text; strings.Contains(out, "hunter2") {
					t.Errorf("a cut secret stayed: %q", out)
					return
				}
			}
		}()
	}
	for i := 0; i < 50; i++ {
		taint.Add(fmt.Sprintf("added-secret-%04d", i))
		indexes = append(indexes, taint.snapshot())
	}
	for g := 0; g < 4; g++ {
		<-done
	}
	taint.Clear()
	built := 0
	for i, idx := range indexes {
		if idx.cut != nil {
			built++
		}
		if !zeroPlaces(idx) {
			t.Fatalf("index %d of %d kept its cut index", i, len(indexes))
		}
	}
	if built == 0 {
		t.Fatal("no pass built a cut index")
	}
}
