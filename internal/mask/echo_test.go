package mask

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

// everyOccurrence returns a span for every occurrence of every form in s, found one form at a
// time: the reference the indexed scans must agree with.
func everyOccurrence(forms [][]byte, s string) []spanRange {
	var ranges []spanRange
	for _, f := range forms {
		for at := 0; ; at++ {
			i := strings.Index(s[at:], string(f))
			if i < 0 {
				break
			}
			at += i
			ranges = append(ranges, spanRange{start: at, end: at + len(f)})
		}
	}
	return ranges
}

func randomWord(r *rand.Rand, alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.Intn(len(alphabet))]
	}
	return string(b)
}

// The scans find what a search for every form finds, for small sets and for sets large enough
// for the 4-byte lookup, when values share long prefixes and when some are prefixes of others.
// A budget is exact: the comparisons an unbounded scan makes are enough, one fewer is not.
func TestTaintScanFindsEveryOccurrence(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	const alphabet = "abAB01-/"
	for _, size := range []int{3, 40} {
		for round := 0; round < 40; round++ {
			base := randomWord(r, alphabet, 4+r.Intn(30))
			values := []string{base + randomWord(r, alphabet, 4)}
			for len(values) < size {
				switch r.Intn(3) {
				case 0:
					values = append(values, base+randomWord(r, alphabet, 1+r.Intn(6)))
				case 1:
					values = append(values, values[r.Intn(len(values))]+randomWord(r, alphabet, 1+r.Intn(3)))
				default:
					values = append(values, randomWord(r, alphabet, 4+r.Intn(12)))
				}
			}
			taint := NewTaint()
			taint.AddAll(values)
			idx := taint.snapshot()
			if (idx.quads != nil) != (size == 40) {
				t.Fatalf("size %d: %d forms, quads %v", size, len(idx.sorted), idx.quads != nil)
			}
			for k := 0; k < 30; k++ {
				var text strings.Builder
				for p := 0; p < 1+r.Intn(8); p++ {
					v := values[r.Intn(len(values))]
					switch r.Intn(5) {
					case 0:
						text.WriteString(v)
					case 1:
						text.WriteString(v[:r.Intn(len(v))])
					case 2:
						text.WriteString(base64.StdEncoding.EncodeToString([]byte(v)))
					case 3:
						text.WriteString(strings.ToUpper(v))
					default:
						text.WriteString(randomWord(r, alphabet, r.Intn(20)))
					}
				}
				s := text.String()
				got, want := NewCounter(), NewCounter()
				gotText := replaceRanges(s, idx.spans(s), Mask, got, "x")
				wantText := replaceRanges(s, everyOccurrence(idx.sorted, s), Mask, want, "x")
				if gotText != wantText || got.Replacements() != want.Replacements() || taint.OccursIn(s) != (want.Replacements() > 0) {
					t.Fatalf("values %q\ntext %q\ngot  %q\nwant %q", values, s, gotText, wantText)
				}
				const ample = 1 << 40
				b := &scanBudget{left: ample}
				spans, ok := idx.scan(s, b)
				if !ok || replaceRanges(s, spans, Mask, nil, "") != gotText {
					t.Fatalf("budgeted scan differs on %q", s)
				}
				cost := ample - b.left
				exact := &scanBudget{left: cost}
				if spans, ok := idx.scan(s, exact); !ok || exact.left != 0 || replaceRanges(s, spans, Mask, nil, "") != gotText {
					t.Fatalf("a budget of %d fails on %q: %d left", cost, s, exact.left)
				}
				if _, ok := idx.scan(s, &scanBudget{left: cost - 1}); ok && cost > 0 {
					t.Fatalf("a budget of %d suffices on %q, which costs %d", cost-1, s, cost)
				}
			}
		}
	}
}

// echoShapes returns the review's costly shapes: many hidden values that share a 1000-byte prefix
// (the 4-byte lookup), and one 16 KiB value (a small set), each against 128 KiB of the byte the
// prefix repeats.
func echoShapes() map[string][]string {
	shared := make([]string, 256)
	for i := range shared {
		shared[i] = strings.Repeat("A", 1000) + fmt.Sprintf("s%03d", i)
	}
	return map[string][]string{
		"shared prefix": shared,
		"one long":      {strings.Repeat("A", 16<<10) + "Z"},
	}
}

// A scan stops once its budget is spent, at most one comparison past it, however long the
// text and the forms; each offset counts, so a text that matches nothing spends too.
func TestTaintScanStopsWhenBudgetRunsOut(t *testing.T) {
	text := strings.Repeat("A", 128<<10)
	for name, values := range echoShapes() {
		taint := NewTaint()
		taint.AddAll(values)
		idx := taint.snapshot()
		for _, budget := range []int{0, 1, 999, 5000, 1 << 20} {
			b := &scanBudget{left: budget}
			if spans, ok := idx.scan(text, b); ok || spans != nil || b.left < -1 {
				t.Errorf("%s, budget %d: ok %v, %d spans, %d left", name, budget, ok, len(spans), b.left)
			}
		}
		if _, ok := idx.scan(strings.Repeat("B", 100), &scanBudget{left: 90}); ok {
			t.Errorf("%s: 100 offsets within a budget of 90", name)
		}
	}

	// A form longer than the rest of the text is not compared: each of the 5 offsets of a text
	// that only starts the value costs one step.
	short := NewTaint()
	short.Add("abcdefghijkl")
	b := &scanBudget{left: 100}
	if spans, ok := short.snapshot().scan("abcdefgh", b); !ok || spans != nil || b.left != 95 {
		t.Errorf("ok %v, %d spans, %d left", ok, len(spans), b.left)
	}

	// Values nested in one another: "AAAAB" matches none of them, but the longest form at or
	// before it in byte order is the longest value, and each shorter one is passed on the way
	// down to none.
	var nested []string
	for n := 8; n <= 1000; n++ {
		nested = append(nested, strings.Repeat("A", n))
	}
	taint := NewTaint()
	taint.AddAll(nested)
	idx := taint.snapshot()
	text = strings.Repeat("AAAAB", 20000)
	if spans := idx.spans(text); spans != nil {
		t.Fatalf("%d spans", len(spans))
	}
	allowed := echoWorkSlack + echoWorkPerByte*len(text)
	if _, ok := idx.scan(text, &scanBudget{left: allowed}); ok {
		t.Error("nested values: the walk down their prefixes is free")
	}
}

// The search for hidden values counts its comparisons: on the costly shapes it gives up within
// its budget instead of comparing a whole prefix at every offset, and text that holds hidden
// values the ordinary way costs a few comparisons per byte.
func TestEchoSearchWorkIsBounded(t *testing.T) {
	text := strings.Repeat("A", 128<<10)
	for name, values := range echoShapes() {
		taint := NewTaint()
		taint.AddAll(values)
		idx := taint.snapshot()
		// Unbounded, a few KiB past the longest value already cost hundreds of comparisons per
		// byte.
		head := text[:len(values[0])+4<<10]
		probe := &scanBudget{left: 1 << 40}
		idx.scan(head, probe)
		if spent := 1<<40 - probe.left; spent < 100*len(head) {
			t.Errorf("%s: the shape costs only %d comparisons for %d bytes", name, spent, len(head))
		}
		allowed := echoWorkSlack + echoWorkPerByte*len(text)
		b := &scanBudget{left: allowed}
		if _, ok := idx.scan(text, b); ok || allowed-b.left > allowed+1 {
			t.Errorf("%s: ok %v after %d comparisons, %d allowed", name, ok, allowed-b.left, allowed)
		}
	}

	// The slack is the Result's once: a short text may cost more than its share.
	taint := NewTaint()
	taint.AddAll(echoShapes()["shared prefix"])
	search := newEchoSearch(taint)
	if _, ok := search.find(text[:400]); !ok {
		t.Fatal("400 bytes withheld")
	}
	if _, ok := search.find(text); ok {
		t.Fatal("128 KiB searched")
	}

	// A thousand tokens of one issuer cost a few comparisons per byte of a copy that holds them.
	tokens, indented := issuerTokens()
	taint = NewTaint()
	taint.AddAll(tokens)
	b := &scanBudget{left: 1 << 40}
	spans, ok := taint.snapshot().scan(indented, b)
	if spent := 1<<40 - b.left; !ok || len(spans) != len(tokens) || spent > echoWorkPerByte/2*len(indented) {
		t.Fatalf("ok %v, %d spans, %d comparisons for %d bytes", ok, len(spans), spent, len(indented))
	}
}

// issuerTokens returns a thousand JWT-like tokens that share a 100-byte prefix, and an indented
// JSON listing of them.
func issuerTokens() ([]string, string) {
	r := rand.New(rand.NewSource(3))
	const b64 = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	issuer := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6Imsx" + randomWord(r, b64, 52)
	var tokens []string
	var rows []any
	for i := 0; i < 1000; i++ {
		tok := issuer + "." + randomWord(r, b64+"-_", 120)
		tokens = append(tokens, tok)
		rows = append(rows, map[string]any{"id": i, "user": fmt.Sprintf("user%04d", i), "session_token": tok})
	}
	indented, _ := json.MarshalIndent(map[string]any{"sessions": rows}, "", "  ")
	return tokens, string(indented)
}

// structuredWith returns structuredContent holding values under secret keys, and extra fields.
func structuredWith(t *testing.T, values []string, extra map[string]any) json.RawMessage {
	t.Helper()
	m := map[string]any{}
	for i, v := range values {
		m[fmt.Sprintf("k%03d_token", i)] = v
	}
	for k, v := range extra {
		m[k] = v
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A text block that would cost too much to search for the hidden values is withheld; the next
// block brings its own share of the budget, a verbatim copy of structuredContent stays the
// masked tree, and ordinary results keep their text.
func TestResultTextWithinEchoBudget(t *testing.T) {
	m := NewMasker(NewSecretFingerprints())
	shared := echoShapes()["shared prefix"]
	flood := strings.Repeat("A", 128<<10)
	sc := structuredWith(t, append(shared, "tok-5150-c0ffee42"), map[string]any{"description": flood})
	res := gpp.ToolResult{StructuredContent: sc, Content: []gpp.Content{
		gpp.TextContent(flood),
		gpp.TextContent("note: tok-5150-c0ffee42 rotated"),
		gpp.TextContent(string(sc)),
		{Type: "resource_link", URI: &flood, Name: &flood},
	}}
	out := m.Result(res, NewTaint(), SecretsOnly)
	c, structured := out.Result.Content, string(out.Result.StructuredContent)
	if *c[0].Text != echoWithheld || *c[1].Text != "note: ‹masked› rotated" || *c[2].Text != structured {
		t.Fatalf("%.80q | %.80q | %.80q", *c[0].Text, *c[1].Text, *c[2].Text)
	}
	if *c[3].URI != Mask || *c[3].Name != Mask || strings.Contains(structured, "s007") || strings.Contains(structured, "tok-5150") || !strings.Contains(structured, flood) {
		t.Fatalf("%.80q %.80q %.80q", *c[3].URI, *c[3].Name, structured)
	}
	// Each block withheld or masked counts once, as a field the tree hides does.
	tree := m.Result(gpp.ToolResult{StructuredContent: sc}, NewTaint(), SecretsOnly).Outcome
	if out.Outcome.Fields != tree.Fields+4 || out.Outcome.ByRule["sensitive-field"] != tree.ByRule["sensitive-field"]+4 {
		t.Fatalf("%d fields, %v; the tree alone: %d, %v", out.Outcome.Fields, out.Outcome.ByRule, tree.Fields, tree.ByRule)
	}

	// The HTTP worker's shape: a status line, then a verbatim copy whose other fields repeat the
	// hidden values' prefix.
	http := structuredWith(t, shared[:120], map[string]any{"description": strings.Repeat("A", 120<<10)})
	res = gpp.ToolResult{StructuredContent: http, Content: []gpp.Content{gpp.TextContent("HTTP 200 GET https://api.example.com/x\n" + string(http))}}
	if text := *m.Result(res, NewTaint(), SecretsOnly).Result.Content[0].Text; text != echoWithheld {
		t.Fatalf("%.120q", text)
	}

	// Ordinary answers in the same shapes keep their text: a status line and a verbatim copy, an
	// indented copy, and a copy of a thousand tokens of one issuer, which costs more than the
	// slack.
	users := make([]any, 500)
	for i := range users {
		users[i] = map[string]any{"id": i, "name": fmt.Sprintf("user%04d", i), "api_token": fmt.Sprintf("tok-%04d-%x", i, i*7919)}
	}
	body, _ := json.Marshal(map[string]any{"users": users})
	indented, _ := json.MarshalIndent(map[string]any{"users": users}, "", "  ")
	res = gpp.ToolResult{StructuredContent: body, Content: []gpp.Content{gpp.TextContent("HTTP 200 GET https://api.example.com/users\n" + string(body)), gpp.TextContent(string(indented))}}
	out = m.Result(res, NewTaint(), SecretsOnly)
	for i, c := range out.Result.Content {
		if text := *c.Text; text == echoWithheld || strings.Contains(text, "tok-") || !strings.Contains(text, "user0499") {
			t.Fatalf("block %d: %.120q", i, text)
		}
	}
	if !strings.HasPrefix(*out.Result.Content[0].Text, "HTTP 200 GET https://api.example.com/users\n") {
		t.Fatalf("%.120q", *out.Result.Content[0].Text)
	}
	tokens, listing := issuerTokens()
	var sessions any
	if err := json.Unmarshal([]byte(listing), &sessions); err != nil {
		t.Fatal(err)
	}
	compact, _ := json.Marshal(sessions)
	res = gpp.ToolResult{StructuredContent: compact, Content: []gpp.Content{gpp.TextContent(listing)}}
	text := *m.Result(res, NewTaint(), SecretsOnly).Result.Content[0].Text
	if text == echoWithheld || strings.Contains(text, tokens[0][:100]) || strings.Count(text, Mask) != len(tokens) || !strings.Contains(text, "user0999") {
		t.Fatalf("%.200q", text)
	}
}

// The escapes the JSON styles write match what formatting them writes.
func TestJSONEscapedMatchesFormatted(t *testing.T) {
	value := "a\x01\x1f\u007f<>&='/\u00e9\u2028\u2029\u0b8a\U0001F600\U0010FFFF\u00ff"
	for _, style := range jsonEscapeStyles {
		var want strings.Builder
		for _, r := range value {
			switch {
			case r == '/' && style.escapeSlash:
				want.WriteString(`\/`)
			case r < 0x20 || style.asciiOnly && r > 0x7e || strings.ContainsRune(style.htmlChars, r):
				format := `\u%04x`
				if style.upperHex {
					format = `\u%04X`
				}
				if r > 0xFFFF {
					cp := r - 0x10000
					want.WriteString(fmt.Sprintf(format+format, 0xD800+(cp>>10), 0xDC00+(cp&0x3FF)))
				} else {
					want.WriteString(fmt.Sprintf(format, r))
				}
			default:
				want.WriteRune(r)
			}
		}
		if got := jsonEscaped(value, style); got != want.String() {
			t.Errorf("%+v:\n got %q\nwant %q", style, got, want.String())
		}
	}
}

// The encodings of one value that repeat one another are dropped as they are made, and zeroed;
// a value adds the ones that differ, and nothing of it stays behind for the next value.
func TestTaintDropsRepeatedFormsOfAValue(t *testing.T) {
	taint := NewTaint()
	taint.mu.Lock()
	defer taint.mu.Unlock()
	taint.addLocked("abcdefgh")
	forms := len(taint.forms)
	for i, f := range taint.forms {
		for _, g := range taint.forms[:i] {
			if bytes.Equal(f, g) {
				t.Errorf("%q twice", f)
			}
		}
	}
	if len(taint.valueForms) != 0 {
		t.Fatalf("%d forms of the last value kept", len(taint.valueForms))
	}
	taint.rebuildLocked()
	if len(taint.index.sorted) != forms {
		t.Fatalf("%d forms, %d after the rebuild", forms, len(taint.index.sorted))
	}
	same, again := []byte("ABCDEFGH-x"), []byte("ABCDEFGH-x")
	taint.addBytesForm(same)
	taint.addBytesForm(again)
	taint.endValue()
	if len(taint.forms) != forms+1 || !bytes.Equal(again, make([]byte, len(again))) || string(same) != "ABCDEFGH-x" {
		t.Fatalf("%d forms after %d, the copy %q", len(taint.forms), forms, again)
	}
	taint.mu.Unlock()
	taint.AddBytes([]byte("raw secret bytes"))
	taint.AddLogin("bob", "hunter2-prod")
	taint.mu.Lock()
	if len(taint.valueForms) != 0 {
		t.Fatalf("%d forms kept after AddBytes and AddLogin", len(taint.valueForms))
	}
}
