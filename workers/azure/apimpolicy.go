package azure

import (
	"context"
	"strconv"
	"strings"
)

// API Management policies are XML, and the values of their attributes and
// elements may be policy expressions: C# code in @(...) or @{...}. In the raw
// format (rawxml) an expression keeps the quotes of its string literals, so a
// quote inside it does not end the value, and only a reader that knows C#
// literals finds where a tag ends. The xml format escapes the same code, and
// writes those quotes as &quot;.
//
// maskPolicy is such a reader. It reads the tags of a text from left to
// right, and a tag that breaks off is read again from just after its '<'. A
// crafted text can make each of many such tags read the same code far ahead,
// so the scan remembers strings and comments that close far ahead, and how
// the code after them went on, and it counts the bytes it examines: past a
// budget it reads as code only the tags that may hold a secret, and past a
// hard limit it reads each tag left once, and each byte as code once at most,
// so that its work stays linear in the length of the text whatever the text
// holds (see policyScan.maxSteps). It stops when the call it masks for ends.
//
// It masks the value attributes of an element whose name attribute names a
// secret (<set-variable name="apiKey" value="..."/>), the <value> children of
// an element that sets or checks a secret header or query parameter, and the
// <key> children of signing and decryption keys. Of a value it masks the
// literal text, and keeps what holds no secret: named-value references
// ({{name}}), whose values the model cannot read, and the code of an
// expression. In code it masks the string literals and comments, except a
// string that names a variable, a header, a query parameter or a field: an
// index (context.Variables["token"]) or the first argument of a lookup
// (GetValueOrDefault("code", "")). A character literal, such as the ' ' of
// Split(' '), holds one character and stays.
//
// The format of a text is unknown, and the two read a character reference
// in a string differently: in rawxml &quot; there is text, in xml a quote. A
// string opened by a quote written as a quote ends at such a quote, and one
// opened by a reference ends at a reference, as each format writes them; a
// block comment opened by plain characters ends at plain ones. A string or
// comment that holds its closing character written the other way would end
// elsewhere in the other format, so the rest of its value is masked.
//
// clipped says that the text was cut short, as a clipped answer is: a secret
// element that never closes runs to its end.
func maskPolicy(ctx context.Context, text string, clipped bool) (string, int) {
	if strings.IndexByte(text, '<') < 0 {
		return text, 0
	}
	s := newPolicyScan(text)
	s.ctx, s.clipped = ctx, clipped
	s.run()
	return s.result()
}

// policyScan masks one text. It copies the text to out as it goes and never
// writes behind last, so the parts it masks are in order and never overlap.
type policyScan struct {
	text    string
	ctx     context.Context // the call masked for; nil in tests
	clipped bool            // the text was cut short (see maskPolicy)
	out     strings.Builder
	last    int  // text[:last] is in out or masked
	hidden  int  // parts masked
	count   int  // values masked
	secret  bool // the <value> and <key> children of the open element are secrets
	steps   int  // bytes examined
	budget  int  // bytes the text may make the scan examine before the fallback
	limit   int  // bytes it may examine before the final reading
	check   int  // steps at which the scan next checks whether the call ended
	at      int  // where the current tag starts
	reach   int  // the furthest byte reading the current tag examined, as counted
	skip    int  // bytes up to reach that what is remembered spared it
	first   int  // what the first reading of the tag examined, while it is read again
	cut     bool // reading the current tag stopped where the steps ran out
	done    bool // the call masked for has ended
	// fallback says that the budget ran out, and final that the limit ran
	// out too (see run).
	fallback, final bool
	tag             tagNames
	value           valueParts
	// spare is what the masks of values may still add to the text beyond one
	// mask for each value (see flush).
	spare int
	// none holds, for each kind of string and comment, the first position
	// from which one was read to the end of the text without closing, so
	// that no other one is read that far again; far holds one of each kind
	// that closed (see remember), and after how the code after a string or
	// comment went on (see code).
	none    [kinds]int
	far     [kinds]far
	after   resume
	closers [2]closer // the closing tags of <value> and <key> found last
	eol     closer    // a line end in the value being masked (see lineEnd)
	// tagless is the first position from which the final reading found no
	// '>' followed by '<' (see nextTag).
	tagless int
	// generic is what the last lookaheads for type arguments that failed
	// read (see generics).
	generic span
	// lexed is how far the final reading has read code, and readOn says that
	// it has already gone on reading code in the text of a string or comment
	// that never closes (see finalCode).
	lexed  int
	readOn bool
	// lastQuote holds, once found, one past the last '"' and the last '\''
	// of the text, or -1 for none (see quoteAfter).
	lastQuote [2]int
	// regex is what the patterns of secret names may still read, and names
	// holds the names they decided.
	regex int
	names map[string]bool
}

// tagNames is what the attributes of a start tag say in its first reading.
type tagNames struct {
	named, valued bool // it has a name attribute, and a value attribute
	cut           bool // a name attribute is cut off by the end of the text
	maybe         [2]string
	n             int // names in maybe: those that may name a secret
	// many says that the tag has more names that may name a secret than
	// maybe holds, or one too long to test; it is taken as secret.
	many bool
}

// valueParts collects the parts of one value that are to be masked.
type valueParts struct {
	n        int // parts; past maxParts only from and to are kept
	kept     [maxParts]span
	from, to int // from the start of the first part to the end of the last
	size     int // bytes in the kept parts
}

type span struct{ start, end int }

// closer is the first closing tag at or after from: it starts at at, or at
// is -1 when there is none, and ends at end.
type closer struct{ from, at, end int }

// far is a string or comment that a reading read from from, whose text ends
// at to and whose close ends at end. mark is the last position in its text
// of what the other format reads differently, or -1. One of its kind that
// opens inside it opens at a position its reading passed, and reads the
// same text to the same close.
type far struct{ from, to, end, mark int }

// resume says that code read without masking from at, after a string or
// comment, at bracket depth depth, inside holes holes of interpolated
// strings, closed by closing and with the flags of a lookup in flags, ended
// at end, and whether it closed.
type resume struct {
	at, depth, holes, end int
	closing, flags        byte
	ok                    bool
}

type policyAttr struct {
	name       string
	start, end int // the value, without its quotes; start is -1 when there is none
	kind       int
}

const (
	plainValue = iota
	exprValue  // a policy expression, from its @ to after its closing bracket
	brokenValue
)

// Kinds of strings and comments whose readings are remembered.
const (
	rawString = iota // a regular string opened by a quote
	refString        // a regular string opened by a reference
	rawBlock         // a block comment opened by plain characters
	refBlock         // a block comment opened by a reference
	lineComment
	kinds
)

// Code that went on for farAhead bytes or more after a string or comment is
// worth remembering (see code).
const farAhead = 256

// maxHoles bounds how deep holes of interpolated strings may nest in one
// expression.
const maxHoles = 16

// maxParts bounds the parts of one value that are kept to be masked one by
// one.
const maxParts = 64

// Names longer than these are not tested and are taken as secret: no name
// of a policy is anywhere near as long.
const (
	maxName    = 256
	maxNameRaw = 4096
)

// budgetOut is what element returns when the steps reached the bound, or the
// call ended, before a reading of code in the tag (see over).
const budgetOut = -1

func newPolicyScan(text string) *policyScan {
	n := len(text)
	s := &policyScan{text: text, budget: 8*n + 1<<10, regex: 1<<16 + n/16, spare: n/4 + 1<<12}
	s.limit = s.budget + 8*n
	for k := range s.none {
		s.none[k] = n + 1
		s.far[k].from = -1
	}
	for k := range s.closers {
		s.closers[k].from = n + 1
	}
	s.eol.from, s.after.at, s.tagless = n+1, -1, n+1
	return s
}

// run reads the tags of the text in order. A policy needs a few readings of
// each byte. A crafted text can make the scan read the same bytes again and
// again, so it counts them, and before each reading of code it checks what
// it has spent. When the budget runs out, the tag where it ran out and the
// rest are read in the fallback: as plain XML, and as code only the tags
// that may hold a secret or that break off. When the limit runs out too,
// they are read in the final reading, which reads code only to find where an
// expression ends, each byte once at most, and goes on where each tag ends
// or breaks off. So the steps stay within maxSteps.
//
// When the call ends, the scan stops, masks the rest of the text, which it
// has not read, and notes the stop for the caller (see execute). A rest
// without tags holds nothing to mask, so a scan that reached it is complete.
func (s *policyScan) run() {
	t := s.text
	for i := 0; i < len(t); {
		j := strings.IndexByte(t[i:], '<')
		if j < 0 {
			return
		}
		if s.ended(s.steps) {
			s.hideRest(i)
			noteMaskingStopped(s.ctx)
			return
		}
		p := i + j
		for !s.final && s.steps >= s.bound() {
			s.final, s.fallback = s.fallback, true
		}
		s.at, s.reach, s.skip, s.cut = p, p, 0, false
		next := s.element(p)
		s.steps += max(s.reach-p-s.skip, 0)
		if next == budgetOut {
			// The next way of reading reads the tag again. A mask the last
			// reading wrote stays, and is neither written nor counted again:
			// nothing is written behind last.
			s.final, s.fallback = s.fallback, true
			i = p
			continue
		}
		if s.last == len(t) {
			return
		}
		i = max(next, s.last)
	}
}

// bound is what the steps may reach before the scan reads in the next way.
func (s *policyScan) bound() int {
	if s.fallback {
		return s.limit
	}
	return s.budget
}

// maxSteps bounds the steps of the scan. The scan checks the steps, with all
// that the readings of the current tag examined, before each reading of code
// and of the text of a secret element, and reads in the next way once they
// reach the bound. So only the tag it reads then passes the bound, by what
// it reads after one check: a value read as code, which counts a byte twice
// at most (read, and looked at for type arguments, see generics), and as XML
// up to its quote; or the code of a value read again to mask it, three times
// (read, its strings collected, searched for a line end); or the text of a
// secret element, searched for its closing tag and its line end and masked;
// and one name, decoded and counted, and the patterns of a tag's names. That
// is three counts of each byte and 5 KiB at most. The final reading counts a
// byte thirteen times at most. In the one tag or text it lies in, five
// times: as XML, once more if the tag may hold a secret (see finalMask), and
// as a name twice, or as a value masked, searched for '<' or read as code,
// each byte once at most, and looked at for type arguments. And eight times
// in the searches that may run to the end of the text, which run once each:
// for each kind of closing tag, for each kind of quote that does not close,
// for the last quote of each kind (see quoteAfter), for the next tag (see
// nextTag) and for the end of the first string or comment that never closes,
// whose text may still be read as code (see finalCode). So the steps pass the
// larger bound by 16 for each byte and 5 KiB at most, within what this
// allows.
func (s *policyScan) maxSteps() int {
	return max(s.budget, s.limit) + 16*len(s.text) + 1<<13
}

// over reports, before code or the text of a secret element is read, that
// the steps, with what reading the current tag examined so far, reached the
// bound, or that the call ended; the tag is then read again in the next way,
// or not at all (see run).
func (s *policyScan) over() bool {
	if spent := s.steps + s.first + max(s.reach-s.at-s.skip, 0); !s.final && (s.ended(spent) || spent >= s.bound()) {
		s.cut = true
	}
	return s.cut
}

// ended reports whether the call masked for has ended, given the steps spent
// so far. It asks every 64 KiB of steps.
func (s *policyScan) ended(spent int) bool {
	if !s.done && s.ctx != nil && spent >= s.check {
		s.check = spent + 1<<16
		s.done = s.ctx.Err() != nil
	}
	return s.done
}

// element reads the tag at p, which holds '<', masks what it must and returns
// where the scan goes on.
func (s *policyScan) element(p int) int {
	t := s.text
	if p+1 < len(t) && t[p+1] == '/' {
		return s.closingTag(p)
	}
	name := tagName(t, p+1)
	if name == "" {
		return p + 1
	}
	attrs := p + 1 + len(name)
	s.tag = tagNames{}
	end, ok, self := s.startTag(attrs, false, !s.fallback)
	if s.cut {
		return budgetOut
	}
	var mask bool
	if s.final {
		// Names that may name a secret are taken as secret, and a tag that
		// may hold one is masked without reading its code.
		if mask = s.finalCandidate(name, ok); mask {
			end, ok, self = s.finalMask(attrs, s.mayName(name), policyElement(name) && !s.tag.named)
		}
	} else {
		if s.fallback && (!ok || s.mayName(name)) {
			// A plain reading cannot tell where an expression with quotes
			// ends, nor see the names after it, so a tag that breaks off or
			// may hold a secret is read again as the full scan reads it.
			s.tag = tagNames{}
			var cut bool
			if end, ok, self, cut = s.again(attrs, false, true); cut {
				return budgetOut
			}
		}
		// Only a tag that holds a value or opens one can hold a secret, so
		// only there are names tested.
		mask = (s.tag.valued || headerElement(name)) && s.secretName()
		if !ok && policyElement(name) {
			// A tag cut off by the end of the text, as a clipped answer may
			// be, can hold its value before a name it never reached or that
			// was cut.
			mask = mask || end >= len(t) && (!s.tag.named || s.tag.cut)
		}
		if mask {
			// The name may follow the values, so they are masked in a second
			// reading of the tag, which checks the steps as the first one
			// does.
			var cut bool
			if end, ok, self, cut = s.again(attrs, true, true); cut {
				return budgetOut
			}
		}
	}
	switch name {
	case "set-header", "set-query-parameter", "check-header":
		s.secret = mask && !self
	case "issuer-signing-keys", "decryption-keys":
		s.secret = !self
	case "value", "key":
		if s.secret && !self {
			// A tag that breaks off may still open the value.
			if !ok {
				end = attrs
			}
			return s.content(end, name)
		}
	}
	if !ok && !s.final {
		// What breaks off is not a tag, and what it seemed to hold is read
		// again. The final reading reads nothing twice: it goes on where the
		// tag broke off.
		return p + 1
	}
	return end
}

// again reads the attributes of the current tag once more, from attrs, and
// counts what it examined; cut reports that it stopped before it read code
// (see over).
func (s *policyScan) again(attrs int, mask, lex bool) (end int, ok, self, cut bool) {
	r, k := s.reach, s.skip
	// What the first reading examined is counted when the tag ends (see
	// run), and the checks of this reading count it too.
	s.first = max(r-s.at-k, 0)
	s.reach, s.skip = attrs, 0
	end, ok, self = s.startTag(attrs, mask, lex)
	cut = s.cut
	s.steps += max(s.reach-attrs-s.skip, 0)
	s.reach, s.skip, s.first = r, k, 0
	return end, ok, self, cut
}

// mayName reports whether a tag that a plain reading read may hold a
// secret: it holds a value or opens one, and has a name that may name a
// secret.
func (s *policyScan) mayName(name string) bool {
	g := &s.tag
	return (g.valued || headerElement(name)) && (g.many || g.cut || g.n > 0)
}

// finalCandidate reports whether the final reading masks the values of a
// tag: it may hold a secret, or it broke off, as one with quotes or a '<' in
// an expression does, before names the reading did not see, and it holds a
// value or is a policy element.
func (s *policyScan) finalCandidate(name string, ok bool) bool {
	return s.mayName(name) || !ok && (s.tag.valued || policyElement(name))
}

// finalMask masks, in the final reading, the values of a tag that may hold a
// secret, from i, just after its name, and returns where the tag ends,
// whether it ends as a tag does and whether it closes itself. secret says
// that a name the plain reading of the tag saw may name a secret, and
// nameless that the tag is a policy element in which it saw no name, which
// the full scan takes to follow a value that runs to the end of the text.
//
// The code of an expression, which may hold quotes, '>' and '<', is read
// once, to find where it ends (see finalCode), and a value that is one is
// masked whole; any other value is masked from quote to quote. Where a value
// never closes, or its expression breaks off, the formats may disagree about
// where it ends: a secret value, or one of a policy element without a name
// that no quote closes, is masked to the end of the text, as the full scan
// masks it, and any other value as far as the plain reading reads it, where
// the tag goes on, as the full scan reads a tag that breaks off again from
// its start. Where an expression in code read before starts, which is not
// read again, the rest of the text is masked from it. Where the tag breaks
// off, what follows is masked up to the next tag (see brokenOff), or to the
// end of the text from a '<' that a value of the tag held, as the full scan
// may read a tag there.
func (s *policyScan) finalMask(i int, secret, nameless bool) (end int, ok, self bool) {
	t := s.text
	from, before := i, s.hidden
	// read is the furthest that reading code went, which may be past where
	// the tag goes on.
	read := i
	// lt is where a '<' first lies in a value of the tag that closes with a
	// quote. The full scan reads what a tag that breaks off held again, and
	// may read a tag there, so the rest of the text is masked from there when
	// the tag breaks off.
	lt := -1
	breaks := func(at int) int {
		if lt >= 0 {
			s.addPart(lt, len(t))
			return len(t)
		}
		return s.brokenOff(at)
	}
	for end = -1; end < 0; {
		for i < len(t) && xmlSpace(t[i]) {
			i++
		}
		switch {
		case i >= len(t):
			end = i
			continue
		case t[i] == '>':
			end, ok = i+1, true
			continue
		case t[i] == '/' && i+1 < len(t) && t[i+1] == '>':
			end, ok, self = i+2, true, true
			continue
		}
		n := i
		for i < len(t) && attrByte(t[i]) {
			i++
		}
		value := t[n:i] == "value"
		for i < len(t) && xmlSpace(t[i]) {
			i++
		}
		if i == n || i >= len(t) || t[i] != '=' {
			// What follows is not an attribute.
			end = breaks(n)
			continue
		}
		for i++; i < len(t) && xmlSpace(t[i]); i++ {
		}
		if i >= len(t) {
			end = i
			continue
		}
		v := i
		if q := t[v]; q != '"' && q != '\'' {
			for i < len(t) && bareByte(t[i]) && !(t[i] == '/' && i+1 < len(t) && t[i+1] == '>') {
				i++
			}
			if value {
				s.literal(v, i)
			}
			continue
		}
		q := t[v]
		v++
		expr := expressionAt(t, v)
		if expr {
			code, closed, unread := s.finalCode(v, q)
			read = max(read, code)
			if closed >= 0 {
				if value {
					s.literal(v, code)
				}
				i = closed
				continue
			}
			i = code
			if unread || value && (secret || nameless && !s.quoteAfter(v, q)) {
				// A secret value that breaks off runs to the end of the
				// text, as the full scan masks it, and so does one of a
				// policy element without a name that no quote closes. An
				// expression that was not read may hold '<' and quotes in
				// its code and strings, and the full scan reads the names
				// and values that follow where it closes, so the rest of the
				// text is masked from it, whatever attribute holds it.
				s.addPart(v, len(t))
				end = len(t)
				continue
			}
		}
		if value && !expr {
			k := s.closeQuote(v, q)
			switch {
			case k < 0 && (secret || nameless):
				// So does a value that never closes, of a tag that may hold
				// a secret or of a policy element without a name.
				s.addPart(v, len(t))
				end = len(t)
				continue
			case k < 0:
				// Any other runs to the next tag.
				end = breaks(v)
				continue
			}
			if lt < 0 {
				s.steps += k - v
				if j := strings.IndexByte(t[v:k], '<'); j >= 0 {
					lt = v + j
				}
			}
			s.literal(v, k)
			i = k + 1
			continue
		}
		// The value ends at its quote, as XML has it, or where a tag may
		// start, as the plain reading reads it, and the tag goes on there. A
		// value that is an expression that broke off is masked so far.
		k := quoteOrTag(t[v:], q)
		e := len(t)
		switch {
		case k < 0:
			i, end = len(t), len(t)
		case t[v+k] == '<':
			// A tag may start here.
			i, end, e = v+k, v+k, v+k
		default:
			i, e = v+k+1, v+k
		}
		if value {
			s.addPart(v, e)
		}
	}
	s.steps += max(i, read) - from
	s.flush()
	if s.hidden > before {
		s.count++
	}
	return end, ok, self
}

// finalCode reads, in the final reading, the code of the expression in the
// value from v, opened by q, once, to find where it ends. It returns where the
// reading of the code stopped, and where the value closes, after its quote,
// or -1 when the expression breaks off or does not end the value: where the
// value ends is then unknown in either format. Code that an expression that
// broke off read is not read again, so that the final reading reads each byte
// as code once at most: an expression that starts inside it is not read, and
// unread reports it. Where that one ends is unknown too, as a crafted
// expression before a policy can read on through the policy, whose
// expressions the full scan reads and ends where they close.
//
// The text of a string or comment that runs to the end of the text without
// closing is only searched for its end, not read as code. The first time one
// does, an expression that starts in its text is still read, so that a
// crafted one before a policy does not keep the policy's expressions from
// being read; after that, the text of one is taken as read, so that besides
// reading it as code, the final reading reads each byte in such a search
// once more at most (see maxSteps).
func (s *policyScan) finalCode(v int, q byte) (code, closed int, unread bool) {
	t := s.text
	at := v
	for xmlSpace(t[at]) {
		at++
	}
	if at < s.lexed {
		return at, -1, true
	}
	// The tag's reading counts the code with its value. What what is
	// remembered spared the code is not taken off the count of the tag's
	// plain reading.
	skip, none := s.skip, s.none
	e, ok := lexer{s: s}.expression(at)
	s.skip = skip
	lexed := e
	for k := range none {
		// A string or comment that this reading found never to close, which
		// is where it stopped, starts its text where the code it read ends.
		if s.none[k] < none[k] && !s.readOn {
			lexed, s.readOn = s.none[k], true
		}
	}
	s.lexed = max(s.lexed, lexed)
	k := e
	for ok && k < len(t) && xmlSpace(t[k]) {
		k++
	}
	if !ok || k >= len(t) || t[k] != q {
		return e, -1, false
	}
	return e, k + 1, false
}

// quoteAfter reports whether a quote q follows v, as one that closes a value
// opened before v does. The last quote of each kind is found once.
func (s *policyScan) quoteAfter(v int, q byte) bool {
	k := 0
	if q == '\'' {
		k = 1
	}
	if s.lastQuote[k] == 0 {
		s.steps += len(s.text)
		s.lastQuote[k] = strings.LastIndexByte(s.text, q) + 1
		if s.lastQuote[k] == 0 {
			s.lastQuote[k] = -1
		}
	}
	return s.lastQuote[k] > v
}

// expressionAt reports whether a policy expression, @(...) or @{...}, starts
// at i, after any spaces.
func expressionAt(t string, i int) bool {
	for i < len(t) && xmlSpace(t[i]) {
		i++
	}
	return i+1 < len(t) && t[i] == '@' && (t[i+1] == '(' || t[i+1] == '{')
}

// closeQuote returns where the value from v, opened by q, closes, or -1.
func (s *policyScan) closeQuote(v int, q byte) int {
	n := strings.IndexByte(s.text[v:], q)
	if n < 0 {
		// The final reading reads on from here, and no value after here
		// opens with q, so the rest is searched once for each kind of
		// quote.
		s.steps += len(s.text) - v
		return -1
	}
	return v + n
}

// brokenOff collects what follows i in a tag that broke off there, in the
// final reading, to be masked up to the next tag, and returns where that
// starts. When a quote or another '<' comes first, the next tag may lie in a
// quoted value, such as a string of an expression, which the final reading
// cannot find the end of from here, or start at that '<', as the full scan
// reads what follows again, so the rest of the text is masked.
func (s *policyScan) brokenOff(i int) int {
	t := s.text
	if i >= len(t) || t[i] == '<' {
		return i
	}
	e := s.nextTag(i)
	s.steps += e - i
	if strings.IndexAny(t[i:e], `"'<`) >= 0 {
		e = len(t)
	}
	s.addPart(i, e)
	return e
}

// quoteOrTag returns where the attribute value v, opened by q, closes, or
// where a '<' in it may start a tag, or -1. The final reading breaks off at
// such a '<', so that a value that never closes hides no tag after it.
func quoteOrTag(v string, q byte) int {
	if q == '"' {
		return strings.IndexAny(v, `"<`)
	}
	return strings.IndexAny(v, `'<`)
}

// nextTag returns where the tag after one that broke off at i is taken to
// start, in the final reading: at the first '<' from i that follows a '>'
// and spaces, as a tag does after one that closed, or else at the first
// '<', or at the end of the text. The final reading goes on from there, so
// each byte is searched once, except where no '>' followed by '<' is left:
// from where that is so, the rest is not searched again.
func (s *policyScan) nextTag(i int) int {
	t := s.text
	if i < s.tagless {
		for j := i; ; {
			n := strings.IndexByte(t[j:], '>')
			if n < 0 {
				s.steps += len(t) - i
				s.tagless = i
				break
			}
			for j += n + 1; j < len(t) && xmlSpace(t[j]); j++ {
			}
			if j < len(t) && t[j] == '<' {
				s.steps += j - i
				return j
			}
		}
	}
	n := strings.IndexByte(t[i:], '<')
	if n < 0 {
		n = len(t) - i
	}
	s.steps += n
	return i + n
}

// closingTag reads the closing tag at p. Closing an element that holds
// secret values ends them.
func (s *policyScan) closingTag(p int) int {
	t := s.text
	name := tagName(t, p+2)
	i := p + 2 + len(name)
	for i < len(t) && xmlSpace(t[i]) {
		i++
	}
	s.seen(i)
	if name == "" || i >= len(t) || t[i] != '>' {
		return p + 1
	}
	switch name {
	case "set-header", "set-query-parameter", "check-header", "issuer-signing-keys", "decryption-keys":
		s.secret = false
	}
	return i + 1
}

// startTag reads the attributes of a start tag from i, just after its name,
// and returns where the tag ends, whether it ends as a tag does (with > or
// />) and whether it closes itself. Otherwise it breaks off where no
// attribute can start, such as at a '<', or at the end of the text. It notes
// in s.tag what the attributes say, or with mask set masks the value
// attributes instead. With lex set it reads expressions as code (see
// attrValue), and first checks the steps (see over).
func (s *policyScan) startTag(i int, mask, lex bool) (end int, ok, self bool) {
	t := s.text
	for {
		for i < len(t) && xmlSpace(t[i]) {
			i++
		}
		s.seen(i)
		if i >= len(t) {
			return i, false, false
		}
		switch t[i] {
		case '>':
			return i + 1, true, false
		case '/':
			if s.seen(i + 1); i+1 < len(t) && t[i+1] == '>' {
				return i + 2, true, true
			}
			return i, false, false
		}
		n := i
		for i < len(t) && attrByte(t[i]) {
			i++
		}
		if i == n {
			return i, false, false
		}
		a := policyAttr{name: t[n:i], start: -1}
		j := i
		for j < len(t) && xmlSpace(t[j]) {
			j++
		}
		if j < len(t) && t[j] == '=' {
			for j++; j < len(t) && xmlSpace(t[j]); j++ {
			}
			if lex && s.over() {
				return j, false, false
			}
			if i = s.attrValue(&a, j, lex); a.start < 0 {
				s.seen(i)
				return i, false, false
			}
		}
		switch {
		case a.start < 0:
		case mask && a.name == "value":
			if a.kind == exprValue && s.over() {
				// Masking reads the code again, so the steps are checked
				// again.
				return i, false, false
			}
			s.maskValue(a)
		case mask:
		case a.name == "value":
			s.tag.valued = true
		case a.name == "name":
			s.noteName(a)
		}
	}
}

// attrValue reads the value of an attribute from j, just after its '=', and
// returns where the tag goes on. Without lex it reads a value as plain XML,
// to its closing quote, whatever it holds; the final reading, which reads
// nothing twice, breaks it off at a '<', where a tag may start.
func (s *policyScan) attrValue(a *policyAttr, j int, lex bool) int {
	t := s.text
	if j >= len(t) {
		return j
	}
	q := t[j]
	if q != '"' && q != '\'' {
		// HTML allows a value without quotes, which ends at a space or at
		// the end of the tag.
		k := j
		for k < len(t) && bareByte(t[k]) && !(t[k] == '/' && k+1 < len(t) && t[k+1] == '>') {
			k++
		}
		s.seen(k)
		if k > j {
			a.start, a.end = j, k
		}
		return k
	}
	v := j + 1
	a.start = v
	at := v
	for at < len(t) && xmlSpace(t[at]) {
		at++
	}
	if lex && at+1 < len(t) && t[at] == '@' && (t[at+1] == '(' || t[at+1] == '{') {
		skip := s.skip
		e, ok := lexer{s: s}.expression(at)
		k := e
		for ok && k < len(t) && xmlSpace(t[k]) {
			k++
		}
		if ok && k < len(t) && t[k] == q {
			s.seen(k)
			a.start, a.end, a.kind = at, e, exprValue
			return k + 1
		}
		// The tag goes on after the next quote, as XML has it, but where
		// the value ends is unknown. The rest of the tag may read again
		// what the code read, so the code is counted on its own, less what
		// what is remembered spared it.
		s.steps += max(e-at-(s.skip-skip), 0)
		s.skip = skip
		a.kind = brokenValue
	}
	var k int
	if s.final {
		k = quoteOrTag(t[v:], q)
	} else {
		k = strings.IndexByte(t[v:], q)
	}
	if k < 0 {
		s.seen(len(t))
		a.end, a.kind = len(t), brokenValue
		return len(t)
	}
	s.seen(v + k)
	a.end = v + k
	if t[v+k] == '<' {
		a.kind = brokenValue
		return v + k
	}
	return v + k + 1
}

// noteName notes a name attribute in the first reading of a tag. Whether its
// name may name a secret is cheap to tell; the patterns that decide it cost
// far more per byte, and run only once the tag is known to hold a value (see
// secretName).
func (s *policyScan) noteName(a policyAttr) {
	g := &s.tag
	g.named = true
	// A name that breaks off, at the end of the text or where the final
	// reading stops at a '<', may name anything.
	g.cut = g.cut || a.end >= len(s.text) || a.kind == brokenValue
	if a.end-a.start > maxNameRaw {
		g.many = true
		return
	}
	v := s.unescape(a.start, a.end)
	if len(v) > maxName {
		g.many = true
		return
	}
	s.steps += len(v)
	switch {
	case !mayNameSecret(v):
	case g.n == len(g.maybe):
		g.many = true
	default:
		g.maybe[g.n] = v
		g.n++
	}
}

// secretName reports whether a name attribute of the current tag names a
// secret.
func (s *policyScan) secretName() bool {
	g := &s.tag
	if g.many {
		return true
	}
	for _, v := range g.maybe[:g.n] {
		if s.patternSecret(v) {
			return true
		}
	}
	return false
}

// patternSecret runs the patterns of secret names on a name. They read each
// name once, and at most what s.regex allows, which a policy, whose names
// repeat, never reaches; past it a name is taken as secret.
func (s *policyScan) patternSecret(v string) bool {
	if secret, ok := s.names[v]; ok {
		return secret
	}
	// A call costs about as much as reading 16 more bytes.
	cost := len(v) + 16
	if s.regex < cost {
		return true
	}
	s.regex -= cost
	s.steps += len(v)
	secret := secretParam(v)
	if s.names == nil {
		s.names = make(map[string]bool)
	}
	if len(s.names) < 256 {
		s.names[v] = secret
	}
	return secret
}

// secretWords holds a word of each pattern of a secret name: a name that
// holds none of them, folded as the patterns fold case, matches none.
var secretWords = []string{"pass", "pwd", "secret", "token", "key", "credential", "connection", "sas", "slot", "psk", "bsl", "data", "pfx", "authorization", "cookie"}

// mayNameSecret reports whether secretParam may report the name.
func mayNameSecret(name string) bool {
	// Only a name of four characters or fewer, which take 16 bytes at most,
	// lowers to code or sig.
	if l := name; len(l) <= 16 {
		if l = strings.ToLower(l); l == "code" || l == "sig" {
			return true
		}
	}
	f := fold(name)
	for _, w := range secretWords {
		if strings.Contains(f, w) {
			return true
		}
	}
	return false
}

// content masks the text of a secret <value> or <key> element, which starts
// at i, and returns where the scan goes on: after its closing tag, or where
// the text of an element that never closes is taken to end.
func (s *policyScan) content(i int, name string) int {
	t := s.text
	j := i
	for j < len(t) && xmlSpace(t[j]) {
		j++
	}
	s.seen(j + 1)
	// The text is read as code, searched for its closing tag and its line
	// end, and masked, so the steps are checked first.
	if s.over() {
		return budgetOut
	}
	code := -1
	if j+1 < len(t) && t[j] == '@' && (t[j+1] == '(' || t[j+1] == '{') {
		// The start tag may have read the same bytes, when it broke off, so
		// the code is counted on its own, less what what is remembered
		// spared it. The final reading reads it too, as its strings may hold
		// the closing tag, but not where an expression that broke off read
		// (see finalCode).
		skip := s.skip
		e, ok := j, false
		if !s.final || j >= s.lexed {
			e, ok = lexer{s: s}.expression(j)
		}
		s.steps += max(e-j-(s.skip-skip), 0)
		s.skip = skip
		if !ok {
			// Where a broken expression ends is unknown.
			s.hideRest(i)
			return len(t)
		}
		code = e
	}
	from := max(j, code)
	c, end := s.closing(from, name)
	if c < 0 {
		c = s.unclosed(from, name)
		end = c
	}
	before := s.hidden
	switch {
	case code >= 0 && !s.final:
		// Masking reads the code again, so the steps are checked again.
		if s.over() {
			return budgetOut
		}
		s.steps += code - j
		s.maskCode(j, c)
		s.literal(code, c)
	default:
		// The final reading masks an expression whole, as text.
		s.literal(i, c)
	}
	s.flush()
	if s.hidden > before {
		s.count++
	}
	return end
}

// unclosed returns where the text of a secret <value> or <key> element that
// starts at i and never closes is taken to end. In a text cut short, as a
// clipped answer is, it runs to the end. Otherwise a key, which tools wrap
// over lines, ends at the next tag or with the text, and a value, which may
// be one in prose that names the elements, ends with its line or at the next
// tag.
func (s *policyScan) unclosed(i int, name string) int {
	t := s.text
	c := len(t)
	if !s.clipped {
		stops := "<\r\n"
		if name == "key" {
			stops = "<"
		}
		if n := strings.IndexAny(t[i:], stops); n >= 0 {
			c = i + n
		}
	}
	s.steps += c - i
	return c
}

// closing finds the first closing tag of a <value> or <key> element at or
// after i and returns where it starts and ends, or -1 when there is none. It
// remembers what it found, so that the elements of a text that never close
// do not make it search the rest of the text again and again.
func (s *policyScan) closing(i int, name string) (int, int) {
	m := &s.closers[0]
	if name == "key" {
		m = &s.closers[1]
	}
	if m.from <= i && (m.at < 0 || i <= m.at) {
		return m.at, m.end
	}
	t, tag := s.text, "</"+name
	for j := i; ; {
		n := strings.Index(t[j:], tag)
		if n < 0 {
			s.steps += len(t) - j
			*m = closer{from: i, at: -1, end: -1}
			return -1, -1
		}
		e := j + n + len(tag)
		for e < len(t) && xmlSpace(t[e]) {
			e++
		}
		s.steps += e - j
		if e < len(t) && t[e] == '>' {
			*m = closer{from: i, at: j + n, end: e + 1}
			return j + n, e + 1
		}
		j = e
	}
}

// maskValue masks the value of a value attribute and counts it when it held
// anything to mask.
func (s *policyScan) maskValue(a policyAttr) {
	before := s.hidden
	switch a.kind {
	case exprValue:
		s.steps += a.end - a.start
		s.maskCode(a.start, a.end)
	case brokenValue:
		// Where a value that does not close ends is unknown.
		s.addPart(a.start, len(s.text))
	default:
		s.literal(a.start, a.end)
	}
	s.flush()
	if s.hidden > before {
		s.count++
	}
}

// maskCode collects the string literals and comments of the expression at
// start, in a value that ends at end, to be masked.
func (s *policyScan) maskCode(start, end int) {
	lexer{s: s, mask: true, end: end}.expression(start)
}

// literal collects the parts of text[start:end] around its named-value
// references, {{name}}, to be masked.
func (s *policyScan) literal(start, end int) {
	t := s.text
	s.steps += end - start
	part := start
	for i := start; i+1 < end; {
		if n := reference(t[i:end]); n > 0 {
			s.addPart(part, i)
			i += n
			part = i
		} else {
			i++
		}
	}
	s.addPart(part, end)
}

// addPart collects text[start:end], without the space around it, as a part
// of the value being masked, unless it is blank. Parts come in order, but a
// part that starts before the last ones covers them: it is the rest of a
// value that the formats would read differently. A part that overlaps or
// touches the last one joins it, so the parts kept never overlap and each
// is masked once.
func (s *policyScan) addPart(start, end int) {
	t := s.text
	for start < end && xmlSpace(t[start]) {
		start++
	}
	for end > start && xmlSpace(t[end-1]) {
		end--
	}
	start = max(start, s.last)
	if start >= end {
		return
	}
	v := &s.value
	if v.n == 0 {
		v.from, v.to = start, end
	}
	v.from, v.to = min(v.from, start), max(v.to, end)
	if v.n > maxParts {
		return
	}
	for v.n > 0 && v.kept[v.n-1].start >= start {
		v.n--
		v.size -= v.kept[v.n].end - v.kept[v.n].start
	}
	if v.n > 0 && v.kept[v.n-1].end >= start {
		k := &v.kept[v.n-1]
		if end > k.end {
			v.size += end - k.end
			k.end = end
		}
		return
	}
	if v.n == maxParts {
		v.n++
		return
	}
	v.kept[v.n] = span{start, end}
	v.n++
	v.size += end - start
}

// flush masks the parts collected for a value. Each part is masked on its
// own, so that the code and named values between them stay readable, while
// the bytes that the masks of a value add beyond one mask fit in what the
// whole text may still add: a quarter of its length and 4 KiB. Past that,
// and for a value with more than maxParts parts, the value is masked once
// from its first part to its last, so masking makes a text longer by that
// allowance and one mask for each value at most.
func (s *policyScan) flush() {
	v := &s.value
	if v.n == 0 {
		return
	}
	extra := (v.n-1)*len(masked) - v.size
	if v.n > maxParts || extra > s.spare {
		s.hide(v.from, v.to)
	} else {
		s.spare -= max(extra, 0)
		for _, p := range v.kept[:v.n] {
			s.hide(p.start, p.end)
		}
	}
	v.n, v.size = 0, 0
}

// hide replaces text[start:end] with the mask. Text already passed stays as
// it was written.
func (s *policyScan) hide(start, end int) {
	start = max(start, s.last)
	if start >= end {
		return
	}
	if s.hidden == 0 {
		s.out.Grow(len(s.text))
	}
	s.out.WriteString(s.text[s.last:start])
	s.out.WriteString(masked)
	s.last = end
	s.hidden++
}

// hideRest masks the text from i to its end as one value.
func (s *policyScan) hideRest(i int) {
	before := s.hidden
	s.hide(i, len(s.text))
	if s.hidden > before {
		s.count++
	}
}

func (s *policyScan) result() (string, int) {
	if s.hidden == 0 {
		return s.text, 0
	}
	s.out.WriteString(s.text[s.last:])
	return s.out.String(), s.count
}

func (s *policyScan) seen(i int) { s.reach = max(s.reach, i) }

// unescape returns text[start:end] with its character references decoded,
// so that a name written as api&#75;ey reads as apiKey.
func (s *policyScan) unescape(start, end int) string {
	v := s.text[start:end]
	s.steps += end - start
	if strings.IndexByte(v, '&') < 0 {
		return v
	}
	var b strings.Builder
	for i := start; i < end; {
		c, w := char(s.text, i, end)
		b.WriteByte(c)
		i += w
	}
	return b.String()
}

// policyElement reports an element of a policy whose values the scan masks
// when its name is a secret.
func policyElement(name string) bool {
	return name == "set-variable" || headerElement(name)
}

// headerElement reports an element whose <value> children hold the value of
// the header or query parameter it names.
func headerElement(name string) bool {
	switch name {
	case "set-header", "set-query-parameter", "check-header":
		return true
	}
	return false
}

// lexer reads the C# code of a policy expression. With mask set it also
// collects the string literals and comments of the code to be masked, and
// the value it reads ends at end; the scan must then have read the code once
// without it, as the text of a tag is read before its name is known.
type lexer struct {
	s    *policyScan
	mask bool
	end  int
}

// expression reads the policy expression at i, @(...) or @{...}, and returns
// the position after its closing bracket. ok is false when it does not close,
// or breaks a rule of C# that a valid expression keeps; the position is then
// as far as it read.
func (x lexer) expression(i int) (int, bool) {
	closing := byte(')')
	if x.s.text[i+1] == '{' {
		closing = '}'
	}
	return x.code(i+2, closing, 0)
}

// code reads code from i through the bracket that closes it at depth 0,
// closing, and returns the position after that bracket. holes counts the
// holes of interpolated strings the code is in.
//
// Tags that open strings or comments inside one that closes far ahead all
// go on after its close, and from there read the same code. So where the
// code read without masking went on after its longest string or comment,
// and where it ended, is remembered when it went on far from there, and a
// later reading that gets there in the same state goes on where it ended.
func (x lexer) code(i int, closing byte, holes int) (int, bool) {
	end, ok, r := x.codeFrom(i, closing, holes)
	if r.at >= 0 && !x.mask && end-r.at >= farAhead {
		r.end, r.ok = end, ok
		x.s.after = r
	}
	return end, ok
}

// codeFrom is code. It also returns the state in which the reading went on
// after its longest string or comment; r.at is -1 when there is none, or
// when the reading went on as one remembered, which stays remembered.
func (x lexer) codeFrom(i int, closing byte, holes int) (end int, ok bool, r resume) {
	t := x.s.text
	depth, longest := 0, 0
	r.at = -1
	// call follows the name of a lookup method; arg and index say that a
	// string here may be the name it looks up.
	call, arg, index := false, false, false
	// went checks, after a string or comment from start that closed at e,
	// whether the code after it was read before in the same state, and
	// notes the state after the longest one.
	went := func(start, e int) (int, bool, bool) {
		now := resume{at: e, depth: depth, holes: holes, closing: closing, flags: lookupFlags(call, arg, index)}
		if a := x.s.after; !x.mask && a.at == e && a.depth == now.depth && a.holes == holes && a.closing == closing && a.flags == now.flags {
			x.jump(e, a.end)
			return a.end, a.ok, true
		}
		if e-start > longest {
			longest, r = e-start, now
		}
		return 0, false, false
	}
	for i < len(t) {
		c, w := char(t, i, len(t))
		if xmlSpace(c) {
			i += w
			continue
		}
		if next, _ := x.at(i + w); c == '@' && (next == '(' || next == '{') {
			// No policy expression starts inside another: this one is broken.
			return i, false, r
		}
		switch {
		case c == '(' || c == '{':
			arg, index, call = call && c == '(', false, false
			depth++
			i += w
			continue
		case c == ')' || c == '}':
			if depth == 0 {
				return i + w, c == closing, r
			}
			depth--
		case c == '[':
			call, arg, index = false, false, true
			i += w
			continue
		case c == '"' || c == '@' || c == '$':
			var name byte
			if arg {
				name = ','
			} else if index {
				name = ']'
			}
			e, ok, isString := x.str(i, holes, name)
			if !isString {
				break
			}
			if !ok {
				return e, false, r
			}
			call, arg, index = false, false, false
			if end, ok, seen := went(i, e); seen {
				return end, ok, resume{at: -1}
			}
			i = e
			continue
		case c == '\'':
			e, ok := x.charLiteral(i)
			if !ok {
				return e, false, r
			}
			call, arg, index = false, false, false
			i = e
			continue
		case c == '/':
			if next, nw := x.at(i + w); next == '/' || next == '*' {
				e, ok := x.comment(i+w+nw, next == '*', w == 1 && nw == 1)
				if !ok {
					return e, false, r
				}
				if end, ok, seen := went(i, e); seen {
					return end, ok, resume{at: -1}
				}
				i = e
				continue
			}
		case wordByte(c):
			// The first character may be written as a character reference.
			j := i + w
			for j < len(t) && wordByte(t[j]) {
				j++
			}
			call, arg, index = lookupMethod(t[i:j]), false, false
			name := i
			i = j
			if call {
				i = x.generics(name, i)
			}
			continue
		}
		call, arg, index = false, false, false
		i += w
	}
	return i, false, r
}

// lookupFlags packs the flags that say a string may be a name a lookup looks
// up.
func lookupFlags(call, arg, index bool) byte {
	var f byte
	if call {
		f |= 1
	}
	if arg {
		f |= 2
	}
	if index {
		f |= 4
	}
	return f
}

// str reads the string literal at i, with its @ and $ prefixes, and returns
// the position after it. isString is false when no string starts at i. name
// is the character that follows the literal when it stands as a name: ']'
// after an index, or ',' after a first argument (which ')' may also follow).
func (x lexer) str(i, holes int, name byte) (end int, ok, isString bool) {
	j, verbatim, interpolated := i, false, false
	for {
		c, w := x.at(j)
		switch {
		case c == '"':
			j += w
			if interpolated {
				end, ok = x.interpolated(j, verbatim, w == 1, holes)
				return end, ok, true
			}
			text, end, ok, mixed := x.plain(j, verbatim, w == 1)
			switch {
			case !ok:
			case mixed:
				x.mixed(j)
			case name == 0 || !x.isName(end, name):
				x.text(j, text)
			}
			return end, ok, true
		case c == '@' && !verbatim:
			verbatim = true
		case c == '$' && !interpolated:
			interpolated = true
		default:
			return i, false, false
		}
		j += w
	}
}

// plain reads the text of a regular or verbatim string from i and returns
// where the text ends and the position after the closing quote. raw says
// that the opening quote is written as a quote, not as a reference. mixed
// reports a quote or backslash written the other way, which the other format
// reads differently.
func (x lexer) plain(i int, verbatim, raw bool) (text, end int, ok, mixed bool) {
	kind := refString
	if raw {
		kind = rawString
	}
	// A verbatim string is not remembered: its quotes pair, and one that
	// never closes holds the quote of any that would start inside it. In a
	// regular string every quote that does not close it is escaped, so one
	// that opens inside it starts where its reading passed.
	if !verbatim {
		if i >= x.s.none[kind] {
			return i, i, false, false
		}
		if f, ok := x.s.recall(kind, i); ok {
			x.jump(i, f.to)
			return f.to, f.end, true, f.mark >= i
		}
	}
	var mark int
	if raw {
		text, end, ok, mark = x.rawPlain(i, verbatim)
	} else {
		text, end, ok, mark = x.refPlain(i, verbatim)
	}
	switch {
	case verbatim:
	case ok:
		x.s.remember(kind, far{from: i, to: text, end: end, mark: mark})
	default:
		x.s.none[kind] = min(x.s.none[kind], i)
	}
	return text, end, ok, mark >= 0
}

// rawPlain reads a string opened by a quote: its text holds references as
// they are written, and only a quote ends it. mark is the last position of
// a quote or backslash written the other way, or -1.
func (x lexer) rawPlain(i int, verbatim bool) (text, end int, ok bool, mark int) {
	t := x.s.text
	mark = -1
	for i < len(t) {
		n := strings.IndexAny(t[i:], `"\&`)
		if n < 0 {
			break
		}
		i += n
		switch t[i] {
		case '\\':
			if !verbatim {
				// A reference after the backslash holds no quote or
				// backslash to skip.
				i++
			}
			i++
			continue
		case '&':
			if c, w := char(t, i, len(t)); w > 1 && (c == '"' || c == '\\' && !verbatim) {
				mark = i
			}
			_, w := char(t, i, len(t))
			i += w
			continue
		}
		if verbatim && i+1 < len(t) && t[i+1] == '"' {
			i += 2
			continue
		}
		if c, w := x.at(i + 1); verbatim && c == '"' && w > 1 {
			// The other format reads a pair of quotes here.
			mark = i
		}
		return i, i + 1, true, mark
	}
	return len(t), len(t), false, mark
}

// refPlain reads a string opened by a reference to a quote: it ends at such a
// reference, as the xml format writes them, and a quote written as a quote,
// which the other format ends it at, does not end it. mark is the last
// position of such a quote, or -1.
func (x lexer) refPlain(i int, verbatim bool) (text, end int, ok bool, mark int) {
	t := x.s.text
	mark = -1
	for i < len(t) {
		c, w := char(t, i, len(t))
		switch {
		case c == '\\' && !verbatim:
			_, ew := x.at(i + w)
			i += w + ew
			continue
		case c == '"' && w == 1:
			mark = i
		case c == '"':
			next, nw := x.at(i + w)
			if verbatim && next == '"' && nw > 1 {
				i += w + nw
				continue
			}
			if verbatim && next == '"' {
				mark = i
			}
			return i, i + w, true, mark
		}
		i += w
	}
	return len(t), len(t), false, mark
}

// interpolated reads the text of an interpolated string from i, collecting
// its text and reading the code of its holes, and returns the position after
// its closing quote. Its quotes and braces are read as plain and verbatim
// strings read quotes.
func (x lexer) interpolated(i int, verbatim, raw bool, holes int) (int, bool) {
	t := x.s.text
	if holes >= maxHoles {
		return i, false
	}
	start, part, mixed := i, i, false
	for i < len(t) {
		c, w := char(t, i, len(t))
		if raw && w > 1 {
			// Text, which the other format reads as the character.
			mixed = mixed || c == '"' || c == '{' || c == '}' || c == '\\' && !verbatim
			i += w
			continue
		}
		if !raw && c == '"' && w == 1 {
			mixed = true
			i += w
			continue
		}
		next, nw := x.at(i + w)
		if raw && nw > 1 || !raw && next == '"' && nw == 1 {
			// The next character is written the other way and pairs with
			// none here; the other format may read a pair.
			mixed = mixed || next == c && (c == '{' || c == '"' && verbatim)
			next = 0
		}
		switch {
		case c == '\\' && !verbatim:
			i += w + nw
			continue
		case c == '"' && verbatim && next == '"', c == '{' && next == '{', c == '}' && next == '}':
			i += w + nw
			continue
		case c == '"':
			if mixed {
				x.mixed(start)
			} else {
				x.text(part, i)
			}
			return i + w, true
		case c == '{':
			x.text(part, i)
			e, ok := x.code(i+w, '}', holes+1)
			if !ok {
				return e, false
			}
			i, part = e, e
			continue
		case c == '}':
			return i, false
		}
		i += w
	}
	return i, false
}

// charLiteral reads the character literal at i: a quote, a character or an
// escape, and a quote. The longest escape, \U and eight hex digits, takes
// nine readings before the closing quote. Its quotes are read so that a quote
// character, '"', does not open a string.
func (x lexer) charLiteral(i int) (int, bool) {
	t := x.s.text
	_, w := char(t, i, len(t))
	j := i + w
	for n := 0; n < 10 && j < len(t); n++ {
		c, cw := char(t, j, len(t))
		switch {
		case c == '\\':
			_, ew := x.at(j + cw)
			j += cw + ew
			continue
		case c == '\'':
			if n == 0 {
				return j, false
			}
			return j + cw, true
		}
		j += cw
	}
	return j, false
}

// comment reads the text of a comment from i, to the end of its line or to
// */, collects it and returns the position after it. raw says that the
// comment is opened by plain characters. A raw block comment ends at a plain
// */, and one that holds a reference to * or / would end there in the other
// format. The xml format ends a line comment at a line end written either
// way; in a raw expression a reference is text, and a raw line comment that
// ends at a reference to a line end runs on to the next plain one.
func (x lexer) comment(i int, block, raw bool) (int, bool) {
	t := x.s.text
	kind := lineComment
	if block && raw {
		kind = rawBlock
	} else if block {
		kind = refBlock
	}
	if i >= x.s.none[kind] {
		return i, false
	}
	f, ok := x.s.recall(kind, i)
	if ok {
		x.jump(i, f.to)
	} else {
		f = far{from: i, to: -1, mark: -1}
		if kind == rawBlock {
			if n := strings.Index(t[i:], "*/"); n >= 0 {
				f.to, f.end = i+n, i+n+2
				f.mark = x.lastRef(i, f.to, "*/")
			}
		} else {
			for j := i; j < len(t); {
				c, w := char(t, j, len(t))
				if !block && (c == '\n' || c == '\r') {
					f.to, f.end = j, j+w
					break
				}
				if next, nw := x.at(j + w); block && c == '*' && next == '/' {
					f.to, f.end = j, j+w+nw
					break
				}
				j += w
			}
		}
		if f.to < 0 {
			x.s.none[kind] = min(x.s.none[kind], i)
			return len(t), false
		}
		x.s.remember(kind, f)
	}
	switch {
	case !x.mask:
	case kind == rawBlock && f.mark >= i:
		x.mixed(i)
	case kind == lineComment && raw && f.end-f.to > 1 && x.s.lineEnd(f.end, x.end):
		// The formats read the code up to that line end differently.
		x.mixed(i)
	default:
		x.text(i, f.to)
	}
	if kind == lineComment {
		// The line end is code.
		return f.to, true
	}
	return f.end, true
}

// lastRef returns the last position in text[i:end] of a character reference
// to one of chars, or -1.
func (x lexer) lastRef(i, end int, chars string) int {
	t := x.s.text
	last := -1
	for {
		n := strings.IndexByte(t[i:end], '&')
		if n < 0 {
			return last
		}
		i += n
		c, w := char(t, i, end)
		if w > 1 && strings.IndexByte(chars, c) >= 0 {
			last = i
		}
		i += w
	}
}

// jump moves a reading from i to j over text that an earlier reading read:
// those bytes are not examined again, and are not counted again.
func (x lexer) jump(i, j int) {
	if !x.mask {
		x.s.skip += j - i
	}
}

// recall returns the string or comment of the kind remembered when one that
// opens at i reads the same: its text ends where that one's does.
func (s *policyScan) recall(kind, i int) (far, bool) {
	f := s.far[kind]
	return f, f.from >= 0 && f.from <= i && i < f.to
}

// remember keeps a string or comment that closed, unless the one kept is
// longer and still ahead of the scan. Two of a kind that one reading may
// open inside the other close at the same place, so one of each kind is
// enough for the readings of a crafted text that open them inside each
// other.
func (s *policyScan) remember(kind int, f far) {
	old := &s.far[kind]
	if old.from < 0 || old.to <= s.at || f.to-f.from >= old.to-old.from {
		*old = f
	}
}

// lineEnd reports whether text[i:end] holds a plain line end. It remembers
// the first one it found, so that the line comments of a value do not
// search its rest again.
func (s *policyScan) lineEnd(i, end int) bool {
	m := &s.eol
	if !(m.from <= i && (i <= m.at || m.at < 0 && end <= m.end)) {
		*m = closer{from: i, at: -1, end: end}
		if n := strings.IndexAny(s.text[i:end], "\r\n"); n >= 0 {
			m.at = i + n
			s.steps += n
		} else {
			s.steps += end - i
		}
	}
	return m.at >= 0 && m.at < end
}

// generics returns the position after the type arguments that may follow a
// method name, which starts at name and ends at i, as <string> or
// &lt;string&gt; do, or i when none do.
//
// A lookahead that fails is remembered, and one that starts inside what it
// read is taken to fail too, without reading. One that fails after a name
// that starts inside the remembered one joins it, so that a chain of names
// each followed by a '<' is remembered whole, and another reading of the
// same code reads none of it ahead again. Type arguments that open inside the
// remembered lookahead and close before its end, as nested ones may, are
// then taken as none, and the name that a lookup may take after them is
// masked. So names that are each followed by a '<' cost one lookahead for
// each 64 characters, not one each, and only in the first reading.
func (x lexer) generics(name, i int) int {
	t := x.s.text
	if g := x.s.generic; g.start <= i && i < g.end {
		return i
	}
	j := i
	for j < len(t) && xmlSpace(t[j]) {
		j++
	}
	if c, _ := x.at(j); c != '<' {
		return i
	}
	depth := 0
	for n := 0; n < 64 && j < len(t); n++ {
		c, w := char(t, j, len(t))
		switch {
		case c == '<':
			depth++
		case c == '>':
			if depth--; depth == 0 {
				return j + w
			}
		case !wordByte(c) && !xmlSpace(c) && strings.IndexByte(",.?[]", c) < 0:
			// The code from i is read again, so what this looked at is
			// counted.
			x.s.steps += j - i
			x.s.failed(name, i, j)
			return i
		}
		j += w
	}
	x.s.steps += j - i
	x.s.failed(name, i, j)
	return i
}

// failed remembers a lookahead for type arguments from i to j that failed,
// after a method name that starts at name: with the one remembered when the
// name starts inside it, as in a chain of names each followed by a '<' (see
// generics). A lookahead starts outside the one remembered, so one that
// joins it ends past it.
func (s *policyScan) failed(name, i, j int) {
	if g := &s.generic; g.start <= name && name <= g.end {
		g.end = j
		return
	}
	s.generic = span{i, j}
}

// isName reports whether the literal that ends before i stands as a name: it
// is followed by name, or by ')' after a first argument.
func (x lexer) isName(i int, name byte) bool {
	t := x.s.text
	for i < len(t) && xmlSpace(t[i]) {
		i++
	}
	c, _ := x.at(i)
	return c == name || name == ',' && c == ')'
}

// text collects the text of a literal or a comment to be masked.
func (x lexer) text(start, end int) {
	if x.mask {
		x.s.literal(start, end)
	}
}

// mixed collects the value from start, where a string or comment that the
// formats read differently starts, to its end, names included.
func (x lexer) mixed(start int) {
	if x.mask {
		x.s.addPart(start, x.end)
	}
}

// at returns the character at i, or 0 at the end of the text.
func (x lexer) at(i int) (byte, int) {
	if i >= len(x.s.text) {
		return 0, 0
	}
	return char(x.s.text, i, len(x.s.text))
}

// char returns the character at i and the bytes it takes. The xml format
// writes quotes, brackets and line ends inside values as character
// references, which stand for those characters.
func char(t string, i, end int) (byte, int) {
	c := t[i]
	if c != '&' {
		return c, 1
	}
	n := strings.IndexByte(t[i:min(end, i+12)], ';')
	if n < 2 {
		return c, 1
	}
	switch ref := t[i+1 : i+n]; ref {
	case "quot":
		return '"', n + 1
	case "apos":
		return '\'', n + 1
	case "lt":
		return '<', n + 1
	case "gt":
		return '>', n + 1
	case "amp":
		return '&', n + 1
	default:
		base, digits := 10, ref[1:]
		if ref[0] != '#' {
			return c, 1
		}
		if digits != "" && digits[0]|0x20 == 'x' {
			base, digits = 16, digits[1:]
		}
		if v, e := strconv.ParseUint(digits, base, 7); e == nil {
			return byte(v), n + 1
		}
	}
	return c, 1
}

// reference returns the length of the named-value reference that opens v,
// {{name}}, or 0. A name of a named value holds letters, digits, '.', '-'
// and '_'.
func reference(v string) int {
	if !strings.HasPrefix(v, "{{") {
		return 0
	}
	n := 2
	for n < len(v) && n < 2+256 && refByte(v[n]) {
		n++
	}
	if n == 2 || !strings.HasPrefix(v[n:], "}}") {
		return 0
	}
	return n + 2
}

// lookupMethod reports a method whose first argument names the variable,
// header, query parameter, claim or field it looks up.
func lookupMethod(name string) bool {
	switch name {
	case "GetValueOrDefault", "ContainsKey", "TryGetValue", "GetValue", "Value", "SelectToken":
		return true
	}
	return false
}

// tagName returns the XML name that starts at i, or "".
func tagName(t string, i int) string {
	if i >= len(t) || !letter(t[i]) && t[i] != '_' {
		return ""
	}
	j := i + 1
	for j < len(t) && (letter(t[j]) || digit(t[j]) || strings.IndexByte("_:.-", t[j]) >= 0) {
		j++
	}
	return t[i:j]
}

func xmlSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }
func letter(c byte) bool   { return c|0x20 >= 'a' && c|0x20 <= 'z' }
func digit(c byte) bool    { return c >= '0' && c <= '9' }

// wordByte is a byte of a C# name or number; names may hold any letter.
func wordByte(c byte) bool { return letter(c) || digit(c) || c == '_' || c >= 0x80 }

// attrByte is a byte of an attribute name.
func attrByte(c byte) bool { return !xmlSpace(c) && strings.IndexByte(`/>=<"'`, c) < 0 }

// bareByte is a byte of an attribute value without quotes.
func bareByte(c byte) bool { return !xmlSpace(c) && strings.IndexByte("><\"'=`", c) < 0 }

func refByte(c byte) bool { return letter(c) || digit(c) || c == '.' || c == '-' || c == '_' }
