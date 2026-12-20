package mask

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/gpp"
)

// Masker executes the 6-stage redaction pipeline over text, JSON trees, ToolResults,
// URLs, and logs. Stateless and safe for concurrent use.
type Masker struct {
	fingerprints *SecretFingerprints
}

var standardMasker = NewMasker(ProcessFingerprints())

// Standard returns the shared Masker backed by ProcessFingerprints.
func Standard() *Masker { return standardMasker }

// NewMasker creates a Masker backed by fingerprints (or nil for no process fingerprints).
func NewMasker(fingerprints *SecretFingerprints) *Masker {
	return &Masker{fingerprints: fingerprints}
}

// MaskedText is the result of masking a string.
type MaskedText struct {
	Text    string
	Outcome Outcome
}

// MaskedTree is the result of masking a parsed JSON tree.
type MaskedTree struct {
	Tree    any
	Outcome Outcome
}

// MaskedResult is the result of masking a gpp.ToolResult.
type MaskedResult struct {
	Result  gpp.ToolResult
	Outcome Outcome
}

// Text masks a single string using taint and policy.
func (m *Masker) Text(text string, taint *Taint, policy MaskPolicy) MaskedText {
	p := newPass(m.fingerprints, taint, policy)
	out := p.maskString(text, policy.Entropy)
	return MaskedText{Text: out, Outcome: p.outcome()}
}

// KnownSecrets masks only values GRAI knows to be secret: stored secrets (by their
// fingerprints) and the call's taint. Nothing is masked for its shape, so text that
// merely looks like a secret, such as a long path or an encoded payload, stays as it is:
// a person reviewing an action sees all of it except the secrets GRAI holds.
func (m *Masker) KnownSecrets(text string, taint *Taint) MaskedText {
	p := newPass(m.fingerprints, taint, MaskPolicy{})
	out := text
	if text != "" {
		if taint != nil && !taint.IsEmpty() {
			out = p.maskTaint(out)
		}
		if p.fingerprints != nil {
			out = p.fingerprints.Mask(out, Mask, p.counter)
		}
		if out != text {
			p.fields++
		}
	}
	return MaskedText{Text: out, Outcome: p.outcome()}
}

// Tree returns a masked deep copy of a JSON value (map[string]any, []any, json.Number,
// string, bool, nil, []byte, etc.) without mutating the input.
func (m *Masker) Tree(tree any, taint *Taint, policy MaskPolicy) MaskedTree {
	p := newPass(m.fingerprints, taint, policy)
	out := p.maskNode(tree, nil, false)
	return MaskedTree{Tree: out, Outcome: p.outcome()}
}

// TreeJSON masks raw JSON bytes and returns canonicalized masked JSON bytes.
func (m *Masker) TreeJSON(raw json.RawMessage, taint *Taint, policy MaskPolicy) (json.RawMessage, Outcome, error) {
	if len(raw) == 0 {
		return nil, Outcome{}, nil
	}
	v, err := canonical.DecodeValue(raw)
	if err != nil {
		return nil, Outcome{}, err
	}
	mt := m.Tree(v, taint, policy)
	b, err := json.Marshal(mt.Tree)
	if err != nil {
		return nil, Outcome{}, err
	}
	return json.RawMessage(b), mt.Outcome, nil
}

// Result masks all content blocks (text, resource_link, meta, dropping binary blocks
// carrying a tainted/fingerprinted secret), structuredContent (+ maskPaths JSON Pointers),
// table columns/cells/nextCursor, and meta of a gpp.ToolResult.
func (m *Masker) Result(res gpp.ToolResult, taint *Taint, policy MaskPolicy) MaskedResult {
	p := newPass(m.fingerprints, taint, policy)

	// structuredContent goes first: workers often repeat it in text blocks, whole or in part
	// and formatted their own way, and a value the tree hides by its key, pair or environment
	// name must not stay readable in such a copy.
	var structured json.RawMessage
	treeMasked := false
	if len(res.StructuredContent) > 0 {
		if v, err := canonical.DecodeValue(res.StructuredContent); err == nil {
			before := p.fields
			p.echo = &echoValues{seen: map[string]struct{}{}}
			v = applyMaskPaths(v, res.MaskPaths, p)
			mv := p.maskNode(v, nil, false)
			if b, err := json.Marshal(mv); err == nil {
				structured = json.RawMessage(b)
				treeMasked = p.fields > before
			}
		} else {
			structured = res.StructuredContent
		}
	}
	echo, overflow := p.echoTaint()
	defer echo.Clear()
	search := newEchoSearch(echo)
	raw := ""
	if treeMasked {
		raw = string(res.StructuredContent)
	}
	// A verbatim copy becomes the masked tree, numbers and short values included.
	copyOf := func(text *string) (*string, bool) {
		if raw == "" || text == nil || !strings.Contains(*text, raw) {
			return text, false
		}
		t := strings.ReplaceAll(*text, raw, string(structured))
		return &t, *text == raw
	}

	content := make([]gpp.Content, 0, len(res.Content))
	for _, c := range res.Content {
		if c.Binary() && (p.carriesSecret(*c.Data) || p.decodesToSecret(*c.Data)) {
			mime := ""
			if c.MimeType != nil && *c.MimeType != "" {
				mime = " " + p.maskString(*c.MimeType, policy.Entropy)
			}
			msg := fmt.Sprintf("[%s%s withheld by GateRook: it carried a secret]", c.Type, mime)
			content = append(content, gpp.TextContent(msg))
			continue
		}
		text, whole := copyOf(c.Text)
		switch {
		case overflow && text != nil && !whole:
			// Too many hidden values to look for: the structured result still carries them all.
			text = p.withhold(echoWithheld)
		case whole:
			// A verbatim copy is the masked tree already: when searching it costs too much, it
			// stays as the structured result does.
			text = p.maskEchoPtr(text, search, nil)
		default:
			text = p.maskEchoPtr(text, search, &echoWithheld)
		}
		mc := gpp.Content{
			Type:     c.Type,
			Text:     text,
			URI:      p.maskEchoPtr(c.URI, search, &withheldField),
			MimeType: p.maskStrPtr(c.MimeType),
			Name:     p.maskEchoPtr(c.Name, search, &withheldField),
			Data:     c.Data,
		}
		if len(c.Meta) > 0 {
			if v, err := canonical.DecodeValue(c.Meta); err == nil {
				mv := p.maskNode(v, nil, false)
				if b, err := json.Marshal(mv); err == nil {
					mc.Meta = json.RawMessage(b)
				}
			}
		}
		content = append(content, mc)
	}

	var tbl *gpp.Table
	if res.Table != nil {
		tbl = p.maskTable(res.Table)
	}

	var meta json.RawMessage
	if len(res.Meta) > 0 {
		if v, err := canonical.DecodeValue(res.Meta); err == nil {
			mv := p.maskNode(v, nil, false)
			if b, err := json.Marshal(mv); err == nil {
				meta = json.RawMessage(b)
			}
		} else {
			meta = res.Meta
		}
	}

	outcome := p.outcome()
	out := res
	out.Content = content
	out.StructuredContent = structured
	out.Table = tbl
	out.Meta = meta
	out.MaskedCount = outcome.Fields
	return MaskedResult{Result: out, Outcome: outcome}
}

// Log masks a log line with process fingerprints, secret rules, and entropy (no taint, no PII).
func (m *Masker) Log(message string) string {
	if message == "" {
		return message
	}
	p := newPass(m.fingerprints, nil, SecretsOnly)
	return p.maskString(message, true)
}

// URL redacts credentials in userinfo, and secret-looking path segments, query values,
// and fragments part-by-part so non-secret URL structure remains legible.
func (m *Masker) URL(rawURL string) string {
	if rawURL == "" {
		return rawURL
	}
	p := newPass(m.fingerprints, nil, SecretsOnly)
	scheme := strings.Index(rawURL, "://")
	start := 0
	if scheme >= 0 {
		start = scheme + 3
	}
	pathStart := firstOf(rawURL, start, "/?#")
	queryStart := firstOf(rawURL, pathStart, "?#")
	fragStart := firstOf(rawURL, queryStart, "#")

	var out strings.Builder
	out.Grow(len(rawURL))
	out.WriteString(rawURL[:start])

	authority := rawURL[start:pathStart]
	at := strings.LastIndexByte(authority, '@')
	if at >= 0 {
		user := authority[:at]
		if colon := strings.IndexByte(user, ':'); colon >= 0 {
			out.WriteString(user[:colon+1])
			out.WriteString(Mask)
		} else {
			out.WriteString(maskURLPart(p, user, user))
		}
		out.WriteByte('@')
	}
	out.WriteString(authority[at+1:])

	path := rawURL[pathStart:queryStart]
	for idx, seg := range strings.Split(path, "/") {
		if idx > 0 {
			out.WriteByte('/')
		}
		out.WriteString(maskURLPart(p, seg, seg))
	}

	if queryStart < fragStart {
		out.WriteByte('?')
		pairs := strings.Split(rawURL[queryStart+1:fragStart], "&")
		for i, pair := range pairs {
			if i > 0 {
				out.WriteByte('&')
			}
			eq := strings.IndexByte(pair, '=')
			name := pair
			val := pair
			if eq >= 0 {
				name = pair[:eq]
				val = pair[eq+1:]
			}
			if maskURLPart(p, name, name) != name {
				out.WriteString(Mask)
			} else {
				out.WriteString(maskURLPart(p, pair, val))
			}
		}
	}

	if fragStart < len(rawURL) {
		frag := rawURL[fragStart+1:]
		out.WriteByte('#')
		out.WriteString(maskURLPart(p, frag, frag))
	}
	return out.String()
}

func maskURLPart(p *pass, part, secret string) string {
	if part == "" || p.maskString(part, true) == part {
		return part
	}
	return part[:len(part)-len(secret)] + Mask
}

func firstOf(s string, from int, stops string) int {
	for i := from; i < len(s); i++ {
		if strings.IndexByte(stops, s[i]) >= 0 {
			return i
		}
	}
	return len(s)
}

// LooksLikeSecret checks whether a user-entered non-secret field value matches
// any named SecretRule (and optionally EntropyDetector). Does NOT consult process fingerprints.
func (m *Masker) LooksLikeSecret(value string, checkEntropy bool) (string, bool) {
	if value == "" {
		return "", false
	}
	counter := NewCounter()
	out := ApplySecretRules(value, Mask, counter)
	if checkEntropy {
		ApplyEntropy(out, Mask, counter)
	}
	for _, id := range RuleIDs {
		if counter.byRule[id] > 0 {
			return id, true
		}
	}
	if counter.byRule["entropy"] > 0 {
		return "entropy", true
	}
	return "", false
}

// ── Masking Pass ────────────────────────────────────────────────────────────────────────────────

const maxCleanNames = 4096

// A Result's text blocks are searched for the values its structuredContent pass hid, in
// every form Taint knows. Shorter values are words a text may hold for other reasons; the
// caps bound the work, and past them a text block that is more than a verbatim copy is
// withheld.
const (
	minEchoRunes  = 8
	maxEchoValues = 4096
	maxEchoBytes  = 512 << 10
)

// The search for hidden values may compare echoWorkPerByte bytes per byte of the text it
// searches, plus echoWorkSlack once per Result. A text that holds the hidden values costs a few
// comparisons per byte; one built to share long prefixes with them costs far more, and is
// withheld when the budget runs out rather than searched in part.
const (
	echoWorkPerByte = 16
	echoWorkSlack   = 1 << 20
)

var (
	echoWithheld  = "[text withheld by GateRook: it may repeat secret values of the structured result]"
	withheldField = Mask
	cutWithheld   = "[text withheld by GateRook: its truncated parts could not be checked for cut-off secrets]"
)

// The search for secrets cut off before a CutMark may make cutWorkPerByte steps per byte of
// the values that hold a mark, plus cutWorkSlack once per pass. A mark costs a few dozen
// steps; a value with more marks than the budget covers, each after text built to match long
// prefixes of the secrets, is withheld rather than searched in part.
const (
	cutWorkPerByte = 8
	cutWorkSlack   = 1 << 20
)

// testHookCutSearch, nil outside tests, runs in maskTaint after it takes the index it searches
// for cut-off secrets and before the search: a test replaces the index there.
var testHookCutSearch func()

type echoValues struct {
	values   []string
	seen     map[string]struct{}
	bytes    int
	overflow bool
}

// echoSearch finds the values a Result's tree pass hid in its text blocks, within one budget
// for the whole Result.
type echoSearch struct {
	idx    *taintIndex
	budget scanBudget
}

func newEchoSearch(t *Taint) *echoSearch {
	if t.IsEmpty() {
		return nil
	}
	return &echoSearch{idx: t.snapshot(), budget: scanBudget{left: echoWorkSlack}}
}

// find returns where hidden values occur in s; ok is false when the budget ran out first. A
// text adds its own share to what earlier texts left, so one that runs out leaves the next
// its share.
func (e *echoSearch) find(s string) (ranges []spanRange, ok bool) {
	e.budget.left += echoWorkPerByte * len(s)
	return e.idx.scan(s, &e.budget)
}

var cardsOnlyPII = map[Pii]bool{PiiCard: true}

type pass struct {
	fingerprints  *SecretFingerprints
	taint         *Taint
	policy        MaskPolicy
	counter       *Counter
	fieldPatterns [][]string
	checkScalars  bool
	cleanNames    map[string]struct{}
	fields        int
	echo          *echoValues // values the structuredContent pass hid, while it runs
	cut           scanBudget  // for the search for cut-off secrets, shared by the whole pass
}

func newPass(fp *SecretFingerprints, taint *Taint, policy MaskPolicy) *pass {
	patterns := make([][]string, 0, len(policy.Fields))
	for _, f := range policy.Fields {
		if f != "" {
			patterns = append(patterns, strings.Split(f, "."))
		}
	}
	scalars := (taint != nil && !taint.IsEmpty()) || (fp != nil && !fp.IsEmpty()) || policy.HasPII(PiiCard)
	return &pass{
		fingerprints:  fp,
		taint:         taint,
		policy:        policy,
		counter:       NewCounter(),
		fieldPatterns: patterns,
		checkScalars:  scalars,
		cleanNames:    make(map[string]struct{}),
		cut:           scanBudget{left: cutWorkSlack},
	}
}

func (p *pass) outcome() Outcome {
	if p.fields == 0 {
		return Outcome{}
	}
	return Outcome{Fields: p.fields, ByRule: p.counter.ByRule()}
}

func (p *pass) maskStrPtr(s *string) *string {
	if s == nil {
		return nil
	}
	m := p.maskString(*s, p.policy.Entropy)
	return &m
}

// addEcho remembers a value the tree pass hid by key, pair, environment name or path.
func (p *pass) addEcho(v string) {
	e := p.echo
	if e == nil || utf8.RuneCountInString(v) < minEchoRunes {
		return
	}
	if _, ok := e.seen[v]; ok {
		return
	}
	if len(e.values) >= maxEchoValues || e.bytes+len(v) > maxEchoBytes {
		e.overflow = true
		return
	}
	e.seen[v] = struct{}{}
	e.values = append(e.values, v)
	e.bytes += len(v)
}

// echoTaint ends the collection and returns the values as a Taint, nil when there are none.
func (p *pass) echoTaint() (*Taint, bool) {
	e := p.echo
	p.echo = nil
	if e == nil || len(e.values) == 0 {
		return nil, e != nil && e.overflow
	}
	t := NewTaint()
	t.AddAll(e.values)
	return t, e.overflow
}

// maskEchoPtr masks a text block: the values the tree pass hid first, then as maskStrPtr. When
// the search runs out of budget, s is replaced by spent, or masked as maskStrPtr does when
// spent is nil.
func (p *pass) maskEchoPtr(s *string, echo *echoSearch, spent *string) *string {
	if s == nil || echo == nil {
		return p.maskStrPtr(s)
	}
	ranges, ok := echo.find(*s)
	if !ok && spent != nil {
		return p.withhold(*spent)
	}
	if len(ranges) == 0 {
		return p.maskStrPtr(s)
	}
	before := p.fields
	out := p.maskString(replaceRanges(*s, ranges, Mask, p.counter, "sensitive-field"), p.policy.Entropy)
	if p.fields == before {
		p.fields++
	}
	return &out
}

// withhold returns a copy of notice to stand for a value that may repeat hidden values.
func (p *pass) withhold(notice string) *string {
	p.counter.Hit("sensitive-field")
	p.fields++
	return &notice
}

func (p *pass) carriesSecret(b64 string) bool {
	if b64 == "" {
		return false
	}
	found := (p.taint != nil && p.taint.OccursIn(b64)) ||
		(p.fingerprints != nil && p.fingerprints.Mask(b64, Mask, NewCounter()) != b64)
	if found {
		p.counter.Hit("stored-secret")
		p.fields++
	}
	return found
}

// decodesToSecret reports whether binary data decodes to text a secret rule matches: a
// private key sent as "image" data is still a private key. Data that is not base64 is
// checked as it is.
func (p *pass) decodesToSecret(b64 string) bool {
	text := b64
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if raw, err := enc.DecodeString(strings.TrimSpace(b64)); err == nil {
			text = string(raw)
			break
		}
	}
	counter := NewCounter()
	if ApplySecretRules(text, Mask, counter) == text {
		return false
	}
	for id, n := range counter.byRule {
		for i := 0; i < n; i++ {
			p.counter.Hit(id)
		}
	}
	p.fields++
	return true
}

func (p *pass) maskString(value string, checkEntropy bool) string {
	if value == "" {
		return value
	}
	out := value
	if p.taint != nil && !p.taint.IsEmpty() {
		out = p.maskTaint(out)
	}
	if p.fingerprints != nil {
		out = p.fingerprints.Mask(out, Mask, p.counter)
	}
	out = ApplySecretRules(out, Mask, p.counter)
	if checkEntropy {
		out = ApplyEntropy(out, Mask, p.counter)
	}
	if len(p.policy.PII) > 0 {
		out = ApplyPII(out, p.policy.PII, Mask, p.counter)
	}
	if out != value {
		p.fields++
	}
	return out
}

func (p *pass) maskTaint(value string) string {
	out := value
	if p.taint.OccursIn(out) {
		out = maskForms(p.taint, out, p.counter, "stored-secret")
	}
	if !strings.Contains(out, CutMark) {
		return out
	}
	// A secret cut off right before a CutMark ("…‹") is masked from its start. A value adds
	// its share to what earlier values left of the budget. The prefix before a mark never
	// reaches back into a secret masked before an earlier mark.
	idx := p.taint.cutSnapshot()
	defer idx.cutDone()
	if testHookCutSearch != nil {
		testHookCutSearch()
	}
	p.cut.left += cutWorkPerByte * len(out)
	var b strings.Builder
	copied := 0
	for from := 0; ; {
		i := strings.Index(out[from:], CutMark)
		if i < 0 {
			break
		}
		mark := from + i
		prefix, ok := idx.cutPrefix(out[copied:mark], mark-copied, &p.cut)
		if !ok {
			p.counter.Hit("stored-secret")
			return cutWithheld
		}
		if prefix > 0 {
			b.WriteString(out[copied : mark-prefix])
			b.WriteString(Mask)
			copied = mark
			p.counter.Hit("stored-secret")
		}
		from = mark + len(CutMark)
	}
	if copied == 0 {
		return out
	}
	b.WriteString(out[copied:])
	return b.String()
}

// maskForms replaces every occurrence of a form t holds, one rule hit per merged span.
func maskForms(t *Taint, value string, counter *Counter, rule string) string {
	ranges := t.snapshot().spans(value)
	if len(ranges) == 0 {
		return value
	}
	return replaceRanges(value, ranges, Mask, counter, rule)
}

func (p *pass) maskName(name string) string {
	if name == "" {
		return name
	}
	if _, ok := p.cleanNames[name]; ok {
		return name
	}
	masked := p.maskString(name, p.policy.Entropy)
	if masked == name && len(p.cleanNames) < maxCleanNames {
		p.cleanNames[name] = struct{}{}
	}
	return masked
}

func (p *pass) maskNode(node any, path []string, forced bool) any {
	if node == nil {
		return nil
	}
	switch v := node.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		// Sort keys for deterministic collision numbering (#2, #3...).
		keys := sortStringsCopy(v)
		// A pair's value is judged by the name its sibling field holds, as if it were its key.
		pairNames := pairSecretNames(v, keys)
		for _, k := range keys {
			val := v[k]
			nextPath := append(path, k)
			named := secretUnder(k, val)
			if !named && len(pairNames) > 0 && oneOfNorm(k, pairValueKeys) {
				for _, name := range pairNames {
					named = named || secretUnder(name, val)
				}
			}
			forceChild := forced || named || p.fieldMatches(nextPath)
			maskedKey := uniqueKey(out, p.maskName(k))
			out[maskedKey] = p.maskNode(val, nextPath, forceChild)
		}
		return out

	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = p.maskNode(item, path, forced)
		}
		return out

	case bool:
		return v

	case string:
		if forced && v != "" {
			if v == Mask {
				return v
			}
			p.hitForcedField(path)
			p.addEcho(v)
			return Mask
		}
		if len(path) > 0 && strings.IndexByte(v, '=') > 0 && isEnvListKey(path[len(path)-1]) {
			// An environment entry: everything after "=" is the value, spaces included.
			if name, value, _ := strings.Cut(v, "="); value != "" && value != Mask && identifierLike(name) && (IsSensitiveKey(name) || isPWName(name)) {
				p.hitForcedField(path)
				p.addEcho(value)
				return name + "=" + Mask
			}
		}
		checkEntropy := p.policy.Entropy && (len(path) == 0 || !IsOpaqueKey(path[len(path)-1]))
		return p.maskString(v, checkEntropy)

	case []byte:
		if forced && len(v) > 0 {
			p.hitForcedField(path)
			return Mask
		}
		if p.checkScalars && len(v) > 0 {
			b64 := base64.StdEncoding.EncodeToString(v)
			if p.maskString(b64, false) != b64 {
				return Mask
			}
		}
		cp := make([]byte, len(v))
		copy(cp, v)
		return cp

	case json.Number:
		if forced {
			p.hitForcedField(path)
			return Mask
		}
		if p.checkScalars {
			return p.maskNumber(v, string(v))
		}
		return v

	case int:
		if forced {
			p.hitForcedField(path)
			return Mask
		}
		if p.checkScalars {
			return p.maskNumber(v, strconv.Itoa(v))
		}
		return v

	case int64:
		if forced {
			p.hitForcedField(path)
			return Mask
		}
		if p.checkScalars {
			return p.maskNumber(v, strconv.FormatInt(v, 10))
		}
		return v

	case float64:
		if forced {
			p.hitForcedField(path)
			return Mask
		}
		if p.checkScalars {
			return p.maskNumber(v, strconv.FormatFloat(v, 'g', -1, 64))
		}
		return v

	default:
		return v
	}
}

func (p *pass) hitForcedField(path []string) {
	if len(path) == 0 {
		p.counter.Hit("field")
	} else {
		p.counter.Hit("sensitive-field")
	}
	p.fields++
}

func (p *pass) maskNumber(orig any, raw string) any {
	hit := p.numberHit(raw)
	if !hit {
		if checkable, err := canonical.CheckableNumber(raw); err == nil && checkable != raw {
			hit = p.numberHit(checkable)
		}
	}
	if hit {
		p.fields++
		return Mask
	}
	return orig
}

func (p *pass) numberHit(text string) bool {
	out := text
	if p.taint != nil && !p.taint.IsEmpty() {
		out = p.maskTaint(out)
	}
	if p.fingerprints != nil {
		out = p.fingerprints.Mask(out, Mask, p.counter)
	}
	if len(text) >= 13 && p.policy.HasPII(PiiCard) {
		out = ApplyPII(out, cardsOnlyPII, Mask, p.counter)
	}
	return out != text
}

func (p *pass) maskTable(tbl *gpp.Table) *gpp.Table {
	cols := make([]gpp.Column, len(tbl.Columns))
	forced := make([]bool, len(tbl.Columns))
	for i, c := range tbl.Columns {
		forced[i] = p.isForcedColumn(c)
		cols[i] = gpp.Column{
			Name:         p.maskName(c.Name),
			Type:         p.maskName(c.Type),
			SourceSchema: p.maskName(c.SourceSchema),
			SourceTable:  p.maskName(c.SourceTable),
			SourceColumn: p.maskName(c.SourceColumn),
		}
	}
	rows := make([]any, len(tbl.Rows))
	for rIdx, row := range tbl.Rows {
		if arr, ok := row.([]any); ok {
			cells := make([]any, len(arr))
			for i, cell := range arr {
				var path []string
				if i < len(tbl.Columns) {
					path = []string{tbl.Columns[i].Name}
				}
				f := i < len(forced) && forced[i]
				cells[i] = p.maskNode(cell, path, f)
			}
			rows[rIdx] = cells
		} else {
			rows[rIdx] = p.maskNode(row, nil, false)
		}
	}
	cursor := p.maskString(tbl.NextCursor, false)
	return &gpp.Table{
		Columns:    cols,
		Rows:       rows,
		NextCursor: cursor,
	}
}

func (p *pass) isForcedColumn(c gpp.Column) bool {
	if IsSensitiveKey(c.Name) || p.fieldMatches([]string{c.Name}) {
		return true
	}
	knownOriginCol := strings.TrimSpace(c.SourceColumn) != ""
	col := c.Name
	if knownOriginCol {
		col = c.SourceColumn
	}
	origin := make([]string, 0, 3)
	if strings.TrimSpace(c.SourceTable) != "" {
		if strings.TrimSpace(c.SourceSchema) != "" {
			origin = append(origin, c.SourceSchema)
		}
		origin = append(origin, c.SourceTable)
	}
	origin = append(origin, col)
	return (knownOriginCol && IsSensitiveKey(col)) || p.fieldMatches(origin)
}

func (p *pass) fieldMatches(path []string) bool {
	for _, pat := range p.fieldPatterns {
		if matchesFieldSuffix(pat, path) {
			return true
		}
	}
	return false
}

func matchesFieldSuffix(pattern, path []string) bool {
	pi := len(pattern) - 1
	si := len(path) - 1
	for pi >= 0 {
		if si < 0 {
			return pi == 0 && pattern[0] == "*"
		}
		if pattern[pi] != "*" && !strings.EqualFold(pattern[pi], path[si]) {
			return false
		}
		pi--
		si--
	}
	return true
}

func isContainer(v any) bool {
	switch v.(type) {
	case map[string]any, []any:
		return true
	}
	return false
}

func uniqueKey(out map[string]any, name string) string {
	if _, exists := out[name]; !exists {
		return name
	}
	for n := 2; ; n++ {
		cand := fmt.Sprintf("%s#%d", name, n)
		if _, exists := out[cand]; !exists {
			return cand
		}
	}
}

// applyMaskPaths masks RFC 6901 JSON Pointer locations in tree before general masking.
func applyMaskPaths(tree any, pointers []string, p *pass) any {
	if len(pointers) == 0 || tree == nil {
		return tree
	}
	for _, ptr := range pointers {
		if !strings.HasPrefix(ptr, "/") {
			continue
		}
		segs := strings.Split(ptr[1:], "/")
		for i, seg := range segs {
			seg = strings.ReplaceAll(seg, "~1", "/")
			seg = strings.ReplaceAll(seg, "~0", "~")
			segs[i] = seg
		}
		cur := tree
		for i := 0; i < len(segs)-1; i++ {
			switch node := cur.(type) {
			case map[string]any:
				cur = node[segs[i]]
			case []any:
				idx, err := strconv.Atoi(segs[i])
				if err != nil || idx < 0 || idx >= len(node) {
					cur = nil
				} else {
					cur = node[idx]
				}
			default:
				cur = nil
			}
			if cur == nil {
				break
			}
		}
		last := segs[len(segs)-1]
		switch parent := cur.(type) {
		case map[string]any:
			if val, exists := parent[last]; exists && val != nil {
				if s, ok := val.(string); ok {
					p.addEcho(s)
				}
				parent[last] = Mask
				p.counter.Hit("connector-path")
				p.fields++
			}
		case []any:
			if idx, err := strconv.Atoi(last); err == nil && idx >= 0 && idx < len(parent) {
				if s, ok := parent[idx].(string); ok {
					p.addEcho(s)
				}
				parent[idx] = Mask
				p.counter.Hit("connector-path")
				p.fields++
			}
		}
	}
	return tree
}
