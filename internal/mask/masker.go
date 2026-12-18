package mask

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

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
		mc := gpp.Content{
			Type:     c.Type,
			Text:     p.maskStrPtr(c.Text),
			URI:      p.maskStrPtr(c.URI),
			MimeType: p.maskStrPtr(c.MimeType),
			Name:     p.maskStrPtr(c.Name),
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

	var structured json.RawMessage
	if len(res.StructuredContent) > 0 {
		if v, err := canonical.DecodeValue(res.StructuredContent); err == nil {
			v = applyMaskPaths(v, res.MaskPaths, p)
			mv := p.maskNode(v, nil, false)
			if b, err := json.Marshal(mv); err == nil {
				structured = json.RawMessage(b)
			}
		} else {
			structured = res.StructuredContent
		}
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
		out = p.maskTaintForms(out)
	}
	// Check for cut secret prefixes right before CutMark ("…‹").
	searchFrom := 0
	for {
		idx := strings.Index(out[searchFrom:], CutMark)
		if idx < 0 {
			break
		}
		mark := searchFrom + idx
		if mark > 0 {
			if prefix := p.taint.CutPrefix(out, mark); prefix > 0 {
				out = out[:mark-prefix] + Mask + out[mark:]
				p.counter.Hit("stored-secret")
				mark = mark - prefix + len(Mask)
			}
		}
		searchFrom = mark + len(CutMark)
	}
	return out
}

func (p *pass) maskTaintForms(value string) string {
	idx := p.taint.snapshot()
	var ranges []spanRange
	for _, form := range idx.sorted {
		formStr := string(form)
		at := strings.Index(value, formStr)
		for at >= 0 {
			start := at
			end := at + len(formStr)
			next := indexFrom(value, formStr, at+1)
			for next >= 0 && next < end {
				if next+len(formStr) > end {
					end = next + len(formStr)
				}
				next = indexFrom(value, formStr, next+1)
			}
			ranges = append(ranges, spanRange{start: start, end: end})
			at = next
		}
	}
	if len(ranges) == 0 {
		return value
	}
	return replaceRanges(value, ranges, Mask, p.counter, "stored-secret")
}

func indexFrom(s, sub string, from int) int {
	if from >= len(s) {
		return -1
	}
	i := strings.Index(s[from:], sub)
	if i < 0 {
		return -1
	}
	return from + i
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
		for _, k := range keys {
			val := v[k]
			nextPath := append(path, k)
			var named bool
			if isContainer(val) {
				named = IsSensitiveContainerKey(k)
			} else {
				named = IsSensitiveKey(k)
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
			return Mask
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
				parent[last] = Mask
				p.counter.Hit("connector-path")
				p.fields++
			}
		case []any:
			if idx, err := strconv.Atoi(last); err == nil && idx >= 0 && idx < len(parent) {
				parent[idx] = Mask
				p.counter.Hit("connector-path")
				p.fields++
			}
		}
	}
	return tree
}
