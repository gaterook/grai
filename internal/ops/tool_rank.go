package ops

import (
	"cmp"
	"encoding/json"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// RankTools applies GateRook's weighted BM25 search to the visible connection/tool pairs.
// A blank query preserves the catalog's browse order.
func RankTools(tools []ToolSummary, query string) []ToolSummary {
	asked := strings.ToLower(strings.TrimSpace(query))
	if asked == "" || len(tools) == 0 {
		return tools
	}

	var terms []string
	df := make(map[string]int)
	eachToolTerm(query, func(term string) {
		if _, seen := df[term]; !seen {
			terms = append(terms, term)
			df[term] = 0
		}
	})
	for _, term := range terms {
		for _, synonym := range toolSynonyms[term] {
			df[synonym] = 0
		}
	}
	docs := make([]toolDocument, len(tools))
	var length float64
	for i := range tools {
		docs[i] = indexTool(&tools[i], df)
		length += docs[i].length
	}
	average := max(1, length/float64(len(tools)))
	idf := func(term string) float64 {
		n := float64(df[term])
		return math.Log1p((float64(len(tools)) - n + 0.5) / (n + 0.5))
	}

	type hit struct {
		tool  *ToolSummary
		score float64
	}
	var hits []hit
	words := strings.FieldsFunc(asked, toolSeparator)
	for i, doc := range docs {
		const k1, b = 1.2, 0.75
		norm := k1 * (1 - b + b*doc.length/average)
		bm25 := func(term string) float64 {
			tf := doc.tf[term]
			if tf == 0 {
				return 0
			}
			return idf(term) * tf * (k1 + 1) / (tf + norm)
		}
		var score, matched float64
		for _, term := range terms {
			best := bm25(term)
			for _, synonym := range toolSynonyms[term] {
				best = max(best, 0.6*bm25(synonym))
			}
			if doc.named[term] {
				best += 2 * idf(term)
			}
			if best > 0 {
				score += best
				matched++
			}
		}
		// External MCP servers sometimes collapse a whole name into one lowercase word.
		tool := &tools[i]
		name := strings.ToLower(tool.ToolName)
		compact := strings.Join(strings.FieldsFunc(name, toolSeparator), "")
		for _, word := range words {
			stem := toolStem(word)
			if utf8.RuneCountInString(word) >= 3 && !toolStopWord(word) && !doc.named[stem] && strings.Contains(compact, word) {
				score += 0.8 * idf(stem)
			}
		}
		if len(terms) > 0 {
			score *= 0.7 + 0.3*matched/float64(len(terms))
		}
		if name == asked || strings.HasSuffix(name, "_"+asked) || strings.EqualFold(strings.TrimSpace(tool.Title), asked) {
			score += 1000
		}
		if score > 0 {
			hits = append(hits, hit{tool, score})
		}
	}
	slices.SortFunc(hits, func(a, b hit) int {
		return cmp.Or(cmp.Compare(b.score, a.score), strings.Compare(a.tool.ToolName, b.tool.ToolName),
			strings.Compare(a.tool.ConnectionName, b.tool.ConnectionName))
	})
	out := make([]ToolSummary, len(hits))
	for i, hit := range hits {
		out[i] = *hit.tool
	}
	return out
}

type toolDocument struct {
	tf     map[string]float64
	named  map[string]bool
	length float64
}

// Count the whole document for length normalization, keeping frequencies only for query terms.
func indexTool(tool *ToolSummary, df map[string]int) toolDocument {
	doc := toolDocument{tf: make(map[string]float64), named: make(map[string]bool)}
	add := func(text string, weight float64) {
		eachToolTerm(text, func(term string) {
			doc.length += weight
			if _, needed := df[term]; needed {
				if doc.tf[term] == 0 {
					df[term]++
				}
				doc.tf[term] += weight
			}
		})
	}
	add(tool.ToolName, 3)
	add(tool.Title, 2)
	for term := range doc.tf {
		doc.named[term] = true
	}
	add(tool.ConnectionName, 1.5)
	if tool.ConnectorType != tool.ConnectionName {
		add(tool.ConnectorType, 1.5)
	}
	add(tool.Description, 1)
	var schema struct {
		Properties map[string]struct{ Description string }
	}
	_ = json.Unmarshal(tool.InputSchema, &schema)
	for key, arg := range schema.Properties {
		if key != "connection" {
			add(key, 1)
			add(arg.Description, 0.5)
		}
	}
	return doc
}

func toolSeparator(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) }

// Split both camelCase and acronym boundaries such as HTTPTraceId.
func eachToolTerm(text string, visit func(string)) {
	emit := func(s string) {
		word := strings.ToLower(s)
		if utf8.RuneCountInString(word) > 1 && !toolStopWord(word) {
			visit(toolStem(word))
		}
	}
	for word := range strings.FieldsFuncSeq(text, toolSeparator) {
		start := 0
		var prev rune
		for i, r := range word {
			if i > 0 && unicode.IsUpper(r) {
				next, _ := utf8.DecodeRuneInString(word[i+utf8.RuneLen(r):])
				if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && unicode.IsLower(next)) {
					emit(word[start:i])
					start = i
				}
			}
			prev = r
		}
		emit(word[start:])
	}
}

func toolStopWord(word string) bool {
	switch word {
	case "a", "an", "the", "of", "to", "for", "in", "on", "at", "by", "with", "and", "or", "is", "are",
		"be", "this", "that", "it", "its", "from", "as", "into", "via", "use", "using", "all", "any", "each",
		"my", "me", "i", "you", "your", "we", "our", "can", "do", "does", "how", "what", "which", "when",
		"where", "who", "will", "should", "would", "please", "tool", "tools", "one", "some":
		return true
	}
	return false
}

// Light English stemming makes update, updates, updated and updating meet.
func toolStem(w string) string {
	if len(w) <= 3 || utf8.RuneCountInString(w) != len(w) {
		return w
	}
	switch {
	case strings.HasSuffix(w, "ies") && len(w) > 4:
		w = w[:len(w)-3] + "y"
	case strings.HasSuffix(w, "sses"), strings.HasSuffix(w, "ches"), strings.HasSuffix(w, "shes"),
		strings.HasSuffix(w, "xes"), strings.HasSuffix(w, "zes"):
		w = w[:len(w)-2]
	case strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss") && !strings.HasSuffix(w, "us") && !strings.HasSuffix(w, "is"):
		w = w[:len(w)-1]
	}
	for _, suffix := range []string{"ing", "ed"} {
		if base, ok := strings.CutSuffix(w, suffix); ok && len(base) >= 3 {
			w = base
			if n := len(w); n >= 4 && w[n-1] == w[n-2] && !strings.ContainsRune("aeioulsz", rune(w[n-1])) {
				w = w[:n-1]
			}
			break
		}
	}
	if len(w) > 3 {
		w = strings.TrimSuffix(w, "e")
	}
	return w
}

var toolSynonyms = func() map[string][]string {
	out := make(map[string][]string)
	for _, group := range []string{
		"get fetch read show view retrieve load describe detail info inspect",
		"list find search query lookup browse scan filter discover",
		"create add new insert make post", "update edit modify change set patch rename",
		"delete remove drop destroy erase purge", "run execute exec call invoke trigger start",
		"issue ticket bug incident problem", "page document doc article wiki content", "log event",
		"table schema column collection index", "database db sql", "message email mail reply",
		"user member person people account profile", "comment note remark", "error exception crash failure fault",
		"repo repository", "alert monitor alarm notification", "metric stat statistic measurement usage",
		"host server machine instance vm",
	} {
		terms := strings.Fields(group)
		for i := range terms {
			terms[i] = toolStem(terms[i])
		}
		for _, term := range terms {
			out[term] = terms
		}
	}
	return out
}()
