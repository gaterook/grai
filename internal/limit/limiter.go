// Package limit implements GateRook's ResultLimiter (matching ResultLimiter.java):
//   - Shapes table results into structuredContent + aligned padded text rendering
//     (truncating text cells at 200 chars while keeping structured cells intact)
//   - Trims table rows by binary search to fit maxResponseBytes (floor 1024)
//   - Drops largest binary blocks first with descriptive size notes
//   - Keeps the longest fitting prefix of the largest top-level JSON array
//   - Truncates text at valid UTF-8 code-point boundaries with a truncation note
//   - Computes canonical SHA-256 and short text preview for audit rows
package limit

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/gpp"
)

// TextCellMaxRunes caps the rendered length of a single cell in text tables.
const TextCellMaxRunes = 200

const (
	minMaxResponseBytes = 1024
	cutTextNote         = "\n… cut by the size limit"
	leftOutNote         = "The result was larger than the size limit and was left out."
)

// Limit shapes masked according to limits and elapsedMs.
func Limit(masked gpp.ToolResult, limits gpp.Limits, elapsedMs int64) gpp.ToolResult {
	maxBytes := limits.MaxResponseBytes
	if maxBytes < minMaxResponseBytes {
		maxBytes = minMaxResponseBytes
	}
	if masked.Table != nil {
		return limitTable(masked, limits, maxBytes, elapsedMs)
	}
	decoded, structuredBytes := measureJSON(masked.StructuredContent)
	size := contentSize(masked.Content) + structuredBytes
	if size <= maxBytes {
		return masked
	}
	cut := withoutLargeBinaries(masked, maxBytes, size)
	contentBytes := contentSize(cut.Content)
	if contentBytes+structuredBytes <= maxBytes {
		return cut
	}
	if obj, ok := decoded.(map[string]any); ok {
		if data, changed := cutLargestArray(obj, maxBytes, contentBytes); changed {
			cut.StructuredContent = data
			structuredBytes = int64(len(data))
			cut.Truncated = true
			cut.TruncatedReason = "size_limit"
		}
	}
	if contentBytes+structuredBytes > maxBytes {
		return cutText(cut, maxBytes, structuredBytes)
	}
	return cut
}

// Size returns the UTF-8 byte count of all content blocks plus canonical structuredContent.
func Size(r gpp.ToolResult) int64 {
	_, n := measureJSON(r.StructuredContent)
	return contentSize(r.Content) + n
}

func contentSize(content []gpp.Content) int64 {
	var n int64
	for _, c := range content {
		n += contentCost(c)
	}
	return n
}

func measureJSON(raw json.RawMessage) (any, int64) {
	if len(raw) == 0 {
		return nil, 0
	}
	value, err := canonical.DecodeValue(raw)
	if err != nil {
		return nil, int64(len(raw))
	}
	return value, canonical.DecodedSize(value)
}

// SHA256 returns the canonical SHA-256 hex digest of what the agent receives,
// matching ResultLimiter.sha256 in Java.
func SHA256(r gpp.ToolResult) string {
	items := make([]any, 0, len(r.Content))
	for _, c := range r.Content {
		o := map[string]any{
			"type": c.Type,
			"text": ptrOrNil(c.Text),
			"uri":  ptrOrNil(c.URI),
		}
		if c.Data != nil {
			o["mimeType"] = ptrOrNil(c.MimeType)
			o["data"] = *c.Data
		}
		if len(c.Meta) > 0 {
			if mv, err := canonical.DecodeValue(c.Meta); err == nil {
				o["meta"] = mv
			}
		}
		items = append(items, o)
	}
	var structured any
	if len(r.StructuredContent) > 0 {
		if sv, err := canonical.DecodeValue(r.StructuredContent); err == nil {
			structured = sv
		}
	}
	doc := map[string]any{
		"content":           items,
		"structuredContent": structured,
		"isError":           r.IsError,
	}
	hexStr, err := canonical.SHA256Hex(doc)
	if err != nil {
		return ""
	}
	return hexStr
}

// Preview returns up to maxRunes leading characters of r for audit log previews.
func Preview(r gpp.ToolResult, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	var b strings.Builder
	for _, c := range r.Content {
		switch {
		case c.Binary():
			b.WriteString(binaryNote(c, ""))
			b.WriteByte('\n')
		case c.Text != nil:
			b.WriteString(*c.Text)
			b.WriteByte('\n')
		case c.URI != nil:
			b.WriteString(*c.URI)
			b.WriteByte('\n')
		}
		if utf8.RuneCountInString(b.String()) >= maxRunes {
			break
		}
	}
	if b.Len() == 0 && len(r.StructuredContent) > 0 {
		if canon, err := canonical.MarshalJSONRaw(r.StructuredContent); err == nil {
			b.Write(canon)
		}
	}
	text := strings.TrimSpace(b.String())
	runes := []rune(text)
	if len(runes) <= maxRunes {
		return text
	}
	return string(runes[:maxRunes])
}

// ── Tables ──────────────────────────────────────────────────────────────────────────────────────

func limitTable(r gpp.ToolResult, limits gpp.Limits, maxBytes, elapsedMs int64) gpp.ToolResult {
	total := len(r.Table.Rows)
	maxRows := limits.MaxRows
	if maxRows < 0 {
		maxRows = 0
	}
	keep := total
	if maxRows < keep {
		keep = maxRows
	}
	reason := ""
	if keep < total {
		reason = "row_limit"
		r = withoutTableCursor(r)
	} else if r.Truncated {
		reason = r.TruncatedReason
	}

	shaped := buildTableResult(r, keep, reason, elapsedMs)
	if Size(shaped) > maxBytes {
		if keep == total && keep > 0 {
			r = withoutTableCursor(r)
		}
		// The full candidate already failed with its cursor. Only a
		// strictly shorter prefix may use the cursor-free representation.
		lo, hi := 0, max(0, keep-1)
		for lo < hi {
			mid := (lo + hi + 1) / 2
			if Size(buildTableResult(r, mid, "size_limit", elapsedMs)) <= maxBytes {
				lo = mid
			} else {
				hi = mid - 1
			}
		}
		shaped = buildTableResult(r, lo, "size_limit", elapsedMs)
		// Header names, metadata and worker notices can exceed the limit
		// even when the last row has been removed.
		if lo == 0 {
			_, n := measureJSON(shaped.StructuredContent)
			if n+contentSize(shaped.Content) > maxBytes {
				return cutText(shaped, maxBytes, n)
			}
		}
	}
	return shaped
}

// A worker cursor points past every row it returned. If GRAI shows only
// a prefix it cannot safely advance that cursor. Remove the copies once,
// before sizing any prefixes, without modifying the worker result or cells.
func withoutTableCursor(r gpp.ToolResult) gpp.ToolResult {
	table := *r.Table
	cursor := table.NextCursor
	table.NextCursor = ""
	r.Table = &table
	r.StructuredContent = withoutTableCursorMeta(r.StructuredContent)
	r.Meta = withoutTableCursorMeta(r.Meta)
	content := make([]gpp.Content, 0, len(r.Content))
	for _, block := range r.Content {
		block.Meta = withoutTableCursorMeta(block.Meta)
		// Snowflake includes a separate instruction to pass nextCursor.
		// A worker may also repeat the token alongside other warnings.
		if block.Text != nil && (cursor != "" || strings.Contains(*block.Text, "nextCursor") || strings.Contains(*block.Text, "More rows: call again with cursor ")) {
			var kept strings.Builder
			for line := range strings.SplitAfterSeq(*block.Text, "\n") {
				if !tableCursorNote(strings.TrimSpace(line), cursor) {
					kept.WriteString(line)
				}
			}
			if kept.Len() == 0 {
				continue
			}
			text := kept.String()
			block.Text = &text
		}
		content = append(content, block)
	}
	r.Content = content
	return r
}

// Opaque cursor values can be as short as "1". Match an explicit paging
// instruction or a token on a line of its own, never an arbitrary substring.
func tableCursorNote(line, cursor string) bool {
	if cursor != "" && line == cursor {
		return true
	}
	lower := strings.ToLower(line)
	if strings.Contains(lower, "pass nextcursor") || strings.Contains(lower, "use nextcursor") ||
		strings.Contains(lower, "more rows: call again with cursor ") {
		return true
	}
	if cursor == "" {
		return false
	}
	i := strings.LastIndex(line, cursor)
	return i >= 0 && strings.HasSuffix(strings.TrimRight(strings.ToLower(line[:i]), " :=\t"), "cursor") &&
		strings.Trim(line[i+len(cursor):], " .\t") == ""
}

func withoutTableCursorMeta(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return raw
	}
	v, err := canonical.DecodeValue(raw)
	if err != nil {
		return nil
	}
	if !removeTableCursors(v) {
		return raw
	}
	clean, _ := json.Marshal(v)
	return clean
}

// Only visit metadata. In particular, a column named nextCursor is data.
func removeTableCursors(v any) bool {
	changed := false
	switch node := v.(type) {
	case map[string]any:
		for k, value := range node {
			if strings.EqualFold(k, "nextCursor") {
				delete(node, k)
				changed = true
			} else if removeTableCursors(value) {
				changed = true
			}
		}
	case []any:
		for _, value := range node {
			if removeTableCursors(value) {
				changed = true
			}
		}
	}
	return changed
}

func buildTableResult(r gpp.ToolResult, rows int, reason string, elapsedMs int64) gpp.ToolResult {
	t := r.Table
	keptRows := make([]any, rows)
	copy(keptRows, t.Rows[:rows])
	cutTbl := &gpp.Table{
		Columns:    t.Columns,
		Rows:       keptRows,
		NextCursor: t.NextCursor,
	}

	s := make(map[string]any)
	if len(r.StructuredContent) > 0 {
		if dec, err := canonical.DecodeValue(r.StructuredContent); err == nil {
			if obj, ok := dec.(map[string]any); ok {
				for k, v := range obj {
					s[k] = v
				}
			}
		}
	}

	colNames := make([]string, len(t.Columns))
	colTypes := make([]string, len(t.Columns))
	for i, c := range t.Columns {
		colNames[i] = c.Name
		colTypes[i] = c.Type
	}
	s["columns"] = colNames
	s["types"] = colTypes
	s["rows"] = keptRows
	s["rowCount"] = rows
	truncated := reason != ""
	s["truncated"] = truncated
	if truncated {
		s["truncatedReason"] = reason
	} else {
		delete(s, "truncatedReason")
	}
	s["elapsedMs"] = elapsedMs
	if _, has := s["masked"]; !has {
		s["masked"] = []any{}
	}
	if t.NextCursor != "" {
		s["nextCursor"] = t.NextCursor
	}

	rawStructured, _ := json.Marshal(s)
	content := make([]gpp.Content, 0, len(r.Content)+1)
	content = append(content, gpp.TextContent(RenderTableText(cutTbl, len(t.Rows), truncated, reason, elapsedMs)))
	content = append(content, r.Content...)

	return gpp.ToolResult{
		Content:           content,
		StructuredContent: json.RawMessage(rawStructured),
		IsError:           r.IsError,
		Table:             cutTbl,
		Truncated:         truncated,
		TruncatedReason:   reason,
		MaskPaths:         r.MaskPaths,
		MaskedCount:       r.MaskedCount,
		Meta:              r.Meta,
	}
}

// RenderTableText formats a table as "<n> rows · <elapsedMs> ms" followed by padded columns.
func RenderTableText(t *gpp.Table, totalRows int, truncated bool, reason string, elapsedMs int64) string {
	var out strings.Builder
	n := len(t.Rows)
	fmt.Fprintf(&out, "%d %s", n, plural(n, "row", "rows"))
	if truncated {
		ofStr := "more"
		if totalRows > n {
			ofStr = fmt.Sprintf("%d", totalRows)
		}
		why := reason
		switch reason {
		case "row_limit":
			why = "the row limit"
		case "size_limit":
			why = "the size limit"
		}
		fmt.Fprintf(&out, " of %s, cut by %s", ofStr, why)
	}
	fmt.Fprintf(&out, " · %d ms", elapsedMs)

	cols := len(t.Columns)
	if cols == 0 {
		return out.String()
	}

	cells := make([][]string, n+1)
	widths := make([]int, cols)
	cells[0] = make([]string, cols)
	for c := 0; c < cols; c++ {
		cells[0][c] = formatCell(t.Columns[c].Name)
		widths[c] = utf8.RuneCountInString(cells[0][c])
	}
	for i := 0; i < n; i++ {
		cells[i+1] = make([]string, cols)
		row := t.Rows[i]
		for c := 0; c < cols; c++ {
			var v any
			switch rr := row.(type) {
			case []any:
				if c < len(rr) {
					v = rr[c]
				}
			case map[string]any:
				v = rr[t.Columns[c].Name]
			}
			cells[i+1][c] = formatCell(cellString(v))
			if w := utf8.RuneCountInString(cells[i+1][c]); w > widths[c] {
				widths[c] = w
			}
		}
	}

	for _, line := range cells {
		out.WriteByte('\n')
		for c := 0; c < cols; c++ {
			out.WriteString(line[c])
			if c < cols-1 {
				pad := widths[c] - utf8.RuneCountInString(line[c]) + 2
				out.WriteString(strings.Repeat(" ", pad))
			}
		}
	}
	if t.NextCursor != "" {
		out.WriteString("\nMore rows: call again with cursor ")
		out.WriteString(t.NextCursor)
	}
	return out.String()
}

func formatCell(v string) string {
	flat := strings.NewReplacer("\n", " ", "\r", " ", "\t", " ").Replace(v)
	runes := []rune(flat)
	if len(runes) <= TextCellMaxRunes {
		return flat
	}
	return string(runes[:TextCellMaxRunes-1]) + "…"
}

func cellString(v any) string {
	if v == nil {
		return "NULL"
	}
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return string(x)
	default:
		if s, err := canonical.MarshalString(x); err == nil {
			return s
		}
		return fmt.Sprint(x)
	}
}

// ── Binary Dropping, Array Trimming & Text Truncation ───────────────────────────────────────────

func withoutLargeBinaries(r gpp.ToolResult, maxBytes, curSize int64) gpp.ToolResult {
	content := append([]gpp.Content(nil), r.Content...)
	changed := false
	for curSize > maxBytes {
		largest := -1
		var largestCost int64 = -1
		for i, c := range content {
			if c.Binary() {
				cost := contentCost(c)
				if cost > largestCost {
					largest = i
					largestCost = cost
				}
			}
		}
		if largest < 0 {
			break
		}
		note := gpp.TextContent(binaryNote(content[largest], ", left out: larger than the size limit"))
		curSize += contentCost(note) - largestCost
		content[largest] = note
		changed = true
	}
	if !changed {
		return r
	}
	out := r
	out.Content = content
	out.Truncated = true
	out.TruncatedReason = "size_limit"
	return out
}

func binaryNote(c gpp.Content, more string) string {
	var bytesLen int64
	if c.Data != nil {
		bytesLen = int64(len(*c.Data)) * 3 / 4
	}
	var sizeStr string
	switch {
	case bytesLen < 1024:
		sizeStr = fmt.Sprintf("%d bytes", bytesLen)
	case bytesLen < 1024*1024:
		sizeStr = fmt.Sprintf("%d KB", bytesLen/1024)
	default:
		sizeStr = fmt.Sprintf("%d MB", bytesLen/(1024*1024))
	}
	var b strings.Builder
	b.WriteByte('[')
	b.WriteString(c.Type)
	if c.MimeType != nil && *c.MimeType != "" {
		b.WriteByte(' ')
		b.WriteString(*c.MimeType)
	}
	if c.URI != nil && *c.URI != "" {
		b.WriteByte(' ')
		b.WriteString(*c.URI)
	}
	b.WriteString(", ")
	b.WriteString(sizeStr)
	b.WriteString(more)
	b.WriteByte(']')
	return b.String()
}

// The decoded object belongs to Limit. Measure array elements rather
// than encoding the entire object for every candidate prefix. Only the
// object that fits will be serialized.
func cutLargestArray(obj map[string]any, maxBytes, contentBytes int64) (json.RawMessage, bool) {
	var key string
	var largest int64
	for k, value := range obj {
		if arr, ok := value.([]any); ok && k != "truncated" {
			n := canonical.DecodedSize(arr)
			if n > largest || (n == largest && k < key) {
				key, largest = k, n
			}
		}
	}
	if largest == 0 {
		return nil, false
	}
	all := obj[key].([]any)
	obj[key] = all[:0]
	obj["truncated"] = true
	base := canonical.DecodedSize(obj)
	if base > maxBytes {
		// Even the empty array and its siblings cannot fit. Leave the
		// original in place for cutText to discard without serializing it.
		return nil, false
	}
	budget := maxBytes - contentBytes - base
	keep := 0
	for _, item := range all {
		n := canonical.DecodedSize(item)
		if keep != 0 {
			n++ // comma between elements
		}
		if n > budget {
			break
		}
		budget -= n
		keep++
	}
	obj[key] = all[:keep]
	data, err := canonical.Marshal(obj)
	return data, err == nil
}

func cutText(r gpp.ToolResult, maxBytes, structuredBytes int64) gpp.ToolResult {
	budget := maxBytes - structuredBytes
	if budget < 0 {
		budget = 0
	}
	noteBytes := int64(len(cutTextNote))
	var outContent []gpp.Content
	for _, c := range r.Content {
		cost := contentCost(c)
		if cost <= budget {
			outContent = append(outContent, c)
			budget -= cost
			continue
		}
		if c.Text != nil && budget > noteBytes+16 {
			outContent = append(outContent, gpp.TextContent(UTF8Prefix(*c.Text, budget-noteBytes)+cutTextNote))
		}
		budget = 0
	}
	out := r
	if len(outContent) == 0 {
		// The explanation is part of the response budget too.
		outContent = []gpp.Content{gpp.TextContent(leftOutNote)}
		if structuredBytes+int64(len(leftOutNote)) > maxBytes {
			out.StructuredContent = nil
		}
	} else if structuredBytes > maxBytes {
		out.StructuredContent = nil
	}
	out.Content = outContent
	out.Table = nil
	out.Truncated = true
	out.TruncatedReason = "size_limit"
	return out
}

// UTF8Prefix returns the longest prefix of s whose UTF-8 encoding is at most maxBytes bytes,
// never splitting a multi-byte Unicode code point.
func UTF8Prefix(s string, maxBytes int64) string {
	if maxBytes <= 0 {
		return ""
	}
	if int64(len(s)) <= maxBytes {
		return s
	}
	var n int64
	i := 0
	for i < len(s) {
		_, size := utf8.DecodeRuneInString(s[i:])
		if n+int64(size) > maxBytes {
			break
		}
		n += int64(size)
		i += size
	}
	return s[:i]
}

func contentCost(c gpp.Content) int64 {
	var n int64
	if c.Text != nil {
		n += int64(len(*c.Text))
	}
	if c.URI != nil {
		n += int64(len(*c.URI))
	}
	if c.Name != nil {
		n += int64(len(*c.Name))
	}
	if c.MimeType != nil {
		n += int64(len(*c.MimeType))
	}
	if c.Data != nil {
		n += int64(len(*c.Data))
	}
	_, metaBytes := measureJSON(c.Meta)
	return n + metaBytes
}

func ptrOrNil(s *string) any {
	if s == nil {
		return nil
	}
	return *s
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
