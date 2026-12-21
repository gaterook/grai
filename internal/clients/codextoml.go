package clients

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// ErrUnmarkedEntry means a client configuration already has a GRAI entry
// that GRAI did not write.
var ErrUnmarkedEntry = errors.New("clients: unmarked GRAI entry")

// UnmarkedEntryError describes a GRAI entry in config.toml outside GRAI's
// markers. Codex rejects a config.toml that defines mcp_servers.grai twice,
// so GRAI refuses to add its own entry next to it.
type UnmarkedEntryError struct {
	Path        string
	Line        int
	Form        string
	Replaceable bool
}

func (e *UnmarkedEntryError) Error() string {
	if e.Replaceable {
		return fmt.Sprintf("%s already has an %s entry that GRAI did not write (line %d). GRAI left the file unchanged. Remove that entry, or run grai clients connect codex --mode toml --replace to let GRAI replace it.", e.Path, e.Form, e.Line)
	}
	return fmt.Sprintf("%s already has a GRAI entry that GRAI did not write (line %d: %s). GRAI left the file unchanged. Remove that entry and run the command again; --replace replaces only an [mcp_servers.grai] table.", e.Path, e.Line, e.Form)
}

func (e *UnmarkedEntryError) Unwrap() error { return ErrUnmarkedEntry }

// tomlEntry is a definition of mcp_servers.grai outside GRAI's markers.
type tomlEntry struct {
	line        int
	form        string
	replaceable bool // a table GRAI may replace: [mcp_servers.grai] or a subtable
	sub         bool // a subtable [mcp_servers.grai.<name>]
	start, end  int  // byte span of a replaceable table
}

// tomlScan is what scanCodexTOML found.
type tomlScan struct {
	blockStart, blockEnd int // GRAI's marked block [start, end), or -1
	foreign              []tomlEntry
	inlineServers        int // line of a root mcp_servers = { ... }, or 0
	unterminated         bool
}

var inlineGRAIKey = regexp.MustCompile(`(^|[{,\s])("grai"|'grai'|grai)\s*[=.]`)

func isGRAIPath(p []string) bool {
	return len(p) >= 2 && p[0] == "mcp_servers" && p[1] == "grai"
}

// scanCodexTOML finds GRAI's marked block and every other definition of
// mcp_servers.grai: a table header [mcp_servers.grai] (any quoting or
// spacing), a subtable [mcp_servers.grai.*], an array of tables, dotted keys
// mcp_servers.grai.<key> at the root, grai or grai.<key> inside
// [mcp_servers], and an inline mcp_servers = { grai = ... }. Strings,
// comments and values that span lines are skipped. Subtables extend GRAI's
// own table when its block exists and no other table defines the entry.
// It is a scanner, not a TOML parser: a form it misses makes Codex report
// the duplicate itself.
func scanCodexTOML(content string) tomlScan {
	scan := scanTOMLLines(content, true)
	if scan.unterminated {
		// A BEGIN marker without END: there is no block GRAI may replace.
		scan = scanTOMLLines(content, false)
	}
	main := slices.ContainsFunc(scan.foreign, func(e tomlEntry) bool { return !e.sub })
	if scan.blockStart >= 0 && !main {
		scan.foreign = slices.DeleteFunc(scan.foreign, func(e tomlEntry) bool { return e.sub })
	}
	return scan
}

func scanTOMLLines(content string, markers bool) tomlScan {
	scan := tomlScan{blockStart: -1, blockEnd: -1}
	var (
		multi      string   // delimiter of an open multi-line string
		depth      int      // open brackets of a value that spans lines
		inBlock    bool     // between GRAI's markers
		table      []string // current table
		open       = -1     // foreign table whose span is being measured
		inline     strings.Builder
		inlineLine int
	)
	closeSpan := func(at int) {
		if open >= 0 {
			scan.foreign[open].end = at
			open = -1
		}
	}
	finishInline := func() {
		if inlineLine == 0 || depth > 0 || multi != "" {
			return
		}
		if inlineGRAIKey.MatchString(inline.String()) {
			scan.foreign = append(scan.foreign, tomlEntry{line: inlineLine, form: "mcp_servers = { grai = ... }"})
		} else if scan.inlineServers == 0 {
			scan.inlineServers = inlineLine
		}
		inline.Reset()
		inlineLine = 0
	}
	lineNo := 0
	for offset := 0; offset < len(content); {
		lineNo++
		start := offset
		line := content[offset:]
		if i := strings.IndexByte(line, '\n'); i >= 0 {
			line, offset = line[:i], offset+i+1
		} else {
			offset = len(content)
		}
		if multi != "" || depth > 0 {
			rest := line
			if multi != "" {
				var closed bool
				if rest, closed = closeMultiline(line, multi); !closed {
					continue
				}
				multi = ""
			}
			depth, multi = scanValue(rest, depth)
			if inlineLine != 0 {
				inline.WriteString("\n" + rest)
				finishInline()
			}
			continue
		}
		trimmed := strings.TrimSpace(line)
		switch {
		case markers && trimmed == tomlBeginMarker && !inBlock && scan.blockStart < 0:
			closeSpan(start)
			inBlock, scan.blockStart = true, start
			continue
		case markers && trimmed == tomlEndMarker && inBlock:
			inBlock, scan.blockEnd = false, offset
			continue
		case trimmed == "" || strings.HasPrefix(trimmed, "#"):
			continue
		case strings.HasPrefix(trimmed, "["):
			closeSpan(start)
			path, array, ok := parseTOMLHeader(trimmed)
			table = path
			if !ok || inBlock || !isGRAIPath(path) {
				continue
			}
			form := "[" + strings.Join(path, ".") + "]"
			if array {
				form = "[" + form + "]"
			}
			e := tomlEntry{line: lineNo, form: form, replaceable: !array || len(path) > 2, sub: len(path) > 2, start: start, end: len(content)}
			scan.foreign = append(scan.foreign, e)
			if e.replaceable {
				open = len(scan.foreign) - 1
			}
			continue
		}
		key, value, ok := parseTOMLKeyValue(trimmed)
		if !ok {
			continue // not TOML; Codex reports it
		}
		depth, multi = scanValue(value, 0)
		if inBlock || isGRAIPath(table) {
			continue // a key of the table its header defines
		}
		full := append(slices.Clone(table), key...)
		switch {
		case isGRAIPath(full):
			form := strings.Join(key, ".") + " = ..."
			if len(table) > 0 {
				form += " in [" + strings.Join(table, ".") + "]"
			}
			scan.foreign = append(scan.foreign, tomlEntry{line: lineNo, form: form})
		case len(full) == 1 && full[0] == "mcp_servers" && strings.HasPrefix(value, "{"):
			inline.WriteString(value)
			inlineLine = lineNo
			finishInline()
		}
	}
	scan.unterminated = inBlock
	return scan
}

// parseTOMLKey parses a dotted key: bare, "basic" or 'literal' parts
// separated by dots and optional spaces. It returns the parts and the text
// after the key.
func parseTOMLKey(s string) ([]string, string, bool) {
	var path []string
	for {
		s = strings.TrimLeft(s, " \t")
		if s == "" {
			return nil, "", false
		}
		switch s[0] {
		case '"':
			end := closingQuote(s)
			if end < 0 {
				return nil, "", false
			}
			part, err := strconv.Unquote(s[:end+1])
			if err != nil {
				return nil, "", false
			}
			path, s = append(path, part), s[end+1:]
		case '\'':
			end := strings.IndexByte(s[1:], '\'')
			if end < 0 {
				return nil, "", false
			}
			path, s = append(path, s[1:end+1]), s[end+2:]
		default:
			n := 0
			for n < len(s) && (s[n] == '_' || s[n] == '-' || s[n] >= 'a' && s[n] <= 'z' || s[n] >= 'A' && s[n] <= 'Z' || s[n] >= '0' && s[n] <= '9') {
				n++
			}
			if n == 0 {
				return nil, "", false
			}
			path, s = append(path, s[:n]), s[n:]
		}
		s = strings.TrimLeft(s, " \t")
		if !strings.HasPrefix(s, ".") {
			return path, s, true
		}
		s = s[1:]
	}
}

// closingQuote returns the index of the quote that ends the basic string
// starting at s[0], or -1.
func closingQuote(s string) int {
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return -1
}

func parseTOMLHeader(line string) (path []string, array bool, ok bool) {
	array = strings.HasPrefix(line, "[[")
	inner, closing := line[1:], "]"
	if array {
		inner, closing = line[2:], "]]"
	}
	path, rest, ok := parseTOMLKey(inner)
	if !ok || !strings.HasPrefix(rest, closing) {
		return nil, false, false
	}
	after := strings.TrimSpace(rest[len(closing):])
	return path, array, after == "" || strings.HasPrefix(after, "#")
}

func parseTOMLKeyValue(line string) (key []string, value string, ok bool) {
	key, rest, ok := parseTOMLKey(line)
	if !ok || !strings.HasPrefix(rest, "=") {
		return nil, "", false
	}
	return key, strings.TrimSpace(rest[1:]), true
}

// scanValue follows a TOML value through s. It returns the depth of open
// brackets and braces after s, and the delimiter of a multi-line string
// that s leaves open. Strings and comments are skipped.
func scanValue(s string, depth int) (int, string) {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '#':
			return depth, ""
		case strings.HasPrefix(s[i:], `"""`), strings.HasPrefix(s[i:], `'''`):
			delim := s[i : i+3]
			rest, closed := closeMultiline(s[i+3:], delim)
			if !closed {
				return depth, delim
			}
			s, i = rest, -1
		case c == '"':
			end := closingQuote(s[i:])
			if end < 0 {
				return depth, ""
			}
			i += end
		case c == '\'':
			end := strings.IndexByte(s[i+1:], '\'')
			if end < 0 {
				return depth, ""
			}
			i += end + 1
		case c == '[' || c == '{':
			depth++
		case c == ']' || c == '}':
			if depth > 0 {
				depth--
			}
		}
	}
	return depth, ""
}

// closeMultiline finds the end of a multi-line string in line and returns
// the text after it.
func closeMultiline(line, delim string) (string, bool) {
	for i := 0; i < len(line); i++ {
		if delim == `"""` && line[i] == '\\' {
			i++
			continue
		}
		if strings.HasPrefix(line[i:], delim) {
			j := i + 3
			// Up to two more quotes belong to the string's content.
			for k := 0; k < 2 && j < len(line) && line[j] == delim[0]; k++ {
				j++
			}
			return line[j:], true
		}
	}
	return "", false
}

// withoutForeignTables removes the spans of foreign tables, keeping the
// comments that precede the next table and no more than one blank line.
func withoutForeignTables(content string, entries []tomlEntry) string {
	entries = slices.Clone(entries)
	slices.SortFunc(entries, func(a, b tomlEntry) int { return b.start - a.start })
	for _, e := range entries {
		end := e.end
		for end > e.start {
			lineStart := strings.LastIndexByte(content[:end-1], '\n') + 1
			if lineStart <= e.start {
				break
			}
			if t := strings.TrimSpace(content[lineStart:end]); t != "" && !strings.HasPrefix(t, "#") {
				break
			}
			end = lineStart
		}
		before, after := content[:e.start], content[end:]
		if before == "" || strings.HasSuffix(strings.TrimRight(before, " \t\r"), "\n\n") || strings.HasSuffix(before, "\n\r\n") {
			for {
				line, rest, found := strings.Cut(after, "\n")
				if !found || strings.TrimSpace(line) != "" {
					break
				}
				after = rest
			}
		}
		content = before + after
	}
	return content
}

// placeMarkedBlock replaces GRAI's marked block or appends one.
func placeMarkedBlock(content string, scan tomlScan, block string) string {
	if scan.blockStart >= 0 {
		return content[:scan.blockStart] + block + "\n" + content[scan.blockEnd:]
	}
	trimmed := strings.TrimRight(content, "\r\n")
	if trimmed == "" {
		return block + "\n"
	}
	return trimmed + "\n\n" + block + "\n"
}

// updateCodexTOML writes GRAI's marked [mcp_servers.grai] block into
// config.toml. A GRAI entry outside the markers refuses the write and
// leaves the file byte for byte unchanged; with replace, an
// [mcp_servers.grai] table and its subtables are replaced instead.
func updateCodexTOML(cfgPath, binaryPath string, replace, dryRun bool) (string, error) {
	block := codexTOMLBlock(binaryPath)
	existing := ""
	if b, err := readConfigFile(cfgPath, block); err == nil {
		existing = string(b)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	scan := scanCodexTOML(existing)
	if scan.inlineServers > 0 {
		return "", fmt.Errorf("%s defines mcp_servers as an inline table (line %d), which GRAI cannot add [mcp_servers.grai] to. GRAI left the file unchanged. Add this entry to that table yourself:\n%s", cfgPath, scan.inlineServers, block)
	}
	if len(scan.foreign) > 0 {
		first := scan.foreign[0]
		if i := slices.IndexFunc(scan.foreign, func(e tomlEntry) bool { return !e.replaceable }); i >= 0 {
			first = scan.foreign[i]
		}
		if !replace || !first.replaceable {
			return "", &UnmarkedEntryError{Path: cfgPath, Line: first.line, Form: first.form, Replaceable: first.replaceable}
		}
		existing = withoutForeignTables(existing, scan.foreign)
		if scan = scanCodexTOML(existing); len(scan.foreign) > 0 {
			return "", &UnmarkedEntryError{Path: cfgPath, Line: scan.foreign[0].line, Form: scan.foreign[0].form}
		}
	}
	updated := placeMarkedBlock(existing, scan, block)
	if !dryRun {
		if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
			return "", err
		}
		if err := writeConfigFile(cfgPath, []byte(updated), block); err != nil {
			return "", err
		}
	}
	return updated, nil
}
