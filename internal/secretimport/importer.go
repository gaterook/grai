// Package secretimport implements GRAI's local secret importer (file selectors,
// environment variables, external secret-store URIs, DSN credential extraction)
// and safe zero-disclosure repository connector scanner.
package secretimport

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/gaterook/grai/internal/localpath"
	"github.com/gaterook/grai/internal/vault"
	"gopkg.in/yaml.v3"
)

// MaxSecretFileBytes is the maximum file size accepted by ReadSecretFile (64 KiB).
const MaxSecretFileBytes = 64 * 1024

var (
	ErrEmptyRequest      = errors.New("secretimport: request must specify fromFile, fromEnv, or fromRef")
	ErrRelativePath      = errors.New("secretimport: secret file path must be absolute")
	ErrSymlink           = errors.New("secretimport: symlinks are not allowed for secret files")
	ErrNotRegularFile    = errors.New("secretimport: secret path must be a regular file")
	ErrFileTooLarge      = errors.New("secretimport: secret file exceeds 64 KiB limit")
	ErrInsideGraiHome    = errors.New("secretimport: refusing to read path inside GRAI home directory")
	ErrSelectorNotFound  = errors.New("secretimport: selector key/path not found")
	ErrInvalidSelector   = errors.New("secretimport: invalid selector")
	ErrForbiddenEnv      = errors.New("secretimport: refusing to import internal GRAI_* environment variable")
	ErrUnsupportedScheme = errors.New("secretimport: unsupported secret reference scheme")
	ErrNotLocal          = errors.New("secretimport: secret file must be on this computer's own drives")
)

// SelectorType identifies how a secret value is extracted from a local file.
type SelectorType string

const (
	SelectorWhole      SelectorType = "whole"
	SelectorJSON       SelectorType = "json"
	SelectorDotEnv     SelectorType = "dotenv"
	SelectorProperties SelectorType = "properties"
	SelectorYAML       SelectorType = "yaml"
	SelectorPgPass     SelectorType = "pgpass"
)

// ImportRequest describes one CLI or daemon secret import operation.
type ImportRequest struct {
	FromFile     string       `json:"fromFile,omitempty"`
	SelectorType SelectorType `json:"selectorType,omitempty"`
	Selector     string       `json:"selector,omitempty"`
	FromEnv      string       `json:"fromEnv,omitempty"`
	FromRef      string       `json:"fromRef,omitempty"`
	ParseDSN     bool         `json:"parseDsn,omitempty"`
	GraiHome     string       `json:"graiHome,omitempty"`
}

// ImportResult carries the extracted secret bytes (and optional parsed DSN).
// Callers MUST call Zero() as soon as the secret has been encrypted into the vault.
type ImportResult struct {
	Value  []byte
	Source string
	DSN    *ParsedDSN
}

// Zero overwrites all secret bytes in memory.
func (r *ImportResult) Zero() {
	if r == nil {
		return
	}
	vault.ZeroBytes(r.Value)
	r.Value = nil
	if r.DSN != nil {
		r.DSN.Zero()
	}
}

// Import executes req, enforcing strict file/symlink/size/boundary checks.
func Import(ctx context.Context, req ImportRequest) (*ImportResult, error) {
	sources := 0
	if strings.TrimSpace(req.FromFile) != "" {
		sources++
	}
	if strings.TrimSpace(req.FromEnv) != "" {
		sources++
	}
	if strings.TrimSpace(req.FromRef) != "" {
		sources++
	}
	if sources == 0 {
		return nil, ErrEmptyRequest
	}
	if sources > 1 {
		return nil, errors.New("secretimport: specify exactly one of fromFile, fromEnv, or fromRef")
	}

	var val []byte
	var src string
	var err error

	switch {
	case strings.TrimSpace(req.FromFile) != "":
		raw, rerr := ReadSecretFile(req.FromFile, req.GraiHome)
		if rerr != nil {
			return nil, rerr
		}
		defer vault.ZeroBytes(raw)

		selType := normalizeSelectorType(req.SelectorType)
		val, err = extractFromFileBytes(raw, selType, req.Selector)
		if err != nil {
			return nil, err
		}
		src = "file:" + string(selType)

	case strings.TrimSpace(req.FromEnv) != "":
		name := strings.TrimSpace(req.FromEnv)
		if strings.HasPrefix(strings.ToUpper(name), "GRAI_") {
			return nil, fmt.Errorf("%w: %s", ErrForbiddenEnv, name)
		}
		v, ok := os.LookupEnv(name)
		if !ok {
			return nil, fmt.Errorf("%w: env %s", ErrSelectorNotFound, name)
		}
		val = []byte(v)
		src = "env"

	case strings.TrimSpace(req.FromRef) != "":
		ref, perr := ParseSecretRef(req.FromRef)
		if perr != nil {
			return nil, perr
		}
		val, err = ResolveSecretRef(ctx, req.FromRef)
		if err != nil {
			return nil, err
		}
		src = "ref:" + ref.Scheme
	}

	res := &ImportResult{
		Value:  val,
		Source: src,
	}
	if req.ParseDSN {
		dsn, derr := ParseDSN(string(val))
		if derr != nil {
			res.Zero()
			return nil, derr
		}
		res.DSN = dsn
	}
	return res, nil
}

func normalizeSelectorType(st SelectorType) SelectorType {
	switch strings.ToLower(strings.TrimSpace(string(st))) {
	case "", "whole", "raw":
		return SelectorWhole
	case "json", "json_pointer", "jsonpointer":
		return SelectorJSON
	case "dotenv", "env":
		return SelectorDotEnv
	case "properties", "props":
		return SelectorProperties
	case "yaml", "yml":
		return SelectorYAML
	case "pgpass":
		return SelectorPgPass
	default:
		return SelectorType(strings.ToLower(strings.TrimSpace(string(st))))
	}
}

// expandTildePath expands a leading "~/" (or "~\") to the current user's home directory.
func expandTildePath(path string) (string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "~" || strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(home) == "" {
			return "", fmt.Errorf("%w: cannot resolve user home directory for %q", ErrRelativePath, path)
		}
		if trimmed == "~" {
			return home, nil
		}
		return filepath.Join(home, trimmed[2:]), nil
	}
	return trimmed, nil
}

// ReadSecretFile reads a local secret file while strictly enforcing:
//   - absolute path only (after expanding leading ~/ or ~\)
//   - a path on this computer's own drives, checked before any file-system call
//     (network shares, device paths and mapped network drives are refused)
//   - no links on the way to the file, checked from the top down: only links this
//     user cannot have made (root's links in root-owned folders, Windows
//     junctions) are followed, after their targets pass the same checks
//   - rejects symlinks on the target file itself
//   - rejects non-regular files (directories, FIFOs, sockets, devices)
//   - rejects files > 64 KiB (65536 bytes)
//   - rejects any file inside graiHome (checked by name, resolved path and identity)
//   - opens with O_NOFOLLOW on Unix (reparse-point checked on Windows)
func ReadSecretFile(path, graiHome string) ([]byte, error) {
	expanded, err := expandTildePath(path)
	if err != nil {
		return nil, err
	}
	if expanded == "" || !filepath.IsAbs(expanded) {
		return nil, fmt.Errorf("%w: %q", ErrRelativePath, path)
	}
	if err := localpath.CheckLocal(expanded); err != nil {
		return nil, localPathRefusal(err)
	}
	cleanPath := filepath.Clean(expanded)

	if graiHome != "" && isInsideDir(cleanPath, graiHome) {
		return nil, fmt.Errorf("%w: %s", ErrInsideGraiHome, cleanPath)
	}

	resolved, err := localpath.Resolve(cleanPath, localpath.RefuseLinks)
	if err != nil {
		return nil, localPathRefusal(err)
	}

	info, err := os.Lstat(cleanPath)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		// The walk followed a link that root made; the file itself must still
		// not be a link. Name the real file so that the retry is one paste.
		return nil, fmt.Errorf("%w: %w", ErrSymlink, &localpath.LinkError{Link: cleanPath, Real: resolved})
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", ErrNotRegularFile, cleanPath)
	}
	if info.Size() > MaxSecretFileBytes {
		return nil, fmt.Errorf("%w: %d bytes", ErrFileTooLarge, info.Size())
	}

	if graiHome != "" && (isInsideDir(resolved, graiHome) || localpath.Contains(graiHome, resolved)) {
		return nil, fmt.Errorf("%w: %s", ErrInsideGraiHome, cleanPath)
	}

	f, err := openNoFollow(resolved)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !finfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", ErrNotRegularFile, cleanPath)
	}
	if finfo.Size() > MaxSecretFileBytes {
		return nil, fmt.Errorf("%w: %d bytes", ErrFileTooLarge, finfo.Size())
	}

	data, err := io.ReadAll(io.LimitReader(f, MaxSecretFileBytes+1))
	if err != nil {
		vault.ZeroBytes(data)
		return nil, err
	}
	if len(data) > MaxSecretFileBytes {
		vault.ZeroBytes(data)
		return nil, fmt.Errorf("%w: >%d bytes", ErrFileTooLarge, MaxSecretFileBytes)
	}
	return data, nil
}

// localPathRefusal files a localpath refusal under the importer's sentinels,
// keeping its text: a link under ErrSymlink, a path form under
// ErrRelativePath, a network or device path under ErrNotLocal.
func localPathRefusal(err error) error {
	switch {
	case errors.Is(err, localpath.ErrLink):
		return fmt.Errorf("%w: %w", ErrSymlink, err)
	case errors.Is(err, localpath.ErrPathForm):
		return fmt.Errorf("%w: %w", ErrRelativePath, err)
	case errors.Is(err, localpath.ErrRefused):
		return fmt.Errorf("%w: %w", ErrNotLocal, err)
	}
	return err
}

func isInsideDir(target, baseDir string) bool {
	if strings.TrimSpace(baseDir) == "" {
		return false
	}
	absBase, err := filepath.Abs(filepath.Clean(baseDir))
	if err != nil {
		absBase = filepath.Clean(baseDir)
	}
	absTarget, err := filepath.Abs(filepath.Clean(target))
	if err != nil {
		absTarget = filepath.Clean(target)
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		absBase = strings.ToLower(absBase)
		absTarget = strings.ToLower(absTarget)
	}
	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil {
		return false
	}
	return rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != ".." && !filepath.IsAbs(rel))
}

func extractFromFileBytes(raw []byte, selType SelectorType, selector string) ([]byte, error) {
	switch selType {
	case SelectorWhole:
		if bytes.Contains(raw, []byte("-----BEGIN ")) {
			out := make([]byte, len(raw))
			copy(out, raw)
			return out, nil
		}
		trimmed := bytes.TrimRight(raw, "\r\n")
		out := make([]byte, len(trimmed))
		copy(out, trimmed)
		return out, nil

	case SelectorJSON:
		return extractJSONPointer(raw, selector)

	case SelectorDotEnv:
		if strings.TrimSpace(selector) == "" {
			return nil, fmt.Errorf("%w: dotenv requires key selector", ErrInvalidSelector)
		}
		m := parseDotEnv(string(raw))
		v, ok := m[strings.TrimSpace(selector)]
		if !ok {
			return nil, fmt.Errorf("%w: dotenv key %q", ErrSelectorNotFound, selector)
		}
		return []byte(v), nil

	case SelectorProperties:
		if strings.TrimSpace(selector) == "" {
			return nil, fmt.Errorf("%w: properties requires key selector", ErrInvalidSelector)
		}
		m := parseProperties(string(raw))
		v, ok := m[strings.TrimSpace(selector)]
		if !ok {
			return nil, fmt.Errorf("%w: property %q", ErrSelectorNotFound, selector)
		}
		return []byte(v), nil

	case SelectorYAML:
		if strings.TrimSpace(selector) == "" {
			return nil, fmt.Errorf("%w: yaml requires path selector", ErrInvalidSelector)
		}
		return extractYAMLPath(raw, selector)

	case SelectorPgPass:
		return extractPgPass(string(raw), selector)

	default:
		return nil, fmt.Errorf("%w: unsupported selector type %q", ErrInvalidSelector, selType)
	}
}

// extractJSONPointer resolves an RFC 6901 JSON Pointer (e.g. "/a/b/0").
func extractJSONPointer(raw []byte, pointer string) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("secretimport: parse json: %w", err)
	}
	if pointer == "" {
		return formatSelectedValue(doc)
	}
	if !strings.HasPrefix(pointer, "/") {
		return nil, fmt.Errorf("%w: JSON pointer must start with '/' (got %q)", ErrInvalidSelector, pointer)
	}
	parts := strings.Split(pointer[1:], "/")
	cur := doc
	for _, rawPart := range parts {
		part := strings.ReplaceAll(strings.ReplaceAll(rawPart, "~1", "/"), "~0", "~")
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[part]
			if !ok {
				return nil, fmt.Errorf("%w: json pointer %q", ErrSelectorNotFound, pointer)
			}
			cur = next
		case []any:
			idx, err := strconv.Atoi(part)
			if err != nil || idx < 0 || idx >= len(node) {
				return nil, fmt.Errorf("%w: json pointer %q", ErrSelectorNotFound, pointer)
			}
			cur = node[idx]
		default:
			return nil, fmt.Errorf("%w: json pointer %q", ErrSelectorNotFound, pointer)
		}
	}
	return formatSelectedValue(cur)
}

func extractYAMLPath(raw []byte, path string) ([]byte, error) {
	var doc any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("secretimport: parse yaml: %w", err)
	}
	var parts []string
	if strings.HasPrefix(path, "/") {
		for _, p := range strings.Split(path[1:], "/") {
			parts = append(parts, strings.ReplaceAll(strings.ReplaceAll(p, "~1", "/"), "~0", "~"))
		}
	} else {
		parts = strings.Split(path, ".")
	}
	cur := doc
	for _, part := range parts {
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[part]
			if !ok {
				return nil, fmt.Errorf("%w: yaml path %q", ErrSelectorNotFound, path)
			}
			cur = next
		case map[any]any:
			next, ok := node[part]
			if !ok {
				return nil, fmt.Errorf("%w: yaml path %q", ErrSelectorNotFound, path)
			}
			cur = next
		case []any:
			idx, err := strconv.Atoi(part)
			if err != nil || idx < 0 || idx >= len(node) {
				return nil, fmt.Errorf("%w: yaml path %q", ErrSelectorNotFound, path)
			}
			cur = node[idx]
		default:
			return nil, fmt.Errorf("%w: yaml path %q", ErrSelectorNotFound, path)
		}
	}
	return formatSelectedValue(cur)
}

func formatSelectedValue(v any) ([]byte, error) {
	switch x := v.(type) {
	case nil:
		return nil, fmt.Errorf("%w: null value", ErrSelectorNotFound)
	case string:
		return []byte(x), nil
	case json.Number:
		return []byte(x.String()), nil
	case bool:
		return []byte(strconv.FormatBool(x)), nil
	case int:
		return []byte(strconv.Itoa(x)), nil
	case int64:
		return []byte(strconv.FormatInt(x, 10)), nil
	case uint64:
		return []byte(strconv.FormatUint(x, 10)), nil
	case float64:
		return []byte(strconv.FormatFloat(x, 'f', -1, 64)), nil
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return nil, err
		}
		return b, nil
	}
}

// parseDotEnv parses .env files supporting `export KEY=VALUE`, single/double quotes,
// escape sequences inside double quotes, and inline `#` comments.
func parseDotEnv(content string) map[string]string {
	out := make(map[string]string)
	sc := bufio.NewScanner(strings.NewReader(content))
	sc.Buffer(make([]byte, 4096), MaxSecretFileBytes+1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") || strings.HasPrefix(line, "export\t") {
			line = strings.TrimSpace(line[len("export"):])
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		rawVal := strings.TrimSpace(line[eq+1:])
		if key == "" {
			continue
		}
		out[key] = parseDotEnvValue(rawVal)
	}
	return out
}

func parseDotEnvValue(raw string) string {
	if raw == "" {
		return ""
	}
	if raw[0] == '\'' {
		end := strings.IndexByte(raw[1:], '\'')
		if end >= 0 {
			return raw[1 : 1+end]
		}
		return raw[1:]
	}
	if raw[0] == '"' {
		var b strings.Builder
		escaped := false
		for i := 1; i < len(raw); i++ {
			ch := raw[i]
			if escaped {
				switch ch {
				case 'n':
					b.WriteByte('\n')
				case 'r':
					b.WriteByte('\r')
				case 't':
					b.WriteByte('\t')
				case '"', '\\', '$':
					b.WriteByte(ch)
				default:
					b.WriteByte('\\')
					b.WriteByte(ch)
				}
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				return b.String()
			}
			b.WriteByte(ch)
		}
		return b.String()
	}
	// Unquoted value: strip inline comments preceded by whitespace.
	for i := 0; i < len(raw); i++ {
		if raw[i] == '#' && (i == 0 || raw[i-1] == ' ' || raw[i-1] == '\t') {
			return strings.TrimSpace(raw[:i])
		}
	}
	return strings.TrimSpace(raw)
}

// parseProperties parses Java .properties files with `=`, `:`, or whitespace delimiters,
// `#`/`!` comments, trailing `\` line continuations, and `\n`, `\r`, `\t`, `\uXXXX` escapes.
func parseProperties(content string) map[string]string {
	out := make(map[string]string)
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")

	var logical []string
	var cur strings.Builder
	continuing := false

	for _, rawLine := range lines {
		line := rawLine
		if continuing {
			line = strings.TrimLeft(line, " \t\f")
		} else {
			trimmed := strings.TrimLeft(line, " \t\f")
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "!") {
				continue
			}
			line = trimmed
		}
		if hasOddTrailingBackslashes(line) {
			cur.WriteString(line[:len(line)-1])
			continuing = true
			continue
		}
		cur.WriteString(line)
		logical = append(logical, cur.String())
		cur.Reset()
		continuing = false
	}
	if cur.Len() > 0 {
		logical = append(logical, cur.String())
	}

	for _, line := range logical {
		sepIdx := -1
		escaped := false
		for i := 0; i < len(line); i++ {
			ch := line[i]
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '=' || ch == ':' || ch == ' ' || ch == '\t' || ch == '\f' {
				sepIdx = i
				break
			}
		}
		if sepIdx < 0 {
			out[unescapeProperties(line)] = ""
			continue
		}
		key := unescapeProperties(line[:sepIdx])
		rest := line[sepIdx:]
		// Skip whitespace before optional = or :, then whitespace after.
		rest = strings.TrimLeft(rest, " \t\f")
		if len(rest) > 0 && (rest[0] == '=' || rest[0] == ':') {
			rest = strings.TrimLeft(rest[1:], " \t\f")
		}
		out[key] = unescapeProperties(rest)
	}
	return out
}

func hasOddTrailingBackslashes(s string) bool {
	count := 0
	for i := len(s) - 1; i >= 0 && s[i] == '\\'; i-- {
		count++
	}
	return count%2 == 1
}

func unescapeProperties(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'f':
			b.WriteByte('\f')
		case 'u':
			if i+4 < len(s) {
				if v, err := strconv.ParseUint(s[i+1:i+5], 16, 32); err == nil {
					b.WriteRune(rune(v))
					i += 4
					continue
				}
			}
			b.WriteByte('u')
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// extractPgPass matches PostgreSQL .pgpass entries (hostname:port:database:username:password)
// supporting `*` wildcards and `\` escapes for `:` and `\`.
func extractPgPass(content, selector string) ([]byte, error) {
	want := splitPgPassParts(selector)
	for len(want) < 4 {
		want = append(want, "*")
	}
	if len(want) > 4 {
		return nil, fmt.Errorf("%w: pgpass selector must be host:port:database:user", ErrInvalidSelector)
	}

	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := splitPgPassParts(line)
		if len(fields) != 5 {
			continue
		}
		matched := true
		for i := 0; i < 4; i++ {
			if !pgPassFieldMatch(fields[i], want[i]) {
				matched = false
				break
			}
		}
		if matched {
			return []byte(fields[4]), nil
		}
	}
	return nil, fmt.Errorf("%w: no matching pgpass entry for %q", ErrSelectorNotFound, selector)
}

func pgPassFieldMatch(entry, wanted string) bool {
	if entry == "*" || wanted == "*" || wanted == "" {
		return true
	}
	return entry == wanted
}

func splitPgPassParts(s string) []string {
	if s == "" {
		return nil
	}
	var parts []string
	var cur strings.Builder
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if ch == ':' {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if escaped {
		cur.WriteByte('\\')
	}
	parts = append(parts, cur.String())
	return parts
}
