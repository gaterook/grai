package secretimport

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/localpath"
	"gopkg.in/yaml.v3"
)

const (
	MaxScanDepth = 5
	MaxScanFiles = 2000
)

var skippedScanDirs = map[string]struct{}{
	".git":         {},
	"node_modules": {},
	"target":       {},
	"dist":         {},
	"build":        {},
	"vendor":       {},
	".venv":        {},
	"__pycache__":  {},
	".idea":        {},
	".next":        {},
	".nuxt":        {},
	"coverage":     {},
}

// SecretHint describes where a required secret lives and the ready-to-run GRAI CLI command
// to import it directly into the vault without ever exposing the plaintext value.
type SecretHint struct {
	Pointer      string       `json:"pointer"`
	SourceFile   string       `json:"sourceFile,omitempty"`
	SelectorType SelectorType `json:"selectorType,omitempty"`
	Selector     string       `json:"selector,omitempty"`
	ParseDSN     bool         `json:"parseDsn,omitempty"`
	CLITemplate  string       `json:"cliTemplate"`
}

// DetectedConnector is one deduplicated service/database discovered in a repository.
type DetectedConnector struct {
	SuggestedName     string         `json:"suggestedName"`
	Type              string         `json:"type"`
	CompatibleCardID  string         `json:"compatibleCardId,omitempty"`
	Env               string         `json:"env"`
	NonSecretConfig   map[string]any `json:"nonSecretConfig"`
	SecretHints       []SecretHint   `json:"secretHints"`
	EvidenceFiles     []string       `json:"evidenceFiles"`
	Confidence        string         `json:"confidence"` // "high" | "medium" | "low"
	AlreadyConfigured bool           `json:"alreadyConfigured"`
	MatchedConnection string         `json:"matchedConnection,omitempty"`
}

// RepoScanReport summarizes all connectors safely discovered in a repository.
// It NEVER contains any secret, password, token, API key, or credential-bearing URI.
type RepoScanReport struct {
	RepoPath     string              `json:"repoPath"`
	FilesScanned int                 `json:"filesScanned"`
	Truncated    bool                `json:"truncated,omitempty"`
	Connectors   []DetectedConnector `json:"connectors"`
	Notes        []string            `json:"notes,omitempty"`
}

type scanCandidate struct {
	suggestedName    string
	connType         string
	compatibleCardID string
	nonSecret        map[string]any
	secretHints      []SecretHint
	evidence         []string
	confidence       int // 3=high, 2=medium, 1=low
}

// ScanRepo walks repoPath safely (max depth 5, max 2000 files, skipping vendor/build/git dirs
// and symlinks) and discovers configured databases and services with STRICT ZERO-DISCLOSURE.
// repoPath must be a full path on this computer's own drives (a leading ~ is expanded);
// network, device and relative paths are refused before any file-system call.
func ScanRepo(repoPath string, graiHome string) (*RepoScanReport, error) {
	if strings.TrimSpace(repoPath) == "" {
		return nil, errors.New("secretimport: repoPath is required")
	}
	// A full path on this computer's own drives, with every link target
	// checked, before any file-system call on it.
	home, _ := os.UserHomeDir()
	expanded, err := localpath.ExpandHome(repoPath, home)
	if err != nil {
		return nil, err
	}
	if err := localpath.CheckLocal(expanded); err != nil {
		return nil, err
	}
	absRepo := filepath.Clean(expanded)
	if _, err := localpath.Resolve(absRepo, localpath.FollowLocalLinks); err != nil {
		return nil, err
	}
	if err := refuseBroadScanRoot(absRepo); err != nil {
		return nil, err
	}
	if graiHome != "" && isInsideDir(absRepo, graiHome) {
		return nil, fmt.Errorf("%w: %s", ErrInsideGraiHome, absRepo)
	}
	info, err := os.Stat(absRepo)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("secretimport: %s is not a directory", absRepo)
	}
	if graiHome != "" {
		if resolvedRepo, rerr := filepath.EvalSymlinks(absRepo); rerr == nil {
			if isInsideDir(resolvedRepo, graiHome) {
				return nil, fmt.Errorf("%w: %s", ErrInsideGraiHome, absRepo)
			}
			if resolvedHome, herr := filepath.EvalSymlinks(graiHome); herr == nil && isInsideDir(resolvedRepo, resolvedHome) {
				return nil, fmt.Errorf("%w: %s", ErrInsideGraiHome, absRepo)
			}
		}
	}

	report := &RepoScanReport{
		RepoPath:   absRepo,
		Connectors: []DetectedConnector{},
	}
	skipHomes := graiHomeForms(absRepo, graiHome)

	var envFiles []string
	var candidates []*scanCandidate

	err = filepath.WalkDir(absRepo, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		rel, rerr := filepath.Rel(absRepo, path)
		if rerr != nil {
			return nil
		}
		depth := 0
		if rel != "." {
			depth = strings.Count(rel, string(filepath.Separator)) + 1
		}
		// Never follow symlinks during repo walk.
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if rel != "." {
				if _, skip := skippedScanDirs[d.Name()]; skip {
					return filepath.SkipDir
				}
				for _, h := range skipHomes {
					if isInsideDir(path, h) {
						return filepath.SkipDir
					}
				}
				if depth > MaxScanDepth {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if depth > MaxScanDepth {
			return nil
		}
		if report.FilesScanned >= MaxScanFiles {
			report.Truncated = true
			return fs.SkipAll
		}
		report.FilesScanned++

		base := d.Name()
		lowerBase := strings.ToLower(base)
		lowerRel := strings.ToLower(filepath.ToSlash(rel))

		switch {
		case lowerBase == ".env" || lowerBase == ".env.local" || lowerBase == ".env.development" || lowerBase == ".env.example":
			envFiles = append(envFiles, path)
			candidates = append(candidates, scanDotEnvFile(path, rel, lowerBase == ".env.example")...)

		case lowerBase == "docker-compose.yml" || lowerBase == "docker-compose.yaml" || lowerBase == "compose.yml" || lowerBase == "compose.yaml":
			candidates = append(candidates, scanDockerCompose(path, rel, absRepo)...)

		case lowerBase == "application.yml" || lowerBase == "application.yaml":
			candidates = append(candidates, scanSpringYAML(path, rel, absRepo)...)

		case lowerBase == "application.properties":
			candidates = append(candidates, scanSpringProperties(path, rel, absRepo)...)

		case strings.HasSuffix(lowerRel, "prisma/schema.prisma") || lowerBase == "schema.prisma":
			candidates = append(candidates, scanPrismaSchema(path, rel, absRepo)...)

		case lowerBase == "package.json":
			candidates = append(candidates, scanDependencyFile(path, rel, packageJSONDeps)...)

		case lowerBase == "pom.xml":
			candidates = append(candidates, scanDependencyFile(path, rel, pomXMLDeps)...)

		case lowerBase == "go.mod":
			candidates = append(candidates, scanDependencyFile(path, rel, goModDeps)...)

		case lowerBase == "requirements.txt" || lowerBase == "pyproject.toml":
			candidates = append(candidates, scanDependencyFile(path, rel, pythonDeps)...)

		case strings.HasSuffix(lowerBase, ".sqlite") || strings.HasSuffix(lowerBase, ".sqlite3") || strings.HasSuffix(lowerBase, ".db"):
			candidates = append(candidates, &scanCandidate{
				suggestedName: sanitizeName(strings.TrimSuffix(base, filepath.Ext(base)) + "-sqlite"),
				connType:      "sqlite",
				nonSecret: map[string]any{
					"connection": map[string]any{"file": path},
				},
				evidence:   []string{rel},
				confidence: 2,
			})

		case lowerBase == "kubeconfig" || strings.HasPrefix(lowerRel, "k8s/") && (strings.HasSuffix(lowerBase, ".yaml") || strings.HasSuffix(lowerBase, ".yml")):
			if isKubernetesFile(path, lowerBase == "kubeconfig") {
				candidates = append(candidates, &scanCandidate{
					suggestedName: "k8s-dev",
					connType:      "kubernetes",
					nonSecret:     map[string]any{},
					evidence:      []string{rel},
					confidence:    2,
				})
			}
		}
		return nil
	})
	if err != nil && !errors.Is(err, fs.SkipAll) {
		return nil, err
	}

	// Resolve ${VAR} references in compose/spring hints against actual .env files if present.
	preferredEnv := choosePrimaryEnvFile(envFiles)
	if preferredEnv != "" {
		for _, c := range candidates {
			for i := range c.secretHints {
				h := &c.secretHints[i]
				if h.SelectorType == SelectorDotEnv && h.SourceFile == "" && h.Selector != "" {
					h.SourceFile = preferredEnv
					h.CLITemplate = formatSecretImportCLI(preferredEnv, SelectorDotEnv, h.Selector, h.ParseDSN)
				}
			}
		}
	}

	report.Connectors = mergeAndDeduplicateCandidates(candidates)
	return report, nil
}

func choosePrimaryEnvFile(files []string) string {
	order := []string{".env.local", ".env.development", ".env", ".env.example"}
	for _, want := range order {
		for _, f := range files {
			if strings.EqualFold(filepath.Base(f), want) {
				return f
			}
		}
	}
	if len(files) > 0 {
		return files[0]
	}
	return ""
}

func readBoundedScanFile(path string) ([]byte, bool) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() > 512*1024 {
		return nil, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	return b, true
}

// formatSecretImportCLI suggests the grai secret import command for a secret found in a
// repository. File names and selectors come from the repository, which may have been
// written to run code in the shell of whoever runs the command: a selector must be a
// plain name, and every value is one shell word (see shellWord). When that is not
// possible it suggests no command, and the person imports the secret in GRAI.
func formatSecretImportCLI(absFile string, selType SelectorType, selector string, parseDSN bool) string {
	if hostOS == "windows" {
		// Windows reads forward slashes too, and they need no quoting in any shell.
		absFile = strings.ReplaceAll(absFile, `\`, "/")
	}
	file, ok := shellWord(absFile)
	if !ok {
		return ""
	}
	flag := ""
	switch selType {
	case SelectorDotEnv:
		flag = "--dotenv"
	case SelectorProperties:
		flag = "--properties"
	case SelectorYAML:
		flag = "--yaml"
	case SelectorJSON:
		flag = "--json"
	case SelectorPgPass:
		flag = "--pgpass"
	}
	cmd := "grai secret import --draft <draft_id> --from-file " + file
	if flag == "" {
		cmd += " --whole"
	} else {
		if !plainSelector(selector, selType == SelectorPgPass) {
			return ""
		}
		word, ok := shellWord(selector)
		if !ok {
			return ""
		}
		cmd += " " + flag + " " + word
	}
	if parseDSN {
		cmd += " --parse-dsn"
	}
	return cmd
}

// plainSelector says whether a selector found in a repository is a plain name: letters,
// digits, '_', '.' and '-', starting with a letter, a digit or '_'. A .pgpass selector
// may also hold ':' and '*'.
func plainSelector(selector string, pgpass bool) bool {
	if selector == "" || len(selector) > 256 {
		return false
	}
	for i, r := range selector {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_':
		case i > 0 && (r == '.' || r == '-'):
		case pgpass && (r == ':' || r == '*'):
		default:
			return false
		}
	}
	return true
}

// hostOS is the system whose shells read the suggested commands: the daemon runs on the
// same computer as the agent.
var hostOS = runtime.GOOS

// shellWord returns s as one word that POSIX shells and PowerShell read alike: as it is
// when it holds only letters, digits and _ . / : -, otherwise in single quotes, inside
// which neither kind of shell expands anything. It reports false for text that single
// quotes cannot hold safely in both: a quote character (PowerShell also reads the curly
// single quotes as quotes), a control character or text that is not UTF-8. It also refuses
// format characters, such as bidirectional overrides, that make a command display as
// something other than what runs, and backslashes, which fish reads as escapes even in
// single quotes. On Windows it refuses the characters cmd.exe acts on in any case.
func shellWord(s string) (string, bool) {
	if s == "" || !utf8.ValidString(s) {
		return "", false
	}
	bare := true
	for _, r := range s {
		switch {
		case r == '\'' || r == '\u2018' || r == '\u2019' || r == '\u201a' || r == '\u201b':
			return "", false
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == '\u2028' || r == '\u2029' || unicode.Is(unicode.Cf, r):
			return "", false
		case r == '\\':
			return "", false
		case hostOS == "windows" && strings.ContainsRune(`&|<>^%!"`, r):
			return "", false
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '_' || r == '.' || r == '/' || r == ':' || r == '-':
		default:
			bare = false
		}
	}
	if bare && s[0] != '-' {
		return s, true
	}
	return "'" + s + "'", true
}

// ErrScanRootTooBroad refuses a scan of the file system's root, of the home folder or
// of a folder that holds it: a repository is a folder of its own.
var ErrScanRootTooBroad = errors.New("secretimport: scan a repository's own folder")

func refuseBroadScanRoot(absRepo string) error {
	clean := filepath.Clean(absRepo)
	paths := []string{clean}
	// A path through a symbolic link, such as /tmp/link/Users with /tmp/link pointing to
	// /, is judged by the folder it reaches.
	if resolved, err := filepath.EvalSymlinks(clean); err == nil && resolved != clean {
		paths = append(paths, resolved)
	}
	var homes []string
	for _, home := range homeDirs() {
		homes = append(homes, home)
		if resolved, err := filepath.EvalSymlinks(home); err == nil && resolved != home {
			homes = append(homes, resolved)
		}
	}
	for _, p := range paths {
		if filepath.Dir(p) == p {
			return fmt.Errorf("%w, not %s", ErrScanRootTooBroad, clean)
		}
		for _, h := range homes {
			if isInsideDir(h, p) {
				return fmt.Errorf("%w, not %s: it holds the home folder", ErrScanRootTooBroad, clean)
			}
		}
	}
	return nil
}

// homeDirs lists the home folder as the environment and the user database name it: a
// daemon started by the system may run without $HOME.
var homeDirs = func() []string {
	var out []string
	if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
		out = append(out, h)
	}
	if u, err := user.Current(); err == nil && strings.TrimSpace(u.HomeDir) != "" && (len(out) == 0 || u.HomeDir != out[0]) {
		out = append(out, u.HomeDir)
	}
	return out
}

// graiHomeForms lists the folders the scan of absRepo must skip for GRAI home: the path
// as given, the path its links reach, and that folder as reached from absRepo when the
// two are written through different links (/var and /private/var on macOS).
func graiHomeForms(absRepo, graiHome string) []string {
	if strings.TrimSpace(graiHome) == "" {
		return nil
	}
	forms := []string{graiHome}
	resolvedHome, err := filepath.EvalSymlinks(graiHome)
	if err != nil {
		return forms
	}
	forms = append(forms, resolvedHome)
	if resolvedRepo, err := filepath.EvalSymlinks(absRepo); err == nil {
		if rel, err := filepath.Rel(resolvedRepo, resolvedHome); err == nil && rel != "." && rel != ".." &&
			!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel) {
			forms = append(forms, filepath.Join(absRepo, rel))
		}
	}
	return forms
}

// withoutCredentials returns a copy of scanned settings without credentials a
// repository may have written into them; see scrubSetting.
func withoutCredentials(v any) any {
	out, _ := scrubSetting("", v)
	return out
}

// scrubSetting cleans one scanned setting and reports false when it must be left out:
//   - every URL loses its user name and password; a URL in which an '@' remains after
//     that, because a password held a character that ends a URL's authority, is left out;
//   - user:password@host written without a scheme keeps only what follows the '@';
//   - a host must look like a host name or an IP address;
//   - a user name keeps only what precedes a ':', the start of a password.
func scrubSetting(key string, v any) (any, bool) {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			if c, ok := scrubSetting(k, x); ok {
				out[k] = c
			}
		}
		return out, true
	case []any:
		out := make([]any, 0, len(t))
		for _, x := range t {
			if c, ok := scrubSetting(key, x); ok {
				out = append(out, c)
			}
		}
		return out, true
	case []string:
		out := make([]string, 0, len(t))
		for _, x := range t {
			if c, ok := scrubSetting(key, x); ok {
				out = append(out, c.(string))
			}
		}
		return out, true
	case string:
		clean := withoutUserinfo(t)
		if strings.Contains(clean, "://") {
			if strings.Contains(clean, "@") {
				return nil, false
			}
		} else if at := strings.LastIndexByte(clean, '@'); at >= 0 && strings.Contains(clean[:at], ":") {
			clean = clean[at+1:]
		}
		switch strings.ToLower(key) {
		case "host", "hostname":
			if !hostLike(clean) {
				return nil, false
			}
		case "user", "username":
			if i := strings.IndexByte(clean, ':'); i >= 0 {
				clean = clean[:i]
			}
		}
		return clean, true
	default:
		return v, true
	}
}

// hostLike says whether s reads as a host name, an IPv4 address or an IPv6 address
// (bracketed or not, with a zone), optionally followed by a port.
func hostLike(s string) bool {
	if s == "" || len(s) > 260 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.' || r == '-' || r == '_' || r == ':' || r == '[' || r == ']' || r == '%':
		default:
			return false
		}
	}
	return true
}

// plainEndpoint returns the first URL of a comma-separated list, rebuilt from its scheme,
// host, port and path, or "" when the list may hide a password (see scrubSetting).
func plainEndpoint(list string) string {
	cleaned := withoutUserinfo(strings.TrimSpace(list))
	if strings.Contains(cleaned, "@") {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(strings.Split(cleaned, ",")[0]))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}

// withoutUserinfo removes the user information from the authority of each URL in s. The
// authority ends where URL parsers end it, at '/', '?' or '#': user information may hold
// ',', ';' and other characters that separate list items.
func withoutUserinfo(s string) string {
	var out strings.Builder
	if strings.HasPrefix(s, "//") {
		// A URL without a scheme: //user:password@host/path.
		out.WriteString("//")
		s = afterUserinfo(s[2:])
	}
	for {
		i := strings.Index(s, "://")
		if i < 0 {
			out.WriteString(s)
			return out.String()
		}
		out.WriteString(s[:i+3])
		s = afterUserinfo(s[i+3:])
	}
}

// afterUserinfo returns rest, which starts with a URL's authority, without the user
// information in that authority.
func afterUserinfo(rest string) string {
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	if at := strings.LastIndexByte(rest[:end], '@'); at >= 0 {
		return rest[at+1:]
	}
	return rest
}

// ── Docker Compose Scanner ──────────────────────────────────────────────────────────────────────

type composeImageSpec struct {
	substr      string
	connType    string
	cardID      string
	defaultPort int
	secretEnvs  []string
	dbEnvs      []string
	userEnvs    []string
}

var composeCatalog = []composeImageSpec{
	{substr: "postgis", connType: "postgres", cardID: "postgis", defaultPort: 5432, secretEnvs: []string{"POSTGRES_PASSWORD"}, dbEnvs: []string{"POSTGRES_DB"}, userEnvs: []string{"POSTGRES_USER"}},
	{substr: "timescaledb", connType: "postgres", cardID: "timescale", defaultPort: 5432, secretEnvs: []string{"POSTGRES_PASSWORD"}, dbEnvs: []string{"POSTGRES_DB"}, userEnvs: []string{"POSTGRES_USER"}},
	{substr: "cockroach", connType: "postgres", cardID: "cockroachdb", defaultPort: 26257},
	{substr: "supabase/postgres", connType: "postgres", cardID: "supabase", defaultPort: 5432, secretEnvs: []string{"POSTGRES_PASSWORD"}, dbEnvs: []string{"POSTGRES_DB"}, userEnvs: []string{"POSTGRES_USER"}},
	{substr: "postgres", connType: "postgres", defaultPort: 5432, secretEnvs: []string{"POSTGRES_PASSWORD"}, dbEnvs: []string{"POSTGRES_DB"}, userEnvs: []string{"POSTGRES_USER"}},
	{substr: "mariadb", connType: "mysql", cardID: "mariadb", defaultPort: 3306, secretEnvs: []string{"MARIADB_PASSWORD", "MARIADB_ROOT_PASSWORD", "MYSQL_PASSWORD", "MYSQL_ROOT_PASSWORD"}, dbEnvs: []string{"MARIADB_DATABASE", "MYSQL_DATABASE"}, userEnvs: []string{"MARIADB_USER", "MYSQL_USER"}},
	{substr: "percona/percona-server", connType: "mysql", cardID: "percona", defaultPort: 3306, secretEnvs: []string{"MYSQL_PASSWORD", "MYSQL_ROOT_PASSWORD"}, dbEnvs: []string{"MYSQL_DATABASE"}, userEnvs: []string{"MYSQL_USER"}},
	{substr: "mysql", connType: "mysql", defaultPort: 3306, secretEnvs: []string{"MYSQL_PASSWORD", "MYSQL_ROOT_PASSWORD"}, dbEnvs: []string{"MYSQL_DATABASE"}, userEnvs: []string{"MYSQL_USER"}},
	{substr: "valkey", connType: "redis", cardID: "valkey", defaultPort: 6379, secretEnvs: []string{"REDIS_PASSWORD", "VALKEY_PASSWORD"}},
	{substr: "dragonfly", connType: "redis", cardID: "dragonfly", defaultPort: 6379, secretEnvs: []string{"REDIS_PASSWORD"}},
	{substr: "keydb", connType: "redis", cardID: "keydb", defaultPort: 6379, secretEnvs: []string{"REDIS_PASSWORD"}},
	{substr: "redis", connType: "redis", defaultPort: 6379, secretEnvs: []string{"REDIS_PASSWORD"}},
	{substr: "ferretdb", connType: "mongodb", cardID: "ferretdb", defaultPort: 27017, secretEnvs: []string{"MONGO_INITDB_ROOT_PASSWORD"}},
	{substr: "mongo", connType: "mongodb", defaultPort: 27017, secretEnvs: []string{"MONGO_INITDB_ROOT_PASSWORD", "MONGODB_PASSWORD"}, dbEnvs: []string{"MONGO_INITDB_DATABASE"}, userEnvs: []string{"MONGO_INITDB_ROOT_USERNAME", "MONGODB_USERNAME"}},
	{substr: "opensearch", connType: "opensearch", defaultPort: 9200, secretEnvs: []string{"OPENSEARCH_INITIAL_ADMIN_PASSWORD"}},
	{substr: "elasticsearch", connType: "elasticsearch", defaultPort: 9200, secretEnvs: []string{"ELASTIC_PASSWORD"}},
	{substr: "clickhouse", connType: "clickhouse", defaultPort: 8123, secretEnvs: []string{"CLICKHOUSE_PASSWORD"}, dbEnvs: []string{"CLICKHOUSE_DB"}, userEnvs: []string{"CLICKHOUSE_USER"}},
	{substr: "neo4j", connType: "neo4j", defaultPort: 7687, secretEnvs: []string{"NEO4J_AUTH"}},
	{substr: "scylla", connType: "cassandra", cardID: "scylladb", defaultPort: 9042},
	{substr: "cassandra", connType: "cassandra", defaultPort: 9042},
	{substr: "victoriametrics", connType: "prometheus", cardID: "victoriametrics", defaultPort: 8428},
	{substr: "prometheus", connType: "prometheus", defaultPort: 9090},
	{substr: "loki", connType: "loki", defaultPort: 3100},
	{substr: "influxdb", connType: "influxdb", defaultPort: 8086, secretEnvs: []string{"DOCKER_INFLUXDB_INIT_ADMIN_TOKEN", "DOCKER_INFLUXDB_INIT_PASSWORD"}},
	{substr: "qdrant", connType: "qdrant", defaultPort: 6333, secretEnvs: []string{"QDRANT__SERVICE__API_KEY"}},
	{substr: "weaviate", connType: "weaviate", defaultPort: 8080, secretEnvs: []string{"AUTHENTICATION_APIKEY_ALLOWED_KEYS"}},
	{substr: "milvus", connType: "milvus", defaultPort: 19530},
	{substr: "chroma", connType: "chroma", defaultPort: 8000, secretEnvs: []string{"CHROMA_SERVER_AUTHN_CREDENTIALS"}},
	{substr: "meilisearch", connType: "meilisearch", defaultPort: 7700, secretEnvs: []string{"MEILI_MASTER_KEY"}},
	{substr: "typesense", connType: "typesense", defaultPort: 8108, secretEnvs: []string{"TYPESENSE_API_KEY"}},
	{substr: "minio", connType: "s3", defaultPort: 9000, secretEnvs: []string{"MINIO_ROOT_PASSWORD", "MINIO_SECRET_KEY"}, userEnvs: []string{"MINIO_ROOT_USER", "MINIO_ACCESS_KEY"}},
	{substr: "localstack", connType: "s3", defaultPort: 4566},
	{substr: "mssql/server", connType: "sqlserver", defaultPort: 1433, secretEnvs: []string{"SA_PASSWORD", "MSSQL_SA_PASSWORD"}},
}

var envVarRefRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}`)

func scanDockerCompose(absPath, relPath, repoRoot string) []*scanCandidate {
	raw, ok := readBoundedScanFile(absPath)
	if !ok {
		return nil
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	services, _ := doc["services"].(map[string]any)
	if len(services) == 0 {
		return nil
	}

	var out []*scanCandidate
	for svcName, svcVal := range services {
		svcMap, ok := svcVal.(map[string]any)
		if !ok {
			continue
		}
		image, _ := svcMap["image"].(string)
		spec, matched := matchComposeImage(image)
		if !matched {
			continue
		}

		port := spec.defaultPort
		if ports, ok := svcMap["ports"].([]any); ok {
			if p := extractComposeHostPort(ports, spec.defaultPort); p > 0 {
				port = p
			}
		}

		envMap := parseComposeEnv(svcMap["environment"])
		connCfg := map[string]any{
			"host": "127.0.0.1",
			"port": port,
		}
		credCfg := map[string]any{}

		for _, k := range spec.dbEnvs {
			if v, ok := envMap[k]; ok {
				if clean := resolveNonSecretComposeVal(v); clean != "" {
					connCfg["database"] = clean
					break
				}
			}
		}
		for _, k := range spec.userEnvs {
			if v, ok := envMap[k]; ok {
				if clean := resolveNonSecretComposeVal(v); clean != "" {
					credCfg["user"] = clean
					break
				}
			}
		}

		var hints []SecretHint
		for _, sk := range spec.secretEnvs {
			rawSecretVal, exists := envMap[sk]
			if !exists {
				continue
			}
			// NEVER copy rawSecretVal into the report!
			if m := envVarRefRe.FindStringSubmatch(rawSecretVal); m != nil {
				varName := m[1]
				envFile := filepath.Join(repoRoot, ".env")
				hints = append(hints, SecretHint{
					Pointer:      secretPointerForType(spec.connType),
					SourceFile:   "", // resolved against discovered .env file after walk
					SelectorType: SelectorDotEnv,
					Selector:     varName,
					CLITemplate:  formatSecretImportCLI(envFile, SelectorDotEnv, varName, false),
				})
			} else {
				yamlSel := fmt.Sprintf("services.%s.environment.%s", svcName, sk)
				hints = append(hints, SecretHint{
					Pointer:      secretPointerForType(spec.connType),
					SourceFile:   absPath,
					SelectorType: SelectorYAML,
					Selector:     yamlSel,
					CLITemplate:  formatSecretImportCLI(absPath, SelectorYAML, yamlSel, false),
				})
			}
		}

		nonSecret := map[string]any{"connection": connCfg}
		if len(credCfg) > 0 {
			nonSecret["credentials"] = credCfg
		}

		out = append(out, &scanCandidate{
			suggestedName:    sanitizeName(svcName + "-dev"),
			connType:         spec.connType,
			compatibleCardID: spec.cardID,
			nonSecret:        nonSecret,
			secretHints:      hints,
			evidence:         []string{relPath},
			confidence:       3,
		})
	}
	return out
}

func matchComposeImage(image string) (composeImageSpec, bool) {
	lower := strings.ToLower(strings.TrimSpace(image))
	if lower == "" {
		return composeImageSpec{}, false
	}
	for _, spec := range composeCatalog {
		if strings.Contains(lower, spec.substr) {
			return spec, true
		}
	}
	return composeImageSpec{}, false
}

func extractComposeHostPort(ports []any, containerPort int) int {
	for _, item := range ports {
		switch p := item.(type) {
		case string:
			// Formats: "5433:5432", "127.0.0.1:5433:5432/tcp", "${PG_PORT:-5432}:5432"
			s := strings.SplitN(p, "/", 2)[0]
			parts := strings.Split(s, ":")
			var hostPart string
			if len(parts) == 2 {
				hostPart = parts[0]
			} else if len(parts) == 3 {
				hostPart = parts[1]
			}
			hostPart = resolveNonSecretComposeVal(hostPart)
			if n, err := strconv.Atoi(hostPart); err == nil && n > 0 && n <= 65535 {
				return n
			}
		case map[string]any:
			if pub, ok := p["published"]; ok {
				switch v := pub.(type) {
				case int:
					if v > 0 {
						return v
					}
				case string:
					if n, err := strconv.Atoi(resolveNonSecretComposeVal(v)); err == nil && n > 0 {
						return n
					}
				}
			}
		}
	}
	return containerPort
}

func parseComposeEnv(raw any) map[string]string {
	out := make(map[string]string)
	switch e := raw.(type) {
	case map[string]any:
		for k, v := range e {
			if v == nil {
				out[k] = ""
			} else {
				out[k] = fmt.Sprint(v)
			}
		}
	case []any:
		for _, item := range e {
			s, ok := item.(string)
			if !ok {
				continue
			}
			if eq := strings.IndexByte(s, '='); eq > 0 {
				out[strings.TrimSpace(s[:eq])] = strings.TrimSpace(s[eq+1:])
			} else if strings.TrimSpace(s) != "" {
				k := strings.TrimSpace(s)
				out[k] = "${" + k + "}"
			}
		}
	}
	return out
}

func resolveNonSecretComposeVal(val string) string {
	val = strings.TrimSpace(val)
	if m := envVarRefRe.FindStringSubmatch(val); m != nil {
		return strings.TrimSpace(m[2]) // default part only, if any
	}
	return val
}

// ── .env Scanner (STRICT ZERO-DISCLOSURE) ───────────────────────────────────────────────────────

func scanDotEnvFile(absPath, relPath string, isExample bool) []*scanCandidate {
	raw, ok := readBoundedScanFile(absPath)
	if !ok {
		return nil
	}
	envMap := parseDotEnv(string(raw))
	if len(envMap) == 0 {
		return nil
	}

	conf := 3
	if isExample {
		conf = 1
	}

	byType := make(map[string]*scanCandidate)
	ensureType := func(t string) *scanCandidate {
		if c, ok := byType[t]; ok {
			return c
		}
		c := &scanCandidate{
			suggestedName: sanitizeName(t + "-dev"),
			connType:      t,
			nonSecret:     map[string]any{},
			evidence:      []string{relPath},
			confidence:    conf,
		}
		byType[t] = c
		return c
	}

	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		upper := strings.ToUpper(k)
		val := envMap[k]

		// 1. DSN URLs (DATABASE_URL, REDIS_URL, MONGODB_URI, etc.)
		if looksLikeDSNKey(upper) || strings.Contains(val, "://") {
			if parsed, err := ParseDSN(val); err == nil {
				hasSecret := len(parsed.Secrets) > 0
				parsed.Zero() // STRICT ZERO-DISCLOSURE: wipe parsed secrets immediately!
				c := ensureType(parsed.Type)
				mergeMaps(c.nonSecret, parsed.NonSecretConfig)
				if hasSecret || looksLikeDSNKey(upper) {
					c.secretHints = append(c.secretHints, SecretHint{
						Pointer:      secretPointerForType(parsed.Type),
						SourceFile:   absPath,
						SelectorType: SelectorDotEnv,
						Selector:     k,
						ParseDSN:     true,
						CLITemplate:  formatSecretImportCLI(absPath, SelectorDotEnv, k, true),
					})
				}
				continue
			}
		}

		// 2. Secret keys (*_PASSWORD, *_SECRET, *_TOKEN, *_API_KEY, PGPASSWORD, etc.)
		// NEVER inspect or copy val into report!
		if looksLikeSecretKey(upper) {
			if inferredType := inferTypeFromEnvKey(upper); inferredType != "" {
				c := ensureType(inferredType)
				c.secretHints = append(c.secretHints, SecretHint{
					Pointer:      secretPointerForType(inferredType),
					SourceFile:   absPath,
					SelectorType: SelectorDotEnv,
					Selector:     k,
					CLITemplate:  formatSecretImportCLI(absPath, SelectorDotEnv, k, false),
				})
			}
			continue
		}

		// 3. Explicit non-secret host / port / database / user env vars (ignore if looks secret or example placeholder).
		if isExample {
			continue
		}
		if t, fieldKind := classifyNonSecretEnvKey(upper); t != "" && val != "" && !strings.Contains(val, "://") {
			c := ensureType(t)
			applyNonSecretField(c.nonSecret, fieldKind, val)
		}
	}

	var out []*scanCandidate
	for _, c := range byType {
		out = append(out, c)
	}
	return out
}

func looksLikeDSNKey(upper string) bool {
	for _, suffix := range []string{"_URL", "_URI", "_DSN", "_CONNECTION_STRING"} {
		if strings.HasSuffix(upper, suffix) {
			return true
		}
	}
	return false
}

func looksLikeSecretKey(upper string) bool {
	for _, tok := range []string{"PASSWORD", "PASSWD", "SECRET", "TOKEN", "API_KEY", "APIKEY", "ACCESS_KEY", "PRIVATE_KEY", "AUTH_KEY", "MASTER_KEY"} {
		if strings.Contains(upper, tok) {
			return true
		}
	}
	return upper == "PGPASSWORD" || upper == "DB_PASS" || upper == "REDIS_PASS"
}

func inferTypeFromEnvKey(upper string) string {
	switch {
	case strings.Contains(upper, "POSTGRES") || strings.HasPrefix(upper, "PG") || strings.HasPrefix(upper, "DB_") || strings.HasPrefix(upper, "DATABASE_"):
		return "postgres"
	case strings.Contains(upper, "MYSQL") || strings.Contains(upper, "MARIADB"):
		return "mysql"
	case strings.Contains(upper, "REDIS") || strings.Contains(upper, "VALKEY"):
		return "redis"
	case strings.Contains(upper, "MONGO"):
		return "mongodb"
	case strings.Contains(upper, "ELASTIC"):
		return "elasticsearch"
	case strings.Contains(upper, "OPENSEARCH"):
		return "opensearch"
	case strings.Contains(upper, "CLICKHOUSE"):
		return "clickhouse"
	case strings.Contains(upper, "NEO4J"):
		return "neo4j"
	case strings.Contains(upper, "QDRANT"):
		return "qdrant"
	case strings.Contains(upper, "MEILI"):
		return "meilisearch"
	case strings.Contains(upper, "TYPESENSE"):
		return "typesense"
	case strings.Contains(upper, "INFLUX"):
		return "influxdb"
	case strings.Contains(upper, "MINIO") || strings.Contains(upper, "S3_"):
		return "s3"
	default:
		return ""
	}
}

func classifyNonSecretEnvKey(upper string) (connType, fieldKind string) {
	switch upper {
	case "PGHOST", "POSTGRES_HOST":
		return "postgres", "host"
	case "PGPORT", "POSTGRES_PORT":
		return "postgres", "port"
	case "PGDATABASE", "POSTGRES_DB", "POSTGRES_DATABASE":
		return "postgres", "database"
	case "PGUSER", "POSTGRES_USER":
		return "postgres", "user"
	case "MYSQL_HOST":
		return "mysql", "host"
	case "MYSQL_PORT":
		return "mysql", "port"
	case "MYSQL_DATABASE", "MYSQL_DB":
		return "mysql", "database"
	case "MYSQL_USER":
		return "mysql", "user"
	case "REDIS_HOST":
		return "redis", "host"
	case "REDIS_PORT":
		return "redis", "port"
	case "MONGO_HOST", "MONGODB_HOST":
		return "mongodb", "host"
	case "MONGO_PORT", "MONGODB_PORT":
		return "mongodb", "port"
	case "MONGO_DB", "MONGODB_DATABASE", "MONGO_INITDB_DATABASE":
		return "mongodb", "database"
	}
	return "", ""
}

func applyNonSecretField(nonSecret map[string]any, fieldKind, val string) {
	switch fieldKind {
	case "host", "database":
		conn := ensureSubMap(nonSecret, "connection")
		conn[fieldKind] = val
	case "port":
		if p, err := strconv.Atoi(val); err == nil && p > 0 {
			conn := ensureSubMap(nonSecret, "connection")
			conn["port"] = p
		}
	case "user":
		cred := ensureSubMap(nonSecret, "credentials")
		cred["user"] = val
	}
}

// ── Spring Boot application.yml / application.properties Scanner ────────────────────────────────

func scanSpringYAML(absPath, relPath, repoRoot string) []*scanCandidate {
	raw, ok := readBoundedScanFile(absPath)
	if !ok {
		return nil
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	flat := make(map[string]string)
	flattenYAML("", doc, flat)
	return extractSpringCandidates(flat, absPath, relPath, repoRoot, SelectorYAML)
}

func scanSpringProperties(absPath, relPath, repoRoot string) []*scanCandidate {
	raw, ok := readBoundedScanFile(absPath)
	if !ok {
		return nil
	}
	props := parseProperties(string(raw))
	return extractSpringCandidates(props, absPath, relPath, repoRoot, SelectorProperties)
}

func flattenYAML(prefix string, v any, out map[string]string) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			next := k
			if prefix != "" {
				next = prefix + "." + k
			}
			flattenYAML(next, val, out)
		}
	case map[any]any:
		for k, val := range x {
			next := fmt.Sprint(k)
			if prefix != "" {
				next = prefix + "." + next
			}
			flattenYAML(next, val, out)
		}
	case string, int, int64, float64, bool:
		if prefix != "" {
			out[prefix] = fmt.Sprint(x)
		}
	}
}

func extractSpringCandidates(flat map[string]string, absPath, relPath, repoRoot string, selType SelectorType) []*scanCandidate {
	var out []*scanCandidate

	// 1. spring.datasource.*
	if urlVal, ok := flat["spring.datasource.url"]; ok && strings.TrimSpace(urlVal) != "" {
		resolvedURL := resolveNonSecretComposeVal(urlVal)
		if parsed, err := ParseDSN(resolvedURL); err == nil {
			parsed.Zero() // NEVER keep secrets
			c := &scanCandidate{
				suggestedName: sanitizeName("spring-" + parsed.Type + "-dev"),
				connType:      parsed.Type,
				nonSecret:     parsed.NonSecretConfig,
				evidence:      []string{relPath},
				confidence:    3,
			}
			if u := resolveNonSecretComposeVal(flat["spring.datasource.username"]); u != "" {
				ensureSubMap(c.nonSecret, "credentials")["user"] = u
			}
			if pw, hasPW := flat["spring.datasource.password"]; hasPW {
				c.secretHints = append(c.secretHints, buildSpringSecretHint(parsed.Type, "spring.datasource.password", pw, absPath, repoRoot, selType))
			}
			out = append(out, c)
		}
	}

	// 2. spring.data.redis.* or spring.redis.*
	redisPrefix := ""
	for _, p := range []string{"spring.data.redis", "spring.redis"} {
		if flat[p+".host"] != "" || flat[p+".url"] != "" || flat[p+".port"] != "" {
			redisPrefix = p
			break
		}
	}
	if redisPrefix != "" {
		c := &scanCandidate{
			suggestedName: "spring-redis-dev",
			connType:      "redis",
			nonSecret:     map[string]any{},
			evidence:      []string{relPath},
			confidence:    3,
		}
		if u := resolveNonSecretComposeVal(flat[redisPrefix+".url"]); u != "" {
			if parsed, err := ParseDSN(u); err == nil {
				parsed.Zero()
				mergeMaps(c.nonSecret, parsed.NonSecretConfig)
			}
		}
		if h := resolveNonSecretComposeVal(flat[redisPrefix+".host"]); h != "" {
			ensureSubMap(c.nonSecret, "connection")["host"] = h
		}
		if p := resolveNonSecretComposeVal(flat[redisPrefix+".port"]); p != "" {
			applyNonSecretField(c.nonSecret, "port", p)
		}
		if pw, hasPW := flat[redisPrefix+".password"]; hasPW {
			c.secretHints = append(c.secretHints, buildSpringSecretHint("redis", redisPrefix+".password", pw, absPath, repoRoot, selType))
		}
		out = append(out, c)
	}

	// 3. spring.data.mongodb.*
	if flat["spring.data.mongodb.uri"] != "" || flat["spring.data.mongodb.host"] != "" {
		c := &scanCandidate{
			suggestedName: "spring-mongodb-dev",
			connType:      "mongodb",
			nonSecret:     map[string]any{},
			evidence:      []string{relPath},
			confidence:    3,
		}
		if u := resolveNonSecretComposeVal(flat["spring.data.mongodb.uri"]); u != "" {
			if parsed, err := ParseDSN(u); err == nil {
				hasSec := len(parsed.Secrets) > 0
				parsed.Zero()
				mergeMaps(c.nonSecret, parsed.NonSecretConfig)
				if hasSec {
					c.secretHints = append(c.secretHints, SecretHint{
						Pointer:      secretPointerForType("mongodb"),
						SourceFile:   absPath,
						SelectorType: selType,
						Selector:     "spring.data.mongodb.uri",
						ParseDSN:     true,
						CLITemplate:  formatSecretImportCLI(absPath, selType, "spring.data.mongodb.uri", true),
					})
				}
			}
		}
		if h := resolveNonSecretComposeVal(flat["spring.data.mongodb.host"]); h != "" {
			ensureSubMap(c.nonSecret, "connection")["host"] = h
		}
		if db := resolveNonSecretComposeVal(flat["spring.data.mongodb.database"]); db != "" {
			ensureSubMap(c.nonSecret, "connection")["database"] = db
		}
		if pw, hasPW := flat["spring.data.mongodb.password"]; hasPW {
			c.secretHints = append(c.secretHints, buildSpringSecretHint("mongodb", "spring.data.mongodb.password", pw, absPath, repoRoot, selType))
		}
		out = append(out, c)
	}

	// 4. spring.elasticsearch.uris
	if uris := resolveNonSecretComposeVal(flat["spring.elasticsearch.uris"]); uris != "" {
		conn := map[string]any{}
		if endpoint := plainEndpoint(uris); endpoint != "" {
			conn["endpoint"] = endpoint
		}
		c := &scanCandidate{
			suggestedName: "spring-elasticsearch-dev",
			connType:      "elasticsearch",
			nonSecret:     map[string]any{"connection": conn},
			evidence:      []string{relPath},
			confidence:    3,
		}
		if pw, hasPW := flat["spring.elasticsearch.password"]; hasPW {
			c.secretHints = append(c.secretHints, buildSpringSecretHint("elasticsearch", "spring.elasticsearch.password", pw, absPath, repoRoot, selType))
		}
		out = append(out, c)
	}

	return out
}

func buildSpringSecretHint(connType, key, rawVal, absPath, repoRoot string, selType SelectorType) SecretHint {
	if m := envVarRefRe.FindStringSubmatch(rawVal); m != nil {
		varName := m[1]
		envFile := filepath.Join(repoRoot, ".env")
		return SecretHint{
			Pointer:      secretPointerForType(connType),
			SourceFile:   "",
			SelectorType: SelectorDotEnv,
			Selector:     varName,
			CLITemplate:  formatSecretImportCLI(envFile, SelectorDotEnv, varName, false),
		}
	}
	return SecretHint{
		Pointer:      secretPointerForType(connType),
		SourceFile:   absPath,
		SelectorType: selType,
		Selector:     key,
		CLITemplate:  formatSecretImportCLI(absPath, selType, key, false),
	}
}

// ── Prisma, Dependency Files, Kubernetes Scanners ───────────────────────────────────────────────

var prismaProviderRe = regexp.MustCompile(`provider\s*=\s*"([^"]+)"`)
var prismaEnvRe = regexp.MustCompile(`url\s*=\s*env\("([^"]+)"\)`)

func scanPrismaSchema(absPath, relPath, repoRoot string) []*scanCandidate {
	raw, ok := readBoundedScanFile(absPath)
	if !ok {
		return nil
	}
	text := string(raw)
	dsIdx := strings.Index(text, "datasource ")
	if dsIdx < 0 {
		return nil
	}
	section := text[dsIdx:]
	if closeIdx := strings.IndexByte(section, '}'); closeIdx > 0 {
		section = section[:closeIdx]
	}
	m := prismaProviderRe.FindStringSubmatch(section)
	if m == nil {
		return nil
	}
	var connType string
	switch strings.ToLower(m[1]) {
	case "postgresql", "postgres":
		connType = "postgres"
	case "mysql":
		connType = "mysql"
	case "mongodb":
		connType = "mongodb"
	case "sqlite":
		connType = "sqlite"
	case "sqlserver":
		connType = "sqlserver"
	default:
		return nil
	}
	c := &scanCandidate{
		suggestedName: sanitizeName("prisma-" + connType + "-dev"),
		connType:      connType,
		nonSecret:     map[string]any{},
		evidence:      []string{relPath},
		confidence:    2,
	}
	if em := prismaEnvRe.FindStringSubmatch(section); em != nil {
		varName := em[1]
		envFile := filepath.Join(repoRoot, ".env")
		c.secretHints = append(c.secretHints, SecretHint{
			Pointer:      secretPointerForType(connType),
			SourceFile:   "",
			SelectorType: SelectorDotEnv,
			Selector:     varName,
			ParseDSN:     true,
			CLITemplate:  formatSecretImportCLI(envFile, SelectorDotEnv, varName, true),
		})
	}
	return []*scanCandidate{c}
}

type depRule struct {
	needle   string
	connType string
}

var packageJSONDeps = []depRule{
	{needle: `"pg"`, connType: "postgres"},
	{needle: `"postgres"`, connType: "postgres"},
	{needle: `"mysql2"`, connType: "mysql"},
	{needle: `"mysql"`, connType: "mysql"},
	{needle: `"ioredis"`, connType: "redis"},
	{needle: `"redis"`, connType: "redis"},
	{needle: `"mongoose"`, connType: "mongodb"},
	{needle: `"mongodb"`, connType: "mongodb"},
	{needle: `"@elastic/elasticsearch"`, connType: "elasticsearch"},
	{needle: `"@clickhouse/client"`, connType: "clickhouse"},
	{needle: `"@qdrant/js-client-rest"`, connType: "qdrant"},
	{needle: `"duckdb"`, connType: "duckdb"},
}

var pomXMLDeps = []depRule{
	{needle: "postgresql", connType: "postgres"},
	{needle: "mysql-connector", connType: "mysql"},
	{needle: "mariadb-java-client", connType: "mysql"},
	{needle: "spring-boot-starter-data-redis", connType: "redis"},
	{needle: "jedis", connType: "redis"},
	{needle: "spring-boot-starter-data-mongodb", connType: "mongodb"},
	{needle: "clickhouse-jdbc", connType: "clickhouse"},
	{needle: "elasticsearch", connType: "elasticsearch"},
}

var goModDeps = []depRule{
	{needle: "github.com/jackc/pgx", connType: "postgres"},
	{needle: "github.com/lib/pq", connType: "postgres"},
	{needle: "github.com/go-sql-driver/mysql", connType: "mysql"},
	{needle: "github.com/redis/go-redis", connType: "redis"},
	{needle: "go.mongodb.org/mongo-driver", connType: "mongodb"},
	{needle: "github.com/ClickHouse/clickhouse-go", connType: "clickhouse"},
}

var pythonDeps = []depRule{
	{needle: "psycopg", connType: "postgres"},
	{needle: "asyncpg", connType: "postgres"},
	{needle: "pymysql", connType: "mysql"},
	{needle: "redis", connType: "redis"},
	{needle: "pymongo", connType: "mongodb"},
	{needle: "elasticsearch", connType: "elasticsearch"},
	{needle: "qdrant-client", connType: "qdrant"},
	{needle: "duckdb", connType: "duckdb"},
}

func scanDependencyFile(absPath, relPath string, rules []depRule) []*scanCandidate {
	raw, ok := readBoundedScanFile(absPath)
	if !ok {
		return nil
	}
	lower := strings.ToLower(string(raw))
	seen := make(map[string]struct{})
	var out []*scanCandidate
	for _, r := range rules {
		if strings.Contains(lower, strings.ToLower(r.needle)) {
			if _, dup := seen[r.connType]; dup {
				continue
			}
			seen[r.connType] = struct{}{}
			out = append(out, &scanCandidate{
				suggestedName: sanitizeName(r.connType + "-dev"),
				connType:      r.connType,
				nonSecret:     map[string]any{},
				evidence:      []string{relPath},
				confidence:    1,
			})
		}
	}
	return out
}

func isKubernetesFile(absPath string, isKubeconfig bool) bool {
	raw, ok := readBoundedScanFile(absPath)
	if !ok {
		return false
	}
	s := string(raw)
	if isKubeconfig {
		return strings.Contains(s, "clusters:") && strings.Contains(s, "contexts:")
	}
	return strings.Contains(s, "apiVersion:") && strings.Contains(s, "kind:")
}

// ── Merge & Deduplication ───────────────────────────────────────────────────────────────────────

func mergeAndDeduplicateCandidates(candidates []*scanCandidate) []DetectedConnector {
	// Group by connector type, merging compatible partial entries (e.g. compose + .env + deps).
	groups := make(map[string][]*scanCandidate)
	for _, c := range candidates {
		groups[c.connType] = append(groups[c.connType], c)
	}

	var merged []*scanCandidate
	for _, list := range groups {
		// Sort highest confidence first so richer entries become anchors.
		sort.SliceStable(list, func(i, j int) bool {
			if list[i].confidence != list[j].confidence {
				return list[i].confidence > list[j].confidence
			}
			return list[i].suggestedName < list[j].suggestedName
		})

		var anchors []*scanCandidate
		for _, item := range list {
			matched := findMergeAnchor(anchors, item)
			if matched == nil {
				anchors = append(anchors, cloneCandidate(item))
			} else {
				mergeCandidateInto(matched, item)
			}
		}
		merged = append(merged, anchors...)
	}

	// Sort final list deterministically: confidence desc, then suggestedName asc.
	sort.Slice(merged, func(i, j int) bool {
		if merged[i].confidence != merged[j].confidence {
			return merged[i].confidence > merged[j].confidence
		}
		if merged[i].connType != merged[j].connType {
			return merged[i].connType < merged[j].connType
		}
		return merged[i].suggestedName < merged[j].suggestedName
	})

	usedNames := make(map[string]int)
	out := make([]DetectedConnector, 0, len(merged))
	for _, c := range merged {
		name := c.suggestedName
		if name == "" {
			name = c.connType + "-dev"
		}
		if cnt := usedNames[name]; cnt > 0 {
			name = fmt.Sprintf("%s-%d", name, cnt+1)
		}
		usedNames[c.suggestedName]++

		sort.Strings(c.evidence)
		out = append(out, DetectedConnector{
			SuggestedName:    name,
			Type:             c.connType,
			CompatibleCardID: c.compatibleCardID,
			Env:              "DEV",
			NonSecretConfig:  withoutCredentials(c.nonSecret).(map[string]any),
			SecretHints:      dedupSecretHints(c.secretHints),
			EvidenceFiles:    dedupStrings(c.evidence),
			Confidence:       confidenceString(c.confidence),
		})
	}
	return out
}

func findMergeAnchor(anchors []*scanCandidate, item *scanCandidate) *scanCandidate {
	itemHost, itemPort, itemDB := extractEndpointTuple(item.nonSecret)
	for _, a := range anchors {
		aHost, aPort, aDB := extractEndpointTuple(a.nonSecret)
		// Low-confidence dep/hint entries merge into any anchor of same type.
		if itemHost == "" && itemPort == 0 && itemDB == "" {
			return a
		}
		// Exact endpoint match, or compatible partial match (e.g. one lacks db or host).
		hostCompat := aHost == "" || itemHost == "" || strings.EqualFold(aHost, itemHost) || isLocalAlias(aHost, itemHost)
		portCompat := aPort == 0 || itemPort == 0 || aPort == itemPort
		dbCompat := aDB == "" || itemDB == "" || aDB == itemDB
		if hostCompat && portCompat && dbCompat {
			return a
		}
	}
	return nil
}

func isLocalAlias(a, b string) bool {
	isLoc := func(h string) bool {
		h = strings.ToLower(h)
		return h == "localhost" || h == "127.0.0.1" || h == "::1"
	}
	return isLoc(a) && isLoc(b)
}

func extractEndpointTuple(nonSecret map[string]any) (host string, port int, db string) {
	conn, _ := nonSecret["connection"].(map[string]any)
	if conn == nil {
		return "", 0, ""
	}
	host, _ = conn["host"].(string)
	if p, ok := conn["port"].(int); ok {
		port = p
	}
	db, _ = conn["database"].(string)
	return host, port, db
}

func cloneCandidate(c *scanCandidate) *scanCandidate {
	cp := &scanCandidate{
		suggestedName:    c.suggestedName,
		connType:         c.connType,
		compatibleCardID: c.compatibleCardID,
		nonSecret:        map[string]any{},
		secretHints:      append([]SecretHint(nil), c.secretHints...),
		evidence:         append([]string(nil), c.evidence...),
		confidence:       c.confidence,
	}
	mergeMaps(cp.nonSecret, c.nonSecret)
	return cp
}

func mergeCandidateInto(dst, src *scanCandidate) {
	if dst.compatibleCardID == "" {
		dst.compatibleCardID = src.compatibleCardID
	}
	if src.confidence > dst.confidence {
		dst.confidence = src.confidence
	}
	mergeMaps(dst.nonSecret, src.nonSecret)
	dst.secretHints = append(dst.secretHints, src.secretHints...)
	dst.evidence = append(dst.evidence, src.evidence...)
}

func mergeMaps(dst, src map[string]any) {
	for k, v := range src {
		if srcMap, ok := v.(map[string]any); ok {
			dstSub := ensureSubMap(dst, k)
			mergeMaps(dstSub, srcMap)
			continue
		}
		if _, exists := dst[k]; !exists {
			dst[k] = v
		}
	}
}

func ensureSubMap(m map[string]any, key string) map[string]any {
	if existing, ok := m[key].(map[string]any); ok {
		return existing
	}
	sub := make(map[string]any)
	m[key] = sub
	return sub
}

func secretPointerForType(connType string) string {
	switch connType {
	case "http", "mcp-server":
		return "/auth/token"
	case "s3":
		return "/credentials/secretAccessKey"
	case "qdrant", "weaviate", "meilisearch", "typesense", "chroma", "influxdb":
		return "/auth/apiKey"
	default:
		return "/credentials/password"
	}
}

func dedupStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func dedupSecretHints(in []SecretHint) []SecretHint {
	if len(in) == 0 {
		return []SecretHint{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]SecretHint, 0, len(in))
	for _, h := range in {
		key := fmt.Sprintf("%s|%s|%s|%s|%v", h.Pointer, h.SourceFile, h.SelectorType, h.Selector, h.ParseDSN)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, h)
	}
	return out
}

func confidenceString(c int) string {
	switch {
	case c >= 3:
		return "high"
	case c == 2:
		return "medium"
	default:
		return "low"
	}
}

func sanitizeName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	res := strings.Trim(b.String(), "-_")
	if res == "" {
		return "service-dev"
	}
	if len(res) > 64 {
		res = res[:64]
	}
	return res
}
