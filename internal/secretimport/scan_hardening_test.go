package secretimport

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// V-01: a suggested command is one the shell reads as GRAI meant it, whatever names
// the repository holds; when it cannot be, GRAI suggests none.
func TestFormatSecretImportCLIQuotesRepositoryText(t *testing.T) {
	saved := hostOS
	defer func() { hostOS = saved }()
	hostOS = "linux"
	const prefix = "grai secret import --draft <draft_id> --from-file "
	for _, c := range []struct {
		file     string
		selType  SelectorType
		selector string
		parseDSN bool
		want     string
	}{
		{"/repo/.env", SelectorDotEnv, "DB_PASSWORD", false, prefix + "/repo/.env --dotenv DB_PASSWORD"},
		{"/repo/my app/.env", SelectorDotEnv, "DATABASE_URL", true, prefix + "'/repo/my app/.env' --dotenv DATABASE_URL --parse-dsn"},
		{"/repo/svc;id/docker-compose.yml", SelectorYAML, "services.db.environment.MYSQL_ROOT_PASSWORD", false, prefix + "'/repo/svc;id/docker-compose.yml' --yaml services.db.environment.MYSQL_ROOT_PASSWORD"},
		{"/repo/$(id)/.env", SelectorDotEnv, "DB_PASSWORD", false, prefix + "'/repo/$(id)/.env' --dotenv DB_PASSWORD"},
		{`C:\Users\me\repo\.env`, SelectorDotEnv, "DB_PASSWORD", false, ""},
		{"/repo/ends-with\\", SelectorWhole, "", false, ""},
		{"/home/u/.ssh/id_ed25519", SelectorWhole, "", false, prefix + "/home/u/.ssh/id_ed25519 --whole"},
		{"/home/u/.pgpass", SelectorPgPass, "db.internal:5432:*:app", false, prefix + "/home/u/.pgpass --pgpass 'db.internal:5432:*:app'"},
		{"/repo/docker-compose.yml", SelectorYAML, "services.db$(id).environment.MYSQL_ROOT_PASSWORD", false, ""},
		{"/repo/.env", SelectorDotEnv, "DB_PASSWORD$(id>&2)", false, ""},
		{"/repo/.env", SelectorDotEnv, "DATABASE_URL`id`", false, ""},
		{"/repo/.env", SelectorDotEnv, "-rf", false, ""},
		{"/repo/.env", SelectorDotEnv, "", false, ""},
		{"/repo/it's/.env", SelectorDotEnv, "DB_PASSWORD", false, ""},
		{"/repo/it\u2019s/.env", SelectorDotEnv, "DB_PASSWORD", false, ""},
		{"/repo/a\nb/.env", SelectorDotEnv, "DB_PASSWORD", false, ""},
		{"/repo/a\u2028b/.env", SelectorDotEnv, "DB_PASSWORD", false, ""},
		{"/repo/a\u202eb/.env", SelectorDotEnv, "DB_PASSWORD", false, ""},
		{"/repo/a\u200bb/.env", SelectorDotEnv, "DB_PASSWORD", false, ""},
		{"/repo/caf\u00e9/.env", SelectorDotEnv, "DB_PASSWORD", false, prefix + "'/repo/caf\u00e9/.env' --dotenv DB_PASSWORD"},
	} {
		if got := formatSecretImportCLI(c.file, c.selType, c.selector, c.parseDSN); got != c.want {
			t.Errorf("%q %q: got %q, want %q", c.file, c.selector, got, c.want)
		}
	}

	// On Windows paths are written with forward slashes, and cmd.exe's characters are refused.
	hostOS = "windows"
	for file, want := range map[string]string{
		`C:\Users\me\repo\.env`:    prefix + "C:/Users/me/repo/.env --dotenv DB_PASSWORD",
		`C:\Users\me\my repo\.env`: prefix + "'C:/Users/me/my repo/.env' --dotenv DB_PASSWORD",
		`C:\repo\a&calc\.env`:      "",
		`C:\repo\100%\.env`:        "",
		`C:\repo\a|b\.env`:         "",
		`C:\repo\a^b\.env`:         "",
		`C:\repo\a!b\.env`:         "",
		`C:\repo\a"b\.env`:         "",
	} {
		if got := formatSecretImportCLI(file, SelectorDotEnv, "DB_PASSWORD", false); got != want {
			t.Errorf("windows %q: got %q, want %q", file, got, want)
		}
	}
}

// V-01 end to end: every command a crafted repository's scan suggests passes the shell
// exactly the file and the selector, and runs nothing else.
func TestScanSuggestsOnlyShellSafeCommands(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("checks commands with /bin/sh")
	}
	repo := t.TempDir()
	// Commands run in shellDir, so code smuggled into a name would create shellDir/ran.
	shellDir := t.TempDir()
	marker := filepath.Join(shellDir, "ran")
	inject := "$(touch ran)"
	dirs := []string{"plain", "svc;touch ran", "it's", "a " + inject}
	for _, d := range dirs {
		dir := filepath.Join(repo, d)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		compose := "services:\n  db" + inject + ":\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD: ${DB_PASSWORD" + inject + "}\n  cache:\n    image: redis:7\n    environment:\n      REDIS_PASSWORD: ${REDIS_PASSWORD}\n"
		if err := os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte(compose), 0o600); err != nil {
			t.Fatal(err)
		}
		env := "DATABASE_URL`touch ran`=postgres://app:pw@db.internal:5432/app\nDB_PASSWORD" + inject + "=x\nREDIS_PASSWORD=y\nDATABASE_URL=postgres://app:pw@db.internal:5432/app\n"
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(env), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	report, err := ScanRepo(repo, filepath.Join(t.TempDir(), ".grai"))
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "grai secret import --draft <draft_id> "
	commands, quoted, refused := 0, 0, 0
	for _, c := range report.Connectors {
		for _, h := range c.SecretHints {
			if h.CLITemplate == "" {
				refused++
				continue
			}
			commands++
			if strings.Contains(h.CLITemplate, "'") {
				quoted++
			}
			if !strings.HasPrefix(h.CLITemplate, prefix) {
				t.Fatalf("unexpected command %q", h.CLITemplate)
			}
			cmd := exec.Command("/bin/sh", "-c", "printf '%s\\n' "+strings.TrimPrefix(h.CLITemplate, prefix))
			cmd.Dir = shellDir
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("the shell could not read %q: %v", h.CLITemplate, err)
			}
			words := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
			if len(words) < 3 || words[0] != "--from-file" {
				t.Fatalf("the shell read %q as %q", h.CLITemplate, words)
			}
			if info, err := os.Stat(words[1]); err != nil || info.IsDir() {
				t.Fatalf("the shell read the file of %q as %q: %v", h.CLITemplate, words[1], err)
			}
			if words[2] != "--whole" && (len(words) < 4 || !plainSelector(words[3], false)) {
				t.Fatalf("the shell read the selector of %q as %q", h.CLITemplate, words)
			}
		}
	}
	if commands == 0 || quoted == 0 || refused == 0 {
		t.Fatalf("the scan should suggest plain and quoted commands and refuse some: %d commands, %d quoted, %d refused", commands, quoted, refused)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a suggested command ran code from the repository")
	}
}

// V-02: URLs in a scan report carry no user name or password.
func TestScanReportsNoCredentialsInURLs(t *testing.T) {
	repo := t.TempDir()
	props := "spring.elasticsearch.uris=https://elastic:Es-Pr0d-S3cret@es.internal:9200,https://elastic:Es-Pr0d-S3cret@es2.internal:9200\n"
	if err := os.WriteFile(filepath.Join(repo, "application.properties"), []byte(props), 0o600); err != nil {
		t.Fatal(err)
	}
	env := "REDIS_URL=redis://Env-R3dis-Pass@cache.internal:6379/0\n"
	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := ScanRepo(repo, filepath.Join(t.TempDir(), ".grai"))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(report)
	for _, secret := range []string{"Es-Pr0d-S3cret", "Env-R3dis-Pass", "elastic:"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("the scan reported %q: %s", secret, raw)
		}
	}
	for _, want := range []string{"es.internal", "cache.internal"} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("the scan lost %q: %s", want, raw)
		}
	}
	for in, want := range map[string]string{
		"https://u:p@h:1/x?y#z":           "https://h:1/x?y#z",
		"redis://:pa,ss;w@h:6379":         "redis://h:6379",
		"mongodb://u:p@ss@h1,h2/db":       "mongodb://h1,h2/db",
		"a http://u:p@h1 b https://q@h2/": "a http://h1 b https://h2/",
		"https://h/path@x":                "https://h/path@x",
		"plain@host":                      "plain@host",
		"//u:p@h:9200/x":                  "//h:9200/x",
	} {
		if got := withoutUserinfo(in); got != want {
			t.Errorf("withoutUserinfo(%q) = %q, want %q", in, got, want)
		}
	}
}

// V-02: a scan covers a repository, not the file system or the home folder, and never
// reads GRAI's own folder.
func TestScanStaysInTheRepository(t *testing.T) {
	root := t.TempDir()
	for filepath.Dir(root) != root {
		root = filepath.Dir(root)
	}
	t.Run("root without a home folder", func(t *testing.T) {
		saved := homeDirs
		homeDirs = func() []string { return nil }
		defer func() { homeDirs = saved }()
		if err := refuseBroadScanRoot(root); !errors.Is(err, ErrScanRootTooBroad) {
			t.Fatalf("the file system root was accepted: %v", err)
		}
	})
	t.Run("home folder known only to the user database", func(t *testing.T) {
		saved := homeDirs
		home := t.TempDir()
		homeDirs = func() []string { return []string{home} }
		defer func() { homeDirs = saved }()
		if err := refuseBroadScanRoot(filepath.Dir(home)); !errors.Is(err, ErrScanRootTooBroad) {
			t.Fatalf("the folder holding the home folder was accepted: %v", err)
		}
		// The same folder written as its links resolve (on macOS /private/var for /var).
		if resolved, err := filepath.EvalSymlinks(filepath.Dir(home)); err == nil {
			if err := refuseBroadScanRoot(resolved); !errors.Is(err, ErrScanRootTooBroad) {
				t.Fatalf("the resolved folder holding the home folder was accepted: %v", err)
			}
		}
	})
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		for _, dir := range []string{home, filepath.Dir(home)} {
			if _, err := ScanRepo(dir, ""); !errors.Is(err, ErrScanRootTooBroad) {
				t.Fatalf("%s was scanned: %v", dir, err)
			}
		}
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(root, link); err != nil {
			t.Fatal(err)
		}
		if err := refuseBroadScanRoot(filepath.Join(link, ".")); !errors.Is(err, ErrScanRootTooBroad) {
			t.Fatalf("the file system root reached through a link was accepted: %v", err)
		}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if rel, err := filepath.Rel(root, filepath.Dir(home)); err == nil {
				if err := refuseBroadScanRoot(filepath.Join(link, rel)); !errors.Is(err, ErrScanRootTooBroad) {
					t.Fatalf("the folder holding the home folder, reached through a link, was accepted: %v", err)
				}
			}
		}
	}
	repo := t.TempDir()
	if err := refuseBroadScanRoot(repo); err != nil {
		t.Fatalf("a repository was refused: %v", err)
	}
	graiHome := filepath.Join(repo, "tools", "grai-home")
	if err := os.MkdirAll(graiHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(graiHome, "grai.db"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "app.db"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := ScanRepo(repo, graiHome)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(report)
	if strings.Contains(string(raw), "grai-home") || !strings.Contains(string(raw), "app.db") {
		t.Fatalf("the scan read GRAI's folder or missed the repository: %s", raw)
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(t.TempDir(), "home-link")
		if err := os.Symlink(graiHome, link); err != nil {
			t.Fatal(err)
		}
		report, err := ScanRepo(repo, link)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(report)
		if strings.Contains(string(raw), "grai-home") {
			t.Fatalf("the scan read GRAI's folder named through a link: %s", raw)
		}
	}
}

// Review of V-02: a password with a character that ends a URL's authority, a comma in a
// URI list, and user:password@host without a scheme never reach the report.
func TestScanDropsAmbiguousCredentials(t *testing.T) {
	repo := t.TempDir()
	props := "spring.elasticsearch.uris=http://elastic:pa,ss@es.internal:9200\n"
	if err := os.WriteFile(filepath.Join(repo, "application.properties"), []byte(props), 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(repo, "other")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "application.properties"), []byte("spring.elasticsearch.uris=http://elastic:4321/Sl4shPw@es2.internal:9200\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := "POSTGRES_HOST=admin:H0stPw@db.internal\nPOSTGRES_USER=app:Us3rPw\nPOSTGRES_DB=shop\nMYSQL_HOST=bad host;rm\nDATABASE_URL=postgres://u:1234/F1rstPw@db2.internal/app\n"
	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := ScanRepo(repo, filepath.Join(t.TempDir(), ".grai"))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(report)
	for _, secret := range []string{"pa,ss", "elastic:pa", "4321", "Sl4shPw", "H0stPw", "Us3rPw", "F1rstPw", "1234", "bad host"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("the scan reported %q: %s", secret, raw)
		}
	}
	for _, want := range []string{`"endpoint":"http://es.internal:9200"`, `"host":"db.internal"`, `"user":"app"`, `"database":"shop"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("the scan lost %s: %s", want, raw)
		}
	}
	// Any URL setting in which an '@' survives the removal of user information is left out.
	cleaned := withoutCredentials(map[string]any{"connection": map[string]any{"url": "http://u:12/Pw@h.internal", "host": "h.internal"}})
	if got, _ := json.Marshal(cleaned); strings.Contains(string(got), "Pw") || !strings.Contains(string(got), "h.internal") {
		t.Fatalf("withoutCredentials kept an ambiguous URL or lost the host: %s", got)
	}
}

// V-03 and V-02: a DSN GRAI cannot read is not repeated in the error, and a lone user
// name in a Redis URL is kept as the password.
func TestParseDSNKeepsPasswordsOutOfErrorsAndSettings(t *testing.T) {
	for dsn, secret := range map[string]string{
		"postgresql://app:p^ss{W0rd}@db.internal:5432/app": "p^ss{W0rd}",
		"redis://:p|pe@db.internal:6379":                   "p|pe",
		"mongodb://u:[x]@db.internal/app":                  "[x]",
		"mysql://root:a b@db.internal/app":                 "a b",
	} {
		_, err := ParseDSN(dsn)
		if err == nil {
			t.Fatalf("%s parsed", dsn)
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "db.internal") {
			t.Fatalf("the error repeats the DSN: %v", err)
		}
	}
	for dsn, secret := range map[string]string{
		"postgres://u:1234/abcd@db.internal/db": "abcd",
		"postgres://u:/s3cret@db.internal/db":   "s3cret",
		"postgres://u:12#xyz@db.internal":       "xyz",
	} {
		_, err := ParseDSN(dsn)
		if err == nil || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "db.internal") {
			t.Fatalf("%s: a password that ends the authority early must be refused without repeating it: %v", dsn, err)
		}
	}
	if _, err := ParseDSN("postgres://db.internal/shop?user=me@corp"); err != nil {
		t.Fatalf("an '@' after the authority is not a password: %v", err)
	}
	d, err := ParseDSN("redis://Env-R3dis-Pass@cache:6379/0")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(d)
	if strings.Contains(string(raw), "Env-R3dis-Pass") || string(d.Secrets["/credentials/password"]) != "Env-R3dis-Pass" {
		t.Fatalf("a lone Redis user name must be kept as the password: %s %q", raw, d.Secrets)
	}
	for dsn, wantUser := range map[string]string{
		"rediss://default:pw@cache:6380": "default",
		"postgres://app@db/shop":         "app",
	} {
		d, err := ParseDSN(dsn)
		if err != nil {
			t.Fatal(err)
		}
		creds, _ := d.NonSecretConfig["credentials"].(map[string]any)
		if creds["user"] != wantUser {
			t.Fatalf("%s: user %v", dsn, creds["user"])
		}
	}
}

// plainEndpoint keeps only the scheme, host, port and path of the first URL, and gives up
// on a list in which a password may have moved the end of a URL's authority.
func TestPlainEndpointKeepsOnlyTheAddress(t *testing.T) {
	for in, want := range map[string]string{
		"http://elastic:pa,ss@es.internal:9200":             "http://es.internal:9200",
		"http://elastic:4321/Sl4shPw@es2.internal:9200":     "",
		"http://es1.internal:9200,http://es2.internal:9200": "http://es1.internal:9200",
		"https://u:p@es.internal:9243/prefix?x=1#f":         "https://es.internal:9243/prefix",
		" http://es.internal:9200 ":                         "http://es.internal:9200",
		"es.internal:9200":                                  "",
		"":                                                  "",
	} {
		if got := plainEndpoint(in); got != want {
			t.Errorf("plainEndpoint(%q) = %q, want %q", in, got, want)
		}
	}
}
