package secretimport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAllSelectorsAndVaultHTTP(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	graiHome := filepath.Join(t.TempDir(), ".grai")

	// 1. whole (plain + PEM)
	plainPath := filepath.Join(dir, "token.txt")
	_ = os.WriteFile(plainPath, []byte("my-api-token-123\n"), 0o600)
	res, err := Import(ctx, ImportRequest{FromFile: plainPath, SelectorType: SelectorWhole, GraiHome: graiHome})
	if err != nil || string(res.Value) != "my-api-token-123" {
		t.Fatalf("whole plain failed: res=%+v err=%v", res, err)
	}
	res.Zero()

	pemContent := "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\n-----END PRIVATE KEY-----\n"
	pemPath := filepath.Join(dir, "key.pem")
	_ = os.WriteFile(pemPath, []byte(pemContent), 0o600)
	res, err = Import(ctx, ImportRequest{FromFile: pemPath, SelectorType: SelectorWhole, GraiHome: graiHome})
	if err != nil || string(res.Value) != pemContent {
		t.Fatalf("whole PEM failed: got %q err=%v", string(res.Value), err)
	}
	res.Zero()

	// 2. json (RFC 6901 pointer including array index & escaped /~)
	jsonPath := filepath.Join(dir, "creds.json")
	_ = os.WriteFile(jsonPath, []byte(`{"db":{"replicas":[{"pass":"p-zero"},{"pass":"p-one"}]},"a/b":{"c~d":"tilde-slash"}}`), 0o600)
	res, err = Import(ctx, ImportRequest{FromFile: jsonPath, SelectorType: SelectorJSON, Selector: "/db/replicas/1/pass", GraiHome: graiHome})
	if err != nil || string(res.Value) != "p-one" {
		t.Fatalf("json pointer failed: got %q err=%v", string(res.Value), err)
	}
	res.Zero()
	res, err = Import(ctx, ImportRequest{FromFile: jsonPath, SelectorType: SelectorJSON, Selector: "/a~1b/c~0d", GraiHome: graiHome})
	if err != nil || string(res.Value) != "tilde-slash" {
		t.Fatalf("json escaped pointer failed: got %q err=%v", string(res.Value), err)
	}
	res.Zero()

	// 3. dotenv (export, single quotes, double quotes + escapes, inline comments)
	envPath := filepath.Join(dir, ".env")
	_ = os.WriteFile(envPath, []byte(`
# comment
export DB_PASS="line1\nline2\"quoted" # trailing comment
SINGLE_VAL='raw\nliteral' # comment
UNQUOTED=plain_secret # inline comment
`), 0o600)
	for k, want := range map[string]string{
		"DB_PASS":    "line1\nline2\"quoted",
		"SINGLE_VAL": `raw\nliteral`,
		"UNQUOTED":   "plain_secret",
	} {
		res, err := Import(ctx, ImportRequest{FromFile: envPath, SelectorType: SelectorDotEnv, Selector: k, GraiHome: graiHome})
		if err != nil || string(res.Value) != want {
			t.Fatalf("dotenv %s: got %q want %q err=%v", k, string(res.Value), want, err)
		}
		res.Zero()
	}

	// 4. properties (Java .properties: =, :, line continuation, escapes)
	propsPath := filepath.Join(dir, "application.properties")
	_ = os.WriteFile(propsPath, []byte(`
! comment
spring.datasource.password = multi\
  part-pass\:ok
redis.auth: token\u0021
`), 0o600)
	res, err = Import(ctx, ImportRequest{FromFile: propsPath, SelectorType: SelectorProperties, Selector: "spring.datasource.password", GraiHome: graiHome})
	if err != nil || string(res.Value) != "multipart-pass:ok" {
		t.Fatalf("properties continuation failed: got %q err=%v", string(res.Value), err)
	}
	res.Zero()
	res, err = Import(ctx, ImportRequest{FromFile: propsPath, SelectorType: SelectorProperties, Selector: "redis.auth", GraiHome: graiHome})
	if err != nil || string(res.Value) != "token!" {
		t.Fatalf("properties unicode escape failed: got %q err=%v", string(res.Value), err)
	}
	res.Zero()

	// 5. yaml (both dot path and JSON pointer path)
	yamlPath := filepath.Join(dir, "application.yml")
	_ = os.WriteFile(yamlPath, []byte("spring:\n  datasource:\n    password: yaml-secret-77\n"), 0o600)
	for _, sel := range []string{"spring.datasource.password", "/spring/datasource/password"} {
		res, err := Import(ctx, ImportRequest{FromFile: yamlPath, SelectorType: SelectorYAML, Selector: sel, GraiHome: graiHome})
		if err != nil || string(res.Value) != "yaml-secret-77" {
			t.Fatalf("yaml %s failed: got %q err=%v", sel, string(res.Value), err)
		}
		res.Zero()
	}

	// 6. pgpass (wildcards + escaped colon)
	pgpassPath := filepath.Join(dir, ".pgpass")
	_ = os.WriteFile(pgpassPath, []byte(`
# comment
db.internal:5432:*:appuser:sec\:ret\\pw
*:5432:analytics:reader:wildcard-pw
`), 0o600)
	res, err = Import(ctx, ImportRequest{FromFile: pgpassPath, SelectorType: SelectorPgPass, Selector: "db.internal:5432:prod:appuser", GraiHome: graiHome})
	if err != nil || string(res.Value) != `sec:ret\pw` {
		t.Fatalf("pgpass escaped failed: got %q err=%v", string(res.Value), err)
	}
	res.Zero()
	res, err = Import(ctx, ImportRequest{FromFile: pgpassPath, SelectorType: SelectorPgPass, Selector: "anyhost:5432:analytics:reader", GraiHome: graiHome})
	if err != nil || string(res.Value) != "wildcard-pw" {
		t.Fatalf("pgpass wildcard failed: got %q err=%v", string(res.Value), err)
	}
	res.Zero()

	// 7. env (+ refuse GRAI_* vars)
	t.Setenv("MY_APP_DB_PASS", "from-env-99")
	res, err = Import(ctx, ImportRequest{FromEnv: "MY_APP_DB_PASS"})
	if err != nil || string(res.Value) != "from-env-99" {
		t.Fatalf("env import failed: got %q err=%v", string(res.Value), err)
	}
	res.Zero()
	t.Setenv("GRAI_INTERNAL_SECRET", "forbidden")
	if _, err := Import(ctx, ImportRequest{FromEnv: "GRAI_INTERNAL_SECRET"}); !errors.Is(err, ErrForbiddenEnv) {
		t.Fatalf("expected ErrForbiddenEnv for GRAI_*, got %v", err)
	}

	// 8. vault:// live HTTP test (KV v2 + KV v1)
	vaultSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "hvs.test-token" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/secret/data/app/db":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"data":     map[string]any{"password": "vault-kv2-secret"},
					"metadata": map[string]any{"version": 3},
				},
			})
		case "/v1/kv1/service":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"api_key": "vault-kv1-key"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer vaultSrv.Close()

	t.Setenv("VAULT_ADDR", vaultSrv.URL)
	t.Setenv("VAULT_TOKEN", "hvs.test-token")

	res, err = Import(ctx, ImportRequest{FromRef: "vault://secret/data/app/db#password"})
	if err != nil || string(res.Value) != "vault-kv2-secret" {
		t.Fatalf("vault kv2 failed: got %q err=%v", string(res.Value), err)
	}
	res.Zero()

	res, err = Import(ctx, ImportRequest{FromRef: "vault://kv1/service#api_key"})
	if err != nil || string(res.Value) != "vault-kv1-key" {
		t.Fatalf("vault kv1 failed: got %q err=%v", string(res.Value), err)
	}
	res.Zero()

	// Cloud secret-store URI parsing & actionable error when unconfigured.
	for _, uri := range []string{
		"gcp-sm://projects/p1/secrets/db-pass/versions/latest",
		"aws-sm://prod/db/password#password",
		"azure-kv://my-vault/db-pass",
	} {
		if _, err := ParseSecretRef(uri); err != nil {
			t.Fatalf("ParseSecretRef(%q): %v", uri, err)
		}
		if _, err := ResolveSecretRef(ctx, uri); err == nil {
			t.Fatalf("expected actionable error for unconfigured %q", uri)
		}
	}
}

func TestParseDSNFormatsAndZeroDisclosure(t *testing.T) {
	cases := []struct {
		name     string
		dsn      string
		wantType string
		wantHost string
		wantPort int
		wantDB   string
		wantUser string
		wantPass string
	}{
		{
			name:     "postgres",
			dsn:      "postgres://appuser:pg%3As3cr3t@db.local:5433/orders?sslmode=verify-full",
			wantType: "postgres", wantHost: "db.local", wantPort: 5433, wantDB: "orders", wantUser: "appuser", wantPass: "pg:s3cr3t",
		},
		{
			name:     "redis-tls",
			dsn:      "rediss://default:red-pass-9@cache.local:6380/2",
			wantType: "redis", wantHost: "cache.local", wantPort: 6380, wantDB: "2", wantUser: "default", wantPass: "red-pass-9",
		},
		{
			name:     "mongodb-srv",
			dsn:      "mongodb+srv://atlasUser:atlasPass!@cluster0.example.mongodb.net/shop?authSource=admin",
			wantType: "mongodb", wantHost: "cluster0.example.mongodb.net", wantDB: "shop", wantUser: "atlasUser", wantPass: "atlasPass!",
		},
		{
			name:     "jdbc-postgres",
			dsn:      "jdbc:postgresql://pg.corp:5432/billing?user=svc&password=jdbc-secret-1&sslmode=require",
			wantType: "postgres", wantHost: "pg.corp", wantPort: 5432, wantDB: "billing", wantUser: "svc", wantPass: "jdbc-secret-1",
		},
		{
			name:     "jdbc-mysql",
			dsn:      "jdbc:mysql://my.corp:3307/crm?user=root&password=mysql-secret-2&useSSL=true",
			wantType: "mysql", wantHost: "my.corp", wantPort: 3307, wantDB: "crm", wantUser: "root", wantPass: "mysql-secret-2",
		},
		{
			name:     "jdbc-sqlserver",
			dsn:      "jdbc:sqlserver://mssql.local:1433;databaseName=erp;user=sa;password=mssql-secret-3;encrypt=true",
			wantType: "sqlserver", wantHost: "mssql.local", wantPort: 1433, wantDB: "erp", wantUser: "sa", wantPass: "mssql-secret-3",
		},
		{
			name:     "clickhouse",
			dsn:      "clickhouses://analyst:ch-pass-4@ch.local:8443/events",
			wantType: "clickhouse", wantHost: "ch.local", wantPort: 8443, wantDB: "events", wantUser: "analyst", wantPass: "ch-pass-4",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseDSN(tc.dsn)
			if err != nil {
				t.Fatalf("ParseDSN: %v", err)
			}
			defer parsed.Zero()

			if parsed.Type != tc.wantType {
				t.Fatalf("Type = %q, want %q", parsed.Type, tc.wantType)
			}
			if string(parsed.Secrets["/credentials/password"]) != tc.wantPass {
				t.Fatalf("password = %q, want %q", string(parsed.Secrets["/credentials/password"]), tc.wantPass)
			}
			conn := parsed.NonSecretConfig["connection"].(map[string]any)
			if conn["host"] != tc.wantHost {
				t.Fatalf("host = %v, want %q", conn["host"], tc.wantHost)
			}
			if tc.wantPort > 0 && conn["port"] != tc.wantPort {
				t.Fatalf("port = %v, want %d", conn["port"], tc.wantPort)
			}
			if tc.wantDB != "" && fmt.Sprint(conn["database"]) != tc.wantDB {
				t.Fatalf("database = %v, want %q", conn["database"], tc.wantDB)
			}
			if tc.wantUser != "" {
				cred := parsed.NonSecretConfig["credentials"].(map[string]any)
				if cred["user"] != tc.wantUser {
					t.Fatalf("user = %v, want %q", cred["user"], tc.wantUser)
				}
			}

			// Marshal ParsedDSN to JSON and verify secret NEVER appears in JSON!
			rawJSON, err := json.Marshal(parsed)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(rawJSON), tc.wantPass) {
				t.Fatalf("password leaked into JSON of ParsedDSN: %s", string(rawJSON))
			}
		})
	}
}

func TestReadSecretFileSecurityChecks(t *testing.T) {
	dir := t.TempDir()
	graiHome := filepath.Join(t.TempDir(), ".grai")
	_ = os.MkdirAll(filepath.Join(graiHome, "vault"), 0o700)

	// 1. Relative path rejected.
	if _, err := ReadSecretFile("relative/secret.txt", graiHome); !errors.Is(err, ErrRelativePath) {
		t.Fatalf("expected ErrRelativePath, got %v", err)
	}

	// 2. Directory rejected.
	if _, err := ReadSecretFile(dir, graiHome); !errors.Is(err, ErrNotRegularFile) {
		t.Fatalf("expected ErrNotRegularFile for dir, got %v", err)
	}

	// 3. Symlink file rejected.
	target := filepath.Join(dir, "real.txt")
	_ = os.WriteFile(target, []byte("secret"), 0o600)
	symFile := filepath.Join(dir, "sym.txt")
	if err := os.Symlink(target, symFile); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFile(symFile, graiHome); !errors.Is(err, ErrSymlink) {
		t.Fatalf("expected ErrSymlink for symlink file, got %v", err)
	}

	// 4. Symlinked parent directory rejected.
	realSub := filepath.Join(dir, "real-sub")
	_ = os.MkdirAll(realSub, 0o700)
	_ = os.WriteFile(filepath.Join(realSub, "s.txt"), []byte("secret"), 0o600)
	symSub := filepath.Join(dir, "sym-sub")
	if err := os.Symlink(realSub, symSub); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFile(filepath.Join(symSub, "s.txt"), graiHome); !errors.Is(err, ErrSymlink) {
		t.Fatalf("expected ErrSymlink for symlinked parent dir, got %v", err)
	}

	// 5. File > 64 KiB rejected.
	bigFile := filepath.Join(dir, "big.bin")
	_ = os.WriteFile(bigFile, make([]byte, MaxSecretFileBytes+1), 0o600)
	if _, err := ReadSecretFile(bigFile, graiHome); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("expected ErrFileTooLarge, got %v", err)
	}

	// 6. File inside graiHome rejected.
	vaultKey := filepath.Join(graiHome, "vault", "master.key")
	_ = os.WriteFile(vaultKey, make([]byte, 32), 0o600)
	if _, err := ReadSecretFile(vaultKey, graiHome); !errors.Is(err, ErrInsideGraiHome) {
		t.Fatalf("expected ErrInsideGraiHome, got %v", err)
	}

	// 7. Leading ~/ expands to user home BEFORE abs/symlink/graiHome checks!
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	sshDir := filepath.Join(fakeHome, ".ssh")
	_ = os.MkdirAll(sshDir, 0o700)
	keyPath := filepath.Join(sshDir, "id_ed25519_test")
	_ = os.WriteFile(keyPath, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600)
	gotKey, err := ReadSecretFile("~/.ssh/id_ed25519_test", filepath.Join(fakeHome, ".grai"))
	if err != nil || !strings.Contains(string(gotKey), "OPENSSH PRIVATE KEY") {
		t.Fatalf("expected ~/ path to expand and read cleanly, got err=%v data=%q", err, string(gotKey))
	}

	// ~/.grai/... is STILL rejected by ErrInsideGraiHome after expansion!
	fakeGraiHome := filepath.Join(fakeHome, ".grai")
	_ = os.MkdirAll(filepath.Join(fakeGraiHome, "vault"), 0o700)
	_ = os.WriteFile(filepath.Join(fakeGraiHome, "vault", "master.key"), make([]byte, 32), 0o600)
	if _, err := ReadSecretFile("~/.grai/vault/master.key", fakeGraiHome); !errors.Is(err, ErrInsideGraiHome) {
		t.Fatalf("expected ~/.grai/vault/master.key to be rejected with ErrInsideGraiHome, got %v", err)
	}

	// Symlink under ~/ is STILL rejected by ErrSymlink after expansion!
	symHomeKey := filepath.Join(sshDir, "id_sym")
	if err := os.Symlink(keyPath, symHomeKey); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFile("~/.ssh/id_sym", fakeGraiHome); !errors.Is(err, ErrSymlink) {
		t.Fatalf("expected ~/.ssh/id_sym symlink to be rejected with ErrSymlink, got %v", err)
	}
}

func TestScanRepoStrictZeroDisclosure(t *testing.T) {
	repo := t.TempDir()
	graiHome := filepath.Join(t.TempDir(), ".grai")

	const (
		canaryPG     = "CANARY_SUPER_SECRET_987654321"
		canaryRedis  = "CANARY_REDIS_TOKEN_112233"
		canaryMongo  = "CANARY_MONGO_PASS_445566"
		canarySpring = "CANARY_SPRING_SECRET_778899"
	)

	composeYAML := `
services:
  postgres:
    image: postgres:16-alpine
    ports:
      - "5433:5432"
    environment:
      POSTGRES_DB: myapp
      POSTGRES_USER: appuser
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
  cache:
    image: redis:7-alpine
    ports:
      - "6380:6379"
    environment:
      REDIS_PASSWORD: ${REDIS_PASSWORD}
  docs:
    image: mongo:7
    ports:
      - "27018:27017"
    environment:
      MONGO_INITDB_DATABASE: catalog
      MONGO_INITDB_ROOT_USERNAME: mongoadmin
      MONGO_INITDB_ROOT_PASSWORD: ` + canaryMongo + `
`
	_ = os.WriteFile(filepath.Join(repo, "docker-compose.yml"), []byte(composeYAML), 0o600)

	dotEnv := `
DATABASE_URL=postgres://appuser:` + canaryPG + `@127.0.0.1:5433/myapp?sslmode=disable
POSTGRES_PASSWORD=` + canaryPG + `
REDIS_URL=redis://:` + canaryRedis + `@127.0.0.1:6380/0
REDIS_PASSWORD=` + canaryRedis + `
MONGODB_URI=mongodb://mongoadmin:` + canaryMongo + `@127.0.0.1:27018/catalog
`
	_ = os.WriteFile(filepath.Join(repo, ".env"), []byte(dotEnv), 0o600)

	_ = os.MkdirAll(filepath.Join(repo, "src", "main", "resources"), 0o700)
	springYML := `
spring:
  datasource:
    url: jdbc:postgresql://127.0.0.1:5433/myapp
    username: appuser
    password: ` + canarySpring + `
`
	_ = os.WriteFile(filepath.Join(repo, "src", "main", "resources", "application.yml"), []byte(springYML), 0o600)

	report, err := ScanRepo(repo, graiHome)
	if err != nil {
		t.Fatalf("ScanRepo: %v", err)
	}

	// Marshal entire report to JSON and assert ZERO-DISCLOSURE of every canary!
	reportJSON, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	reportStr := string(reportJSON)
	for _, canary := range []string{canaryPG, canaryRedis, canaryMongo, canarySpring} {
		if strings.Contains(reportStr, canary) {
			t.Fatalf("ZERO-DISCLOSURE VIOLATION: canary %q leaked into RepoScanReport:\n%s", canary, reportStr)
		}
	}

	// Verify postgres, redis, and mongodb were detected with accurate non-secret metadata.
	byType := make(map[string]DetectedConnector)
	for _, c := range report.Connectors {
		byType[c.Type] = c
		if c.Env != "DEV" {
			t.Fatalf("connector %s env = %q, want DEV", c.SuggestedName, c.Env)
		}
	}

	pg, ok := byType["postgres"]
	if !ok {
		t.Fatalf("postgres not detected in report: %s", reportStr)
	}
	pgConn := pg.NonSecretConfig["connection"].(map[string]any)
	if pgConn["host"] != "127.0.0.1" || pgConn["port"] != 5433 || pgConn["database"] != "myapp" {
		t.Fatalf("unexpected postgres non-secret config: %+v", pg.NonSecretConfig)
	}
	if len(pg.SecretHints) == 0 {
		t.Fatalf("expected secret hints for postgres: %+v", pg)
	}
	hasImportCLI := false
	for _, h := range pg.SecretHints {
		if strings.Contains(h.CLITemplate, "grai secret import --draft <draft_id> --from-file") {
			hasImportCLI = true
		}
	}
	if !hasImportCLI {
		t.Fatalf("expected ready-to-run grai secret import CLI template in hints: %+v", pg.SecretHints)
	}

	redisConn, ok := byType["redis"]
	if !ok {
		t.Fatalf("redis not detected in report: %s", reportStr)
	}
	if redisConn.NonSecretConfig["connection"].(map[string]any)["port"] != 6380 {
		t.Fatalf("unexpected redis port: %+v", redisConn.NonSecretConfig)
	}

	mongoConn, ok := byType["mongodb"]
	if !ok {
		t.Fatalf("mongodb not detected in report: %s", reportStr)
	}
	if mongoConn.NonSecretConfig["connection"].(map[string]any)["port"] != 27018 {
		t.Fatalf("unexpected mongo port: %+v", mongoConn.NonSecretConfig)
	}

	// Scanning inside graiHome must be rejected.
	_ = os.MkdirAll(graiHome, 0o700)
	if _, err := ScanRepo(graiHome, graiHome); !errors.Is(err, ErrInsideGraiHome) {
		t.Fatalf("expected ErrInsideGraiHome when scanning graiHome, got %v", err)
	}
}
