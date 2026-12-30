package ops

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// An AI app prepared a MySQL connection for a development server with a certificate of its
// own. It named no TLS mode, so the test failed on the certificate, while a connection to the
// same server that the person had made in GRAI's form worked.
func TestDraftOfAnAINamesTheTLSModeOfTheForm(t *testing.T) {
	eng := newTestEngine(t)
	ctx := context.Background()
	host := func(more map[string]any) map[string]any {
		conn := map[string]any{"host": "db.example.com"}
		for k, v := range more {
			conn[k] = v
		}
		return map[string]any{"connection": conn}
	}
	for name, tc := range map[string]struct {
		kind, env, setting string
		config             map[string]any
		byPerson           bool
		want               any
	}{
		"MySQL":                  {"mysql", "dev", "sslMode", host(nil), false, "auto"},
		"PostgreSQL in stage":    {"postgres", "stage", "sslMode", host(nil), false, "auto"},
		"Redis":                  {"redis", "dev", "tls", host(nil), false, "auto"},
		"MongoDB":                {"mongodb", "dev", "tls", host(nil), false, "auto"},
		"a mode that was chosen": {"mysql", "dev", "sslMode", host(map[string]any{"sslMode": "verify-full"}), false, "verify-full"},
		"no TLS that was chosen": {"redis", "dev", "tls", host(map[string]any{"tls": false}), false, false},
		"MySQL in prod":          {"mysql", "prod", "sslMode", host(nil), false, "auto"},
		"PostgreSQL in prod":     {"postgres", "prod", "sslMode", host(nil), false, "auto"},
		"Redis in prod":          {"redis", "prod", "tls", host(nil), false, "auto"},
		"the person's own draft": {"mysql", "dev", "sslMode", host(nil), true, nil},
		"SQL Server is strict":   {"sqlserver", "dev", "sslMode", host(nil), false, nil},
	} {
		t.Run(name, func(t *testing.T) {
			d, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "tls-mode", Type: tc.kind, Env: tc.env, Config: tc.config, ByPerson: tc.byPerson})
			if err != nil {
				t.Fatal(err)
			}
			conn, _ := d.Config["connection"].(map[string]any)
			if conn[tc.setting] != tc.want {
				t.Fatalf("%s = %v, want %v", tc.setting, conn[tc.setting], tc.want)
			}
		})
	}
	if d, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "empty", Type: "mysql", Env: "dev"}); err != nil || len(d.Config) != 0 {
		t.Fatalf("a draft without an address got settings: %v %v", d.Config, err)
	}

	// A connection string that brings the first address counts the same, and one that names
	// its mode keeps it.
	for dsn, want := range map[string]string{
		"mysql://app:secret@db.example.com/shop":                   "auto",
		"mysql://app:secret@db.example.com/shop?sslMode=verify-ca": "verify-ca",
	} {
		d, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "from-string", Type: "mysql", Env: "dev"})
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(t.TempDir(), ".env")
		if err := os.WriteFile(file, []byte("DATABASE_URL="+dsn+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := eng.ImportDraftSecret(ctx, ImportDraftSecretRequest{DraftID: d.ID, FromFile: file, SelectorType: "dotenv", Selector: "DATABASE_URL", ParseDSN: true})
		if err != nil {
			t.Fatal(err)
		}
		if conn := res.NonSecretConfig["connection"].(map[string]any); conn["sslMode"] != want {
			t.Fatalf("%s: sslMode = %v, want %s", dsn, conn["sslMode"], want)
		}
	}
}
