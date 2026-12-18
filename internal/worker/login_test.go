package worker

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

func TestDatabaseLogin(t *testing.T) {
	const password = "/credentials/password"
	const user = "/credentials/user"
	const get, login, meta = gpp.MethodSecretsGet, gpp.MethodSecretsLogin, gpp.MethodSecretsMeta
	for _, tc := range []struct {
		name                   string
		fields                 []string
		username, source       string
		steps                  []string
		wantUser, wantPassword string
		deny                   bool
	}{
		{"anonymous", nil, "", "", nil, "", "", false},
		{"no password", nil, "reader", "", nil, "reader", "", false},
		{"stored user", []string{user}, "", "", []string{get}, "stored", "", false},
		{"static", []string{password}, "reader", "local", []string{meta, get}, "reader", "stored", false},
		{"both stored", []string{user, password}, "", "local", []string{meta, login}, "leased", "paired", false},
		{"dynamic", []string{password}, "stale", "dynamic", []string{meta, login}, "leased", "paired", false},
		{"absent", []string{password}, "reader", "", []string{meta}, "", "", true},
		{"no username", []string{password}, "", "local", []string{meta}, "", "", true},
		{"expired lease", []string{password}, "reader", "dynamic", []string{meta, login}, "", "", true},
		{"binary", []string{password}, "reader", "local", []string{meta, get}, "", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var steps []string
			call := func(ctx context.Context, method string, params any) (json.RawMessage, error) {
				steps = append(steps, method)
				p := params.(gpp.SecretFieldParams)
				field := password
				if tc.name == "stored user" {
					field = user
				}
				if p.CallToken != "call-token" || p.Field != field {
					t.Fatal(p)
				}
				switch method {
				case meta:
					return json.Marshal(gpp.SecretMetaResult{Set: tc.source != "", Source: tc.source})
				case login:
					if tc.name == "expired lease" {
						return nil, errors.New("private lease details")
					}
					return json.Marshal(gpp.SecretLoginResult{Username: "leased", Password: "paired", Encoding: "utf8"})
				case get:
					if tc.name == "binary" {
						return json.Marshal(gpp.SecretResult{Encoding: "base64"})
					}
					return json.Marshal(gpp.SecretResult{Value: "stored", Encoding: "utf8"})
				}
				t.Fatal(method)
				return nil, nil
			}
			u, p, e := databaseLogin(t.Context(), call, "call-token", tc.fields, tc.username)
			if !slices.Equal(steps, tc.steps) || u != tc.wantUser || p != tc.wantPassword || (e != nil) != tc.deny || e != nil && e.Error() != "Database login unavailable." {
				t.Fatalf("unexpected login outcome: steps=%v error=%v", steps, e)
			}
		})
	}
}
