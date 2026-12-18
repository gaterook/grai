package worker

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
)

// A dynamic password lease includes a username. Fetching those two secrets
// separately could mix leases, so resolve them in the same scoped callback.
func databaseLogin(ctx context.Context, call func(context.Context, string, any) (json.RawMessage, error), token string, fields []string, username string) (string, string, error) {
	const (
		password    = "/credentials/password"
		user        = "/credentials/user"
		unavailable = PublicError("Database login unavailable.")
	)
	storedUser := slices.Contains(fields, user)
	p := gpp.SecretFieldParams{CallToken: token, Field: password}
	if !slices.Contains(fields, password) {
		if !storedUser {
			return username, "", nil
		}
		// A stored user without a password can still be used for passwordless logins.
		p.Field = user
	} else {
		raw, err := call(ctx, gpp.MethodSecretsMeta, p)
		var meta gpp.SecretMetaResult
		if err != nil || json.Unmarshal(raw, &meta) != nil || !meta.Set {
			return "", "", unavailable
		}
		if storedUser || meta.Source == "dynamic" {
			raw, err = call(ctx, gpp.MethodSecretsLogin, p)
			var login gpp.SecretLoginResult
			if err != nil || json.Unmarshal(raw, &login) != nil || login.Encoding != "utf8" || strings.TrimSpace(login.Username) == "" {
				return "", "", unavailable
			}
			return login.Username, login.Password, nil
		}
		if strings.TrimSpace(username) == "" {
			return "", "", unavailable
		}
	}
	raw, err := call(ctx, gpp.MethodSecretsGet, p)
	var secret gpp.SecretResult
	if err != nil || json.Unmarshal(raw, &secret) != nil || secret.Encoding != "utf8" {
		return "", "", unavailable
	}
	if storedUser {
		if strings.TrimSpace(secret.Value) == "" {
			return "", "", unavailable
		}
		return secret.Value, "", nil
	}
	return username, secret.Value, nil
}
