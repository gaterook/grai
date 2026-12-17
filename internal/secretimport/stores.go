package secretimport

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// SecretRef is a parsed external secret-store URI:
//   - vault://<mount>/<path>[#<field>]
//   - gcp-sm://projects/<project>/secrets/<name>[/versions/<ver>][#<field>]
//   - aws-sm://<secretId>[#<field>]
//   - azure-kv://<vaultName>/<secretName>[/<version>][#<field>]
type SecretRef struct {
	Scheme   string `json:"scheme"`
	Path     string `json:"path"`
	Fragment string `json:"fragment,omitempty"`
	RawURI   string `json:"rawUri"`
}

// RefResolverFunc resolves a parsed SecretRef into raw secret bytes.
type RefResolverFunc func(ctx context.Context, ref SecretRef) ([]byte, error)

var (
	refResolversMu sync.RWMutex
	refResolvers   = map[string]RefResolverFunc{
		"vault":    resolveVaultHTTP,
		"gcp-sm":   resolveGCPSMDefault,
		"aws-sm":   resolveAWSSMDefault,
		"azure-kv": resolveAzureKVDefault,
	}
)

// RegisterRefResolver registers or overrides a resolver for a secret reference scheme
// (e.g. "vault", "gcp-sm", "aws-sm", "azure-kv").
func RegisterRefResolver(scheme string, fn RefResolverFunc) {
	refResolversMu.Lock()
	defer refResolversMu.Unlock()
	if fn == nil {
		delete(refResolvers, strings.ToLower(strings.TrimSpace(scheme)))
		return
	}
	refResolvers[strings.ToLower(strings.TrimSpace(scheme))] = fn
}

// ParseSecretRef parses and validates a secret-store reference URI.
func ParseSecretRef(uri string) (SecretRef, error) {
	trimmed := strings.TrimSpace(uri)
	idx := strings.Index(trimmed, "://")
	if idx <= 0 {
		return SecretRef{}, fmt.Errorf("%w: missing scheme in %q", ErrUnsupportedScheme, uri)
	}
	scheme := strings.ToLower(trimmed[:idx])
	switch scheme {
	case "vault", "gcp-sm", "aws-sm", "azure-kv":
	default:
		return SecretRef{}, fmt.Errorf("%w: %q", ErrUnsupportedScheme, scheme)
	}
	rest := trimmed[idx+3:]
	var frag string
	if hash := strings.IndexByte(rest, '#'); hash >= 0 {
		frag = rest[hash+1:]
		rest = rest[:hash]
	}
	rest = strings.TrimLeft(rest, "/")
	if rest == "" {
		return SecretRef{}, fmt.Errorf("%w: empty path in %q", ErrInvalidSelector, uri)
	}
	return SecretRef{
		Scheme:   scheme,
		Path:     rest,
		Fragment: frag,
		RawURI:   trimmed,
	}, nil
}

// ResolveSecretRef parses uri and resolves the secret via the registered scheme resolver.
func ResolveSecretRef(ctx context.Context, uri string) ([]byte, error) {
	ref, err := ParseSecretRef(uri)
	if err != nil {
		return nil, err
	}
	refResolversMu.RLock()
	fn := refResolvers[ref.Scheme]
	refResolversMu.RUnlock()
	if fn == nil {
		return nil, fmt.Errorf("%w: no resolver for scheme %q", ErrUnsupportedScheme, ref.Scheme)
	}
	return fn(ctx, ref)
}

// resolveVaultHTTP queries HashiCorp Vault's HTTP v1 API using VAULT_ADDR and VAULT_TOKEN.
// Supports both KV v2 (`data.data[field]`) and KV v1 (`data[field]`).
func resolveVaultHTTP(ctx context.Context, ref SecretRef) ([]byte, error) {
	addr := strings.TrimRight(strings.TrimSpace(os.Getenv("VAULT_ADDR")), "/")
	if addr == "" {
		return nil, fmt.Errorf("secretimport: vault:// requires VAULT_ADDR environment variable to be set")
	}
	token := strings.TrimSpace(os.Getenv("VAULT_TOKEN"))
	if token == "" {
		return nil, fmt.Errorf("secretimport: vault:// requires VAULT_TOKEN environment variable to be set")
	}

	endpoint := addr + "/v1/" + strings.TrimLeft(ref.Path, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("secretimport: build vault request: %w", err)
	}
	req.Header.Set("X-Vault-Token", token)
	if ns := strings.TrimSpace(os.Getenv("VAULT_NAMESPACE")); ns != "" {
		req.Header.Set("X-Vault-Namespace", ns)
	}

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("secretimport: vault HTTP request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxSecretFileBytes*4))
	if err != nil {
		return nil, fmt.Errorf("secretimport: read vault response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("secretimport: vault returned HTTP %d for %s", resp.StatusCode, ref.Path)
	}

	var payload struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("secretimport: decode vault JSON: %w", err)
	}
	if payload.Data == nil {
		return nil, fmt.Errorf("%w: vault response missing data object", ErrSelectorNotFound)
	}

	// KV v2 wraps key-value map inside data.data alongside data.metadata.
	fields := payload.Data
	if inner, ok := payload.Data["data"].(map[string]any); ok {
		fields = inner
	}

	if ref.Fragment == "" {
		// If no #field specified and there's a single key "value", return it; otherwise JSON.
		if len(fields) == 1 {
			for _, v := range fields {
				return formatSelectedValue(v)
			}
		}
		return json.Marshal(fields)
	}

	if strings.HasPrefix(ref.Fragment, "/") {
		b, err := json.Marshal(fields)
		if err != nil {
			return nil, err
		}
		return extractJSONPointer(b, ref.Fragment)
	}
	val, ok := fields[ref.Fragment]
	if !ok {
		return nil, fmt.Errorf("%w: vault field %q not found at %s", ErrSelectorNotFound, ref.Fragment, ref.Path)
	}
	return formatSelectedValue(val)
}

func resolveGCPSMDefault(_ context.Context, ref SecretRef) ([]byte, error) {
	return nil, fmt.Errorf("secretimport: gcp-sm:// resolver for %q requires GCP Secret Manager credentials (configure ADC via GOOGLE_APPLICATION_CREDENTIALS or register a gcp-sm resolver)", ref.Path)
}

func resolveAWSSMDefault(_ context.Context, ref SecretRef) ([]byte, error) {
	return nil, fmt.Errorf("secretimport: aws-sm:// resolver for %q requires AWS Secrets Manager credentials (configure AWS_PROFILE/AWS_REGION or register an aws-sm resolver)", ref.Path)
}

func resolveAzureKVDefault(_ context.Context, ref SecretRef) ([]byte, error) {
	return nil, fmt.Errorf("secretimport: azure-kv:// resolver for %q requires Azure Key Vault credentials (authenticate with Azure CLI or register an azure-kv resolver)", ref.Path)
}
