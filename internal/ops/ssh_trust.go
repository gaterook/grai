package ops

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/mask"
	"golang.org/x/crypto/ssh"
)

const maxSSHAutoTrustHops = 2

var (
	vaultMountRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*(/[A-Za-z0-9][A-Za-z0-9_.-]*)*$`)
	vaultRoleRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@+-]*$`)
)

// autoTrustHostKeyEnabled reports whether TOFU (Trust On First Use) SSH host-key auto-pinning
// is enabled. Enabled by default; disabled only when GRAI_SSH_STRICT_HOST_KEY=1/true/yes/on
// or when the connection config explicitly sets strictHostKey: true.
func autoTrustHostKeyEnabled(cfg map[string]any) bool {
	envVal := strings.ToLower(strings.TrimSpace(os.Getenv("GRAI_SSH_STRICT_HOST_KEY")))
	switch envVal {
	case "1", "true", "yes", "on":
		return false
	}
	if isStrictHostKeyFlag(cfg) {
		return false
	}
	for _, section := range []string{"sshTunnel", "jump", "connection"} {
		if sub, ok := cfg[section].(map[string]any); ok && isStrictHostKeyFlag(sub) {
			return false
		}
	}
	return true
}

func isStrictHostKeyFlag(m map[string]any) bool {
	if m == nil {
		return false
	}
	b, ok := m["strictHostKey"].(bool)
	return ok && b
}

// deepMergeMap applies an RFC 7396 JSON Merge Patch onto a deep copy of dst and returns it.
func deepMergeMap(dst, patch map[string]any) map[string]any {
	out := cloneMap(dst)
	if out == nil {
		out = make(map[string]any)
	}
	for k, v := range patch {
		if v == nil {
			delete(out, k)
			continue
		}
		if pm, ok := v.(map[string]any); ok {
			var dm map[string]any
			if existing, ok := out[k].(map[string]any); ok {
				dm = existing
			}
			out[k] = deepMergeMap(dm, pm)
			continue
		}
		out[k] = cloneJSONValue(v)
	}
	return out
}

func cloneMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = cloneJSONValue(v)
	}
	return out
}

func cloneJSONValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return cloneMap(x)
	case []any:
		cp := make([]any, len(x))
		for i, item := range x {
			cp[i] = cloneJSONValue(item)
		}
		return cp
	default:
		return v
	}
}

// hasExistingPinnedHostKey reports whether cfg ALREADY has any pinned host key or knownHosts
// entry at the exact hostKeys target path(s) modified by patch.
// Used by TOFU auto-trust to ensure an existing pinned host key is NEVER silently overwritten!
func hasExistingPinnedHostKey(cfg, patch map[string]any) bool {
	if len(cfg) == 0 || len(patch) == 0 {
		return false
	}
	var check func(cfgNode, patchNode map[string]any) bool
	check = func(cfgNode, patchNode map[string]any) bool {
		if cfgNode == nil || patchNode == nil {
			return false
		}
		for k, pv := range patchNode {
			pm, ok := pv.(map[string]any)
			if !ok {
				continue
			}
			if k == "hostKeys" {
				if existingHK, ok := cfgNode["hostKeys"].(map[string]any); ok && hostKeysHasEntries(existingHK) {
					return true
				}
				continue
			}
			if nextCfg, ok := cfgNode[k].(map[string]any); ok {
				if check(nextCfg, pm) {
					return true
				}
			}
		}
		return false
	}
	return check(cfg, patch)
}

func hostKeysHasEntries(hk map[string]any) bool {
	if hk == nil {
		return false
	}
	if pinned, ok := hk["pinned"].([]any); ok {
		for _, item := range pinned {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				return true
			}
		}
	}
	if pinnedStrs, ok := hk["pinned"].([]string); ok {
		for _, s := range pinnedStrs {
			if strings.TrimSpace(s) != "" {
				return true
			}
		}
	}
	if kh, ok := hk["knownHosts"].(string); ok && strings.TrimSpace(kh) != "" {
		return true
	}
	return false
}

func parseAutoTrustedHostKey(conf *gpp.TestConfirmation) gpp.AutoTrustedHostKey {
	if conf == nil || len(conf.Data) == 0 {
		return gpp.AutoTrustedHostKey{}
	}
	var data struct {
		Host        string `json:"host"`
		Port        int    `json:"port"`
		KeyType     string `json:"keyType"`
		Fingerprint string `json:"fingerprint"`
		Bastion     bool   `json:"bastion"`
		Tunnel      bool   `json:"tunnel"`
	}
	_ = json.Unmarshal(conf.Data, &data)
	if data.Port == 0 && data.Host != "" {
		data.Port = 22
	}
	return gpp.AutoTrustedHostKey{
		Host:        strings.TrimSpace(data.Host),
		Port:        data.Port,
		KeyType:     strings.TrimSpace(data.KeyType),
		Fingerprint: strings.TrimSpace(data.Fingerprint),
		Bastion:     data.Bastion,
		Tunnel:      data.Tunnel,
	}
}

func hasUnpinnedSSHHost(connType string, rawConfig json.RawMessage) bool {
	var cfg map[string]any
	if err := json.Unmarshal(rawConfig, &cfg); err != nil || cfg == nil {
		return false
	}
	if st, ok := cfg["sshTunnel"].(map[string]any); ok {
		if h, _ := st["host"].(string); strings.TrimSpace(h) != "" {
			hk, _ := st["hostKeys"].(map[string]any)
			if !hostKeysHasEntries(hk) {
				return true
			}
		}
	}
	t := strings.ToLower(strings.TrimSpace(connType))
	if t == "ssh" || t == "ssh-logs" {
		hk, _ := cfg["hostKeys"].(map[string]any)
		if !hostKeysHasEntries(hk) {
			return true
		}
		if jmp, ok := cfg["jump"].(map[string]any); ok {
			if h, _ := jmp["host"].(string); strings.TrimSpace(h) != "" {
				jhk, _ := jmp["hostKeys"].(map[string]any)
				if !hostKeysHasEntries(jhk) {
					return true
				}
			}
		}
	}
	return false
}

func (e *Engine) recordSSHHostKeyTrustAudit(
	ctx context.Context,
	what, connName, env, actor, reason string,
	tk gpp.AutoTrustedHostKey,
) {
	maskedHost := strings.TrimSpace(e.masker.Text(tk.Host, nil, mask.SecretsOnly).Text)
	if maskedHost == "" {
		maskedHost = "ssh-host"
	}
	port := tk.Port
	if port <= 0 {
		port = 22
	}
	target := fmt.Sprintf("%s:%d", maskedHost, port)
	changeTo := target
	if tk.KeyType != "" && tk.Fingerprint != "" {
		changeTo = fmt.Sprintf("%s (%s %s)", target, tk.KeyType, tk.Fingerprint)
	} else if tk.Fingerprint != "" {
		changeTo = fmt.Sprintf("%s (%s)", target, tk.Fingerprint)
	}
	if actor == "" {
		actor = "grai:tofu"
	}
	details := map[string]any{
		"host":        maskedHost,
		"port":        port,
		"keyType":     tk.KeyType,
		"fingerprint": tk.Fingerprint,
		"bastion":     tk.Bastion,
		"tunnel":      tk.Tunnel,
	}
	detBytes, _ := json.Marshal(details)
	scRow := &audit.SetupChangeRow{
		What:           what,
		Subject:        connName,
		ChangeFrom:     "unpinned",
		ChangeTo:       changeTo,
		Reason:         reason,
		ByActor:        actor,
		Env:            env,
		ConnectionName: connName,
		DetailsJSON:    json.RawMessage(detBytes),
	}
	_ = e.store.AppendSetupChange(ctx, scRow)
	_, _ = e.store.UpdateAuditHeadAnchor(ctx)
	e.recordSetupDetail(ctx, scRow.ID, details, "")
}

// ── HashiCorp Vault SSH CA Signing (secrets/sshCertificate) ─────────────────────────────────────

func signVaultSSHCertificate(ctx context.Context, configJSON json.RawMessage, params gpp.SecretSSHCertParams) (gpp.SecretSSHCertResult, error) {
	var root map[string]any
	_ = json.Unmarshal(configJSON, &root)

	vaultCfg := lookupConfigObjectByPointer(root, params.Field)
	mount := strings.Trim(stringFromMap(vaultCfg, "mount"), "/")
	if mount == "" {
		mount = "ssh-client-signer"
	}
	role := strings.TrimSpace(stringFromMap(vaultCfg, "role"))
	if role == "" {
		role = "gw-runbooks"
	}
	storeName := strings.TrimSpace(stringFromMap(vaultCfg, "store"))
	// A connection names its Vault; it never chooses where GRAI sends this computer's
	// VAULT_TOKEN, nor which Vault API it calls: that is always VAULT_ADDR and the SSH
	// signing endpoint of a mount and a role.
	if strings.Contains(storeName, "://") {
		return gpp.SecretSSHCertResult{}, fmt.Errorf("vault ssh ca: the Vault store %q must be a name, not an address: GRAI reaches Vault at VAULT_ADDR", storeName)
	}
	if !vaultMountRe.MatchString(mount) || len(mount) > 256 || !vaultRoleRe.MatchString(role) || len(role) > 128 {
		return gpp.SecretSSHCertResult{}, fmt.Errorf("vault ssh ca: invalid mount %q or role %q: use letters, digits, '.', '_' and '-' (a mount may have '/' between parts, a role ':', '@' and '+')", mount, role)
	}

	addr := strings.TrimRight(strings.TrimSpace(os.Getenv("VAULT_ADDR")), "/")
	token := strings.TrimSpace(os.Getenv("VAULT_TOKEN"))
	if addr == "" || token == "" {
		return gpp.SecretSSHCertResult{}, fmt.Errorf(
			"Vault SSH CA signing is not configured: set VAULT_ADDR and VAULT_TOKEN environment variables (mount=%s, role=%s, store=%q)",
			mount, role, storeName,
		)
	}
	if u, err := url.Parse(addr); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return gpp.SecretSSHCertResult{}, fmt.Errorf("vault ssh ca: VAULT_ADDR must be an http(s) address without credentials, query or fragment")
	}

	openSSHPub, err := formatPublicKeyAsOpenSSH(params.PublicKey)
	if err != nil {
		return gpp.SecretSSHCertResult{}, fmt.Errorf("vault ssh ca: invalid public key: %w", err)
	}

	ttlSecs := params.TTLSeconds
	if ttlSecs <= 0 {
		ttlSecs = 300
	}
	bodyMap := map[string]any{
		"public_key": openSSHPub,
		"cert_type":  "user",
		"ttl":        fmt.Sprintf("%ds", ttlSecs),
	}
	if strings.TrimSpace(params.Principal) != "" {
		bodyMap["valid_principals"] = strings.TrimSpace(params.Principal)
	}
	if strings.TrimSpace(params.KeyID) != "" {
		bodyMap["key_id"] = strings.TrimSpace(params.KeyID)
	}
	if len(params.Extensions) > 0 {
		bodyMap["extensions"] = params.Extensions
	}

	payloadBytes, err := json.Marshal(bodyMap)
	if err != nil {
		return gpp.SecretSSHCertResult{}, err
	}

	endpoint, err := url.JoinPath(addr, append(append([]string{"v1"}, strings.Split(mount, "/")...), "sign", role)...)
	if err != nil {
		return gpp.SecretSSHCertResult{}, fmt.Errorf("vault ssh ca: build address: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payloadBytes))
	if err != nil {
		return gpp.SecretSSHCertResult{}, fmt.Errorf("vault ssh ca: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Vault-Token", token)
	if ns := strings.TrimSpace(os.Getenv("VAULT_NAMESPACE")); ns != "" {
		req.Header.Set("X-Vault-Namespace", ns)
	}

	// Go forwards a custom header such as X-Vault-Token on a redirect to another host,
	// so GRAI follows none.
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return gpp.SecretSSHCertResult{}, fmt.Errorf("vault ssh ca: request to %s failed: %w", endpoint, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return gpp.SecretSSHCertResult{}, fmt.Errorf("vault ssh ca: read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return gpp.SecretSSHCertResult{}, fmt.Errorf("vault ssh ca: Vault returned HTTP %d for %s/sign/%s", resp.StatusCode, mount, role)
	}

	var parsed struct {
		Data struct {
			SignedKey    string `json:"signed_key"`
			SerialNumber string `json:"serial_number"`
		} `json:"data"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return gpp.SecretSSHCertResult{}, fmt.Errorf("vault ssh ca: decode response: %w", err)
	}
	certText := strings.TrimSpace(parsed.Data.SignedKey)
	if certText == "" {
		return gpp.SecretSSHCertResult{}, fmt.Errorf("vault ssh ca: Vault response missing data.signed_key")
	}

	notAfter := time.Now().UTC().Add(time.Duration(ttlSecs) * time.Second)
	if pub, _, _, _, perr := ssh.ParseAuthorizedKey([]byte(certText)); perr == nil {
		if cert, ok := pub.(*ssh.Certificate); ok && cert.ValidBefore > 0 && cert.ValidBefore != ssh.CertTimeInfinity {
			notAfter = time.Unix(int64(cert.ValidBefore), 0).UTC()
		}
	}

	return gpp.SecretSSHCertResult{
		Certificate: certText,
		Serial:      strings.TrimSpace(parsed.Data.SerialNumber),
		NotAfter:    notAfter.Format(time.RFC3339),
	}, nil
}

func formatPublicKeyAsOpenSSH(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("empty public key")
	}
	if strings.HasPrefix(trimmed, "ssh-") || strings.HasPrefix(trimmed, "ecdsa-") || strings.HasPrefix(trimmed, "sk-") {
		return trimmed, nil
	}
	der, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		der, err = base64.RawStdEncoding.DecodeString(trimmed)
		if err != nil {
			return "", fmt.Errorf("base64 decode: %w", err)
		}
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return "", fmt.Errorf("parse X.509 SPKI public key: %w", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("convert to OpenSSH public key: %w", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))), nil
}

func lookupConfigObjectByPointer(root map[string]any, ptr string) map[string]any {
	if root == nil || !strings.HasPrefix(ptr, "/") {
		return nil
	}
	var cur any = root
	for _, rawPart := range strings.Split(ptr[1:], "/") {
		part := strings.ReplaceAll(strings.ReplaceAll(rawPart, "~1", "/"), "~0", "~")
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[part]
	}
	res, _ := cur.(map[string]any)
	return res
}

func stringFromMap(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}
