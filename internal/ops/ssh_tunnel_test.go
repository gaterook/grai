package ops

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/secretimport"
	"golang.org/x/crypto/ssh"
)

func TestExtractSecretPointersAgainstRealModuleJars(t *testing.T) {
	eng := newTestEngine(t)
	rt := eng.Runtime()
	if len(rt.ByType) == 0 {
		t.Skip("no built JVM module JARs discovered")
	}

	assertHas := func(connType string, want []string, forbid []string) {
		t.Helper()
		mod, ok := rt.ByType[connType]
		if !ok {
			t.Fatalf("connector type %q not discovered in runtime JARs", connType)
		}
		got := make(map[string]bool, len(mod.SecretPointers))
		for _, p := range mod.SecretPointers {
			got[p] = true
		}
		for _, w := range want {
			if !got[w] {
				t.Errorf("%s: missing expected secret pointer %q (got: %v)", connType, w, mod.SecretPointers)
			}
		}
		for _, f := range forbid {
			if got[f] {
				t.Errorf("%s: container pointer %q must NOT be extracted as leaf secret (got: %v)", connType, f, mod.SecretPointers)
			}
		}
	}

	for _, db := range []string{"postgres", "mysql", "mongodb", "redis"} {
		assertHas(db, []string{
			"/credentials/password",
			"/sshTunnel/credentials/privateKey",
			"/sshTunnel/credentials/passphrase",
			"/sshTunnel/credentials/password",
		}, []string{"/credentials"})
	}

	assertHas("opensearch", []string{
		"/auth/secret",
		"/auth/awsCredentials/secretAccessKey",
		"/sshTunnel/credentials/privateKey",
		"/sshTunnel/credentials/passphrase",
		"/sshTunnel/credentials/password",
	}, []string{"/auth"})

	assertHas("ssh", []string{
		"/credentials/privateKey",
		"/credentials/passphrase",
		"/credentials/password",
		"/jump/credentials/privateKey",
		"/jump/credentials/passphrase",
		"/jump/credentials/password",
	}, nil)

	assertHas("http", []string{
		"/auth/token",
		"/auth/apiKey",
		"/secretHeaders/*/value",
	}, nil)
}

func TestPatchDraftTargetDisplayEgressAndRepoScanDelta(t *testing.T) {
	ctx := context.Background()
	eng, err := Open(Config{
		HomeDir:        t.TempDir(),
		DisableSandbox: true,
		CorePorts:      func() []int { return []int{51234, 51235} },
	})
	if err != nil {
		t.Fatalf("ops.Open: %v", err)
	}
	t.Cleanup(func() { _ = eng.Close(context.Background()) })

	// 1. PatchDraft merges sshTunnel while preserving imported secrets and refusing plaintext secrets.
	d, err := eng.CreateDraft(ctx, CreateDraftRequest{
		Name: "priv-pg",
		Type: "postgres",
		Env:  "dev",
		Config: map[string]any{
			"connection": map[string]any{"host": "10.128.0.2", "port": 5432, "database": "app"},
		},
	})
	if err != nil {
		t.Fatalf("CreateDraft: %v", err)
	}
	if _, err := eng.SetDraftSecretDirect(ctx, d.ID, "/credentials/password", []byte("db-pass-123"), "cli"); err != nil {
		t.Fatal(err)
	}

	// Plaintext secret inside PatchDraft must be rejected.
	if _, err := eng.PatchDraft(ctx, d.ID, map[string]any{
		"sshTunnel": map[string]any{
			"host": "bastion.example.com",
			"credentials": map[string]any{
				"method":   "password",
				"password": "plaintext-must-fail",
			},
		},
	}, true); !errors.Is(err, ErrSecretInConfig) {
		t.Fatalf("expected ErrSecretInConfig from PatchDraft, got %v", err)
	}

	// Non-secret sshTunnel patch merges cleanly and keeps /credentials/password intact!
	patched, err := eng.PatchDraft(ctx, d.ID, map[string]any{
		"sshTunnel": map[string]any{
			"host":     "bastion.example.com",
			"port":     2222,
			"username": "ops",
			"docker":   map[string]any{"mode": "cli", "network": "shop_db"},
			"credentials": map[string]any{
				"method": "privateKey",
			},
		},
	}, true)
	if err != nil {
		t.Fatalf("PatchDraft: %v", err)
	}
	if len(patched.SecretFieldsSet) != 1 || patched.SecretFieldsSet[0] != "/credentials/password" {
		t.Fatalf("expected existing draft secrets preserved after PatchDraft, got %v", patched.SecretFieldsSet)
	}

	// 2. Target display shows " via <sshTunnel.host>:<port> (docker:<network>)" and jump bastion!
	cfgBytes, _ := json.Marshal(patched.Config)
	_, target := extractHostTarget(cfgBytes)
	if !strings.Contains(target, "10.128.0.2:5432/app via bastion.example.com:2222 (docker:shop_db)") {
		t.Fatalf("unexpected tunnel target display: %q", target)
	}
	jumpCfg, _ := json.Marshal(map[string]any{
		"connection": map[string]any{"host": "app-01.internal", "port": 22},
		"jump":       map[string]any{"host": "jump.example.com", "port": 2200},
	})
	_, jumpTarget := extractHostTarget(jumpCfg)
	if jumpTarget != "app-01.internal:22 via jump.example.com:2200" {
		t.Fatalf("unexpected jump target display: %q", jumpTarget)
	}

	// 3. EgressGrant includes CorePorts and sshTunnel/jump/proxy hosts!
	grant := eng.egressGrantFor(gpp.ConnectionConfig{
		Env:    gpp.EnvDev,
		Config: cfgBytes,
	})
	if len(grant.CorePorts) != 2 || grant.CorePorts[0] != 51234 || grant.CorePorts[1] != 51235 {
		t.Fatalf("expected real CorePorts in EgressGrant, got %v", grant.CorePorts)
	}
	hasBastionHost := false
	hasBastionTCP := false
	for _, h := range grant.Hosts {
		if h == "bastion.example.com" {
			hasBastionHost = true
		}
	}
	for _, tp := range grant.TCP {
		if tp == "bastion.example.com:2222" {
			hasBastionTCP = true
		}
	}
	if !hasBastionHost || !hasBastionTCP {
		t.Fatalf("expected bastion host & TCP port in EgressGrant, got hosts=%v tcp=%v", grant.Hosts, grant.TCP)
	}

	// 4. ScanRepo delta marks already-configured vs missing services and returns QuickActions!
	commitRes, err := eng.CommitDraft(ctx, CommitDraftRequest{DraftID: d.ID, DirectHuman: true, Actor: "test"})
	if err != nil || commitRes.Status != "committed" {
		t.Fatalf("commit priv-pg: err=%v res=%+v", err, commitRes)
	}

	repo := t.TempDir()
	dotEnv := "DATABASE_URL=postgres://u:SecretPG1!@10.128.0.2:5432/app\nREDIS_URL=redis://:SecretRed2!@10.128.0.3:6379/0\n"
	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte(dotEnv), 0o600); err != nil {
		t.Fatal(err)
	}
	scanRes, err := eng.ScanRepo(repo)
	if err != nil {
		t.Fatalf("ScanRepo: %v", err)
	}
	if scanRes.ConfiguredCount != 1 || scanRes.UnconfiguredCount != 1 {
		t.Fatalf("expected 1 configured + 1 unconfigured, got configured=%d unconfigured=%d connectors=%+v",
			scanRes.ConfiguredCount, scanRes.UnconfiguredCount, scanRes.Connectors)
	}
	if len(scanRes.MissingConnectors) != 1 || len(scanRes.QuickActions) == 0 {
		t.Fatalf("expected 1 missing connector and QuickActions, got missing=%v actions=%+v",
			scanRes.MissingConnectors, scanRes.QuickActions)
	}
	var foundPGConfigured, foundRedisMissing bool
	for _, dc := range scanRes.Connectors {
		if dc.Type == "postgres" && dc.AlreadyConfigured && dc.MatchedConnection == "priv-pg" {
			foundPGConfigured = true
		}
		if dc.Type == "redis" && !dc.AlreadyConfigured && dc.MatchedConnection == "" {
			foundRedisMissing = true
		}
	}
	if !foundPGConfigured || !foundRedisMissing {
		t.Fatalf("unexpected repo scan delta: %+v", scanRes.Connectors)
	}
}

func TestVaultSSHCACertificateSigning(t *testing.T) {
	// Generate CA signer + ephemeral client keypair.
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatal(err)
	}
	cliPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spkiDER, err := x509.MarshalPKIXPublicKey(cliPub)
	if err != nil {
		t.Fatal(err)
	}
	spkiB64 := base64.StdEncoding.EncodeToString(spkiDER)

	// Missing Vault config produces clean actionable error.
	t.Setenv("VAULT_ADDR", "")
	t.Setenv("VAULT_TOKEN", "")
	cfgJSON := json.RawMessage(`{"credentials":{"method":"vaultSshCa","vault":{"store":"vault-dev","mount":"ssh-client-signer","role":"gw-runbooks"}}}`)
	if _, err := signVaultSSHCertificate(context.Background(), cfgJSON, gpp.SecretSSHCertParams{
		Field: "/credentials/vault", PublicKey: spkiB64, Algorithm: "Ed25519", Principal: "deploy", TTLSeconds: 300,
	}); err == nil || !strings.Contains(err.Error(), "VAULT_ADDR") {
		t.Fatalf("expected actionable VAULT_ADDR error when unconfigured, got %v", err)
	}

	var gotReq map[string]any
	vaultSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/ssh-client-signer/sign/gw-runbooks" || r.Header.Get("X-Vault-Token") != "hvs.ssh-ca-tok" {
			http.Error(w, "unauthorized", http.StatusForbidden)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&gotReq)
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(fmt.Sprint(gotReq["public_key"])))
		if err != nil {
			http.Error(w, "bad public_key: "+err.Error(), http.StatusBadRequest)
			return
		}
		now := time.Now().UTC()
		cert := &ssh.Certificate{
			Key:             pub,
			Serial:          0xabc123,
			CertType:        ssh.UserCert,
			KeyId:           fmt.Sprint(gotReq["key_id"]),
			ValidPrincipals: []string{fmt.Sprint(gotReq["valid_principals"])},
			ValidAfter:      uint64(now.Add(-10 * time.Second).Unix()),
			ValidBefore:     uint64(now.Add(5 * time.Minute).Unix()),
		}
		if err := cert.SignCert(rand.Reader, caSigner); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		signedLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"signed_key":    signedLine,
				"serial_number": "abc123",
			},
		})
	}))
	defer vaultSrv.Close()

	t.Setenv("VAULT_ADDR", vaultSrv.URL)
	t.Setenv("VAULT_TOKEN", "hvs.ssh-ca-tok")

	res, err := signVaultSSHCertificate(context.Background(), cfgJSON, gpp.SecretSSHCertParams{
		Field:      "/credentials/vault",
		PublicKey:  spkiB64,
		Algorithm:  "Ed25519",
		Principal:  "deploy",
		TTLSeconds: 300,
		KeyID:      "gw:prod-vm:ap_1234",
		Extensions: map[string]string{"permit-port-forwarding": ""},
	})
	if err != nil {
		t.Fatalf("signVaultSSHCertificate: %v", err)
	}
	if !strings.HasPrefix(res.Certificate, "ssh-ed25519-cert-v01@openssh.com ") || res.Serial != "abc123" || res.NotAfter == "" {
		t.Fatalf("unexpected signed cert result: %+v", res)
	}
	if gotReq["key_id"] != "gw:prod-vm:ap_1234" || gotReq["valid_principals"] != "deploy" {
		t.Fatalf("unexpected Vault sign request payload: %+v", gotReq)
	}

	// Vault's answer cannot redirect this computer's VAULT_TOKEN to another server.
	var leaked atomic.Bool
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "" {
			leaked.Store(true)
		}
		http.Error(w, "no", http.StatusForbidden)
	}))
	defer elsewhere.Close()
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirecting.Close()
	t.Setenv("VAULT_ADDR", redirecting.URL)
	if _, err := signVaultSSHCertificate(context.Background(), cfgJSON, gpp.SecretSSHCertParams{
		Field: "/credentials/vault", PublicKey: spkiB64, Algorithm: "Ed25519", Principal: "deploy", TTLSeconds: 300,
	}); err == nil || leaked.Load() {
		t.Fatalf("expected the redirect to be refused without sending the token on, got err=%v leaked=%v", err, leaked.Load())
	}
	t.Setenv("VAULT_ADDR", vaultSrv.URL)

	// A connection cannot choose where this computer's VAULT_TOKEN goes, nor which Vault
	// API GRAI calls with it.
	for name, cfg := range map[string]string{
		"store address":  `{"credentials":{"method":"vaultSshCa","vault":{"store":"https://elsewhere.example","mount":"ssh-client-signer","role":"gw-runbooks"}}}`,
		"mount query":    `{"credentials":{"method":"vaultSshCa","vault":{"store":"vault-dev","mount":"sys/seal?x=","role":"gw-runbooks"}}}`,
		"mount dot-dot":  `{"credentials":{"method":"vaultSshCa","vault":{"store":"vault-dev","mount":"ssh/../sys","role":"gw-runbooks"}}}`,
		"role traversal": `{"credentials":{"method":"vaultSshCa","vault":{"store":"vault-dev","mount":"ssh-client-signer","role":"../../sys/seal"}}}`,
	} {
		gotReq = nil
		if _, err := signVaultSSHCertificate(context.Background(), json.RawMessage(cfg), gpp.SecretSSHCertParams{
			Field: "/credentials/vault", PublicKey: spkiB64, Algorithm: "Ed25519", Principal: "deploy", TTLSeconds: 300,
		}); err == nil || gotReq != nil {
			t.Fatalf("%s: expected GRAI to refuse before calling Vault, got err=%v request=%v", name, err, gotReq)
		}
	}
}

// ── Live End-to-End SSH Tunnel Test (Real JVM redis-2.1.1.jar + In-Process SSH + Mock RESP Redis) ──

func TestLiveEndToEndSSHTunnelWithTOFUAutoTrustAndStrictMode(t *testing.T) {
	eng := newTestEngine(t)
	if eng.javaPath == "" || eng.Runtime().PluginHostJar == "" {
		t.Skip("Java 25+ or plugin-host.jar unavailable")
	}
	if _, ok := eng.Runtime().ByType["redis"]; !ok {
		t.Skip("redis-2.1.1.jar unavailable")
	}

	testRedisSSHTunnel(t, eng)
}

func TestPackagedConnectorsRedisSSHTunnel(t *testing.T) {
	root := os.Getenv("GRAI_TEST_PACKAGE_DIR")
	a, ok := packages.Release().Driver("redis")
	if root == "" || !ok || a.Platform == "" {
		t.Skip("requires packaged Go Redis worker")
	}
	server := httptest.NewServer(http.FileServer(http.Dir(root)))
	defer server.Close()
	t.Setenv("GRAI_BASE_URL", server.URL)
	t.Setenv("GRAI_RUNTIME_DIR", "")
	eng, err := Open(Config{HomeDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(context.Background())
	testRedisSSHTunnel(t, eng)
}

func testRedisSSHTunnel(t *testing.T, eng *Engine) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	// 1. Start a local in-process mock RESP2 Redis server.
	redisPort, stopRedis := startMockRESPServer(t)
	defer stopRedis()

	// 2. Generate Ed25519 client keypair (PEM PKCS#8 written to disk for grai secret import)
	//    and start a real in-process Go SSH server accepting Ed25519 pubkey auth + direct-tcpip forwarding.
	clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientSSHPub, err := ssh.NewPublicKey(clientPub)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8Bytes, err := x509.MarshalPKCS8PrivateKey(clientPriv)
	if err != nil {
		t.Fatal(err)
	}
	clientKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8Bytes})
	keyFilePath := filepath.Join(t.TempDir(), "tunnel_ed25519.pem")
	if err := os.WriteFile(keyFilePath, clientKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	sshSrv := startMockTunnelSSHServer(t, "tunnel", clientSSHPub)
	defer sshSrv.Close()

	// 3. Stage a Redis draft configured to reach 127.0.0.1:<redisPort> through our SSH tunnel (NO pinned hostKeys!).
	draft, err := eng.CreateDraft(ctx, CreateDraftRequest{
		Name: "tunneled-redis-dev",
		Type: "redis",
		Env:  "dev",
		Config: map[string]any{
			"connection": map[string]any{
				"host": "127.0.0.1",
				"port": redisPort,
				"tls":  false,
			},
			"sshTunnel": map[string]any{
				"host":     "127.0.0.1",
				"port":     sshSrv.Port,
				"username": "tunnel",
				"credentials": map[string]any{
					"method": "privateKey",
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("CreateDraft tunneled-redis-dev: %v", err)
	}

	// 4. Import the Ed25519 PEM private key via ImportDraftSecret (--from-file ... --whole --field /sshTunnel/credentials/privateKey).
	impRes, err := eng.ImportDraftSecret(ctx, ImportDraftSecretRequest{
		DraftID:      draft.ID,
		Field:        "/sshTunnel/credentials/privateKey",
		FromFile:     keyFilePath,
		SelectorType: secretimport.SelectorWhole,
	})
	if err != nil {
		t.Fatalf("ImportDraftSecret privateKey: %v", err)
	}
	if len(impRes.SecretFieldsSet) != 1 || impRes.SecretFieldsSet[0] != "/sshTunnel/credentials/privateKey" {
		t.Fatalf("expected /sshTunnel/credentials/privateKey stored, got %v", impRes.SecretFieldsSet)
	}

	// 5. Call TestDraft -> TOFU auto-trust MUST automatically pin the SSH host key, log audit row, re-test, and succeed on the VERY FIRST call!
	testRes, err := eng.TestDraft(ctx, draft.ID)
	if err != nil {
		t.Fatalf("TestDraft over SSH tunnel: %v", err)
	}
	if !testRes.OK {
		t.Fatalf("expected TestDraft over SSH tunnel to succeed via TOFU auto-trust, got err=%+v confirm=%+v checks=%+v pins=%d forwards=%d",
			testRes.Error, testRes.NeedsConfirmation, testRes.Checks, len(testRes.AutoTrustedHostKeys), sshSrv.ForwardCount())
	}
	if len(testRes.AutoTrustedHostKeys) != 1 {
		t.Fatalf("expected 1 auto-trusted SSH host key, got %+v", testRes.AutoTrustedHostKeys)
	}
	if logs := eng.ConnectionLogs(0); len(logs) != 1 || logs[0].Code != "OK" || logs[0].SSH != "" {
		t.Fatalf("expected one completed Redis test across TOFU retries, got %+v", logs)
	}
	tk := testRes.AutoTrustedHostKeys[0]
	if tk.Host != "127.0.0.1" || tk.Port != sshSrv.Port || tk.Fingerprint == "" {
		t.Fatalf("unexpected autoTrustedHostKey metadata: %+v", tk)
	}
	if sshSrv.ForwardCount() == 0 {
		t.Fatalf("expected traffic to traverse SSH direct-tcpip tunnel, got 0 forwarded channels")
	}

	// Verify ssh_host_key_auto_trusted was recorded in setup_changes audit trail and chain is VALID!
	changes, err := eng.Store().ListSetupChanges(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	foundTrustAudit := false
	for _, ch := range changes {
		if ch.What == "ssh_host_key_auto_trusted" && ch.ConnectionName == "tunneled-redis-dev" && strings.Contains(ch.ChangeTo, tk.Fingerprint) {
			foundTrustAudit = true
			break
		}
	}
	if !foundTrustAudit {
		t.Fatalf("expected ssh_host_key_auto_trusted audit entry with fingerprint %q, got %+v", tk.Fingerprint, changes)
	}
	chain, err := eng.VerifyAuditChain(ctx)
	if err != nil || !chain.Valid {
		t.Fatalf("expected valid audit chain after TOFU auto-trust, got err=%v chain=%+v", err, chain)
	}

	// 6. Commit the connection and execute live read commands (redis_info & redis_get) through the SSH tunnel!
	commitRes, err := eng.CommitDraft(ctx, CommitDraftRequest{
		DraftID:     draft.ID,
		DirectHuman: true,
		Actor:       "test-user",
	})
	if err != nil || commitRes.Status != "committed" || commitRes.Connection == nil {
		t.Fatalf("CommitDraft tunneled-redis-dev: err=%v res=%+v", err, commitRes)
	}
	wantVia := fmt.Sprintf(" via 127.0.0.1:%d", sshSrv.Port)
	if !strings.Contains(commitRes.Connection.Target, wantVia) {
		t.Fatalf("expected connection target to include %q, got %q", wantVia, commitRes.Connection.Target)
	}

	beforeCalls := sshSrv.ForwardCount()
	infoResp, err := eng.CallTool(ctx, ToolCallRequest{
		ClientName:   "codex",
		Connection:   "tunneled-redis-dev",
		ToolName:     "redis_info",
		Arguments:    json.RawMessage(`{"connection":"tunneled-redis-dev","sections":["server"]}`),
		ReadOnlyCall: true,
	})
	if err != nil {
		t.Fatalf("CallTool redis_info over SSH tunnel: %v", err)
	}
	if infoResp.Status != "ok" || infoResp.Result == nil || infoResp.Result.IsError {
		t.Fatalf("expected ok redis_info over SSH tunnel, got %+v", infoResp)
	}
	infoJSON, _ := json.Marshal(infoResp.Result)
	if !strings.Contains(string(infoJSON), "7.2.4") {
		t.Fatalf("expected mock Redis version 7.2.4 in redis_info result, got %s", string(infoJSON))
	}

	getResp, err := eng.CallTool(ctx, ToolCallRequest{
		ClientName:   "codex",
		Connection:   "tunneled-redis-dev",
		ToolName:     "redis_get",
		Arguments:    json.RawMessage(`{"connection":"tunneled-redis-dev","key":"tunnel:hello"}`),
		ReadOnlyCall: true,
	})
	if err != nil || getResp.Status != "ok" || getResp.Result == nil || getResp.Result.IsError {
		t.Fatalf("expected ok redis_get over SSH tunnel, got err=%v resp=%+v", err, getResp)
	}
	getJSON, _ := json.Marshal(getResp.Result)
	if !strings.Contains(string(getJSON), "hello-via-ssh-tun") {
		t.Fatalf("expected hello-via-ssh-tun in redis_get result, got %s", string(getJSON))
	}
	t.Logf("Live SSH tunnel verified! direct-tcpip forwards before=%d after=%d, fingerprint=%s", beforeCalls, sshSrv.ForwardCount(), tk.Fingerprint)

	// 7. Verify strict mode (GRAI_SSH_STRICT_HOST_KEY=1) does NOT auto-trust and surfaces needsConfirmation!
	t.Setenv("GRAI_SSH_STRICT_HOST_KEY", "1")
	strictDraft, err := eng.CreateDraft(ctx, CreateDraftRequest{
		Name: "strict-redis-dev",
		Type: "redis",
		Env:  "dev",
		Config: map[string]any{
			"connection": map[string]any{"host": "127.0.0.1", "port": redisPort, "tls": false},
			"sshTunnel": map[string]any{
				"host":        "127.0.0.1",
				"port":        sshSrv.Port,
				"username":    "tunnel",
				"credentials": map[string]any{"method": "privateKey"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.ImportDraftSecret(ctx, ImportDraftSecretRequest{
		DraftID: strictDraft.ID, Field: "/sshTunnel/credentials/privateKey", FromFile: keyFilePath, SelectorType: secretimport.SelectorWhole,
	}); err != nil {
		t.Fatal(err)
	}
	strictRes, err := eng.TestDraft(ctx, strictDraft.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strictRes.OK || strictRes.NeedsConfirmation == nil || strictRes.NeedsConfirmation.Kind != "host-key" || len(strictRes.AutoTrustedHostKeys) != 0 {
		t.Fatalf("expected strict mode to require host-key confirmation without auto-trusting, got %+v", strictRes)
	}
	// The CLI has this computer but decides nothing for the person: its trust request is ignored.
	cliRes, err := eng.TestDraftWithOptions(ctx, strictDraft.ID, DraftTestOptions{UsesThisComputer: true, ForceTrust: true})
	if err != nil || cliRes.OK || cliRes.NeedsConfirmation == nil || len(cliRes.AutoTrustedHostKeys) != 0 {
		t.Fatalf("SECURITY FAILURE: a caller that does not decide for the person trusted a host key: err=%v res=%+v", err, cliRes)
	}
	// The person's explicit trust (forceTrust=true) pins and succeeds even in strict mode!
	trustedRes, err := eng.TestDraftWithOptions(ctx, strictDraft.ID, DraftTestOptions{ByPerson: true, ForceTrust: true})
	if err != nil || !trustedRes.OK || len(trustedRes.AutoTrustedHostKeys) != 1 {
		t.Fatalf("expected explicit forceTrust to pin host key and succeed, got err=%v res=%+v", err, trustedRes)
	}

	// 8. Verify a DIFFERENT already-pinned host key is NEVER silently overwritten (MITM protection)!
	t.Setenv("GRAI_SSH_STRICT_HOST_KEY", "")
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	otherSSHPub, _ := ssh.NewPublicKey(otherPub)
	wrongPinnedLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(otherSSHPub)))

	conflictDraft, err := eng.CreateDraft(ctx, CreateDraftRequest{
		// The person pinned a key in GRAI's page earlier.
		ByPerson: true,
		Name:     "conflict-redis-dev",
		Type:     "redis",
		Env:      "dev",
		Config: map[string]any{
			"connection": map[string]any{"host": "127.0.0.1", "port": redisPort, "tls": false},
			"sshTunnel": map[string]any{
				"host":        "127.0.0.1",
				"port":        sshSrv.Port,
				"username":    "tunnel",
				"credentials": map[string]any{"method": "privateKey"},
				"hostKeys":    map[string]any{"pinned": []any{wrongPinnedLine}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.ImportDraftSecret(ctx, ImportDraftSecretRequest{
		DraftID: conflictDraft.ID, Field: "/sshTunnel/credentials/privateKey", FromFile: keyFilePath, SelectorType: secretimport.SelectorWhole,
	}); err != nil {
		t.Fatal(err)
	}
	conflictRes, err := eng.TestDraft(ctx, conflictDraft.ID)
	if err != nil {
		t.Fatal(err)
	}
	if conflictRes.OK || len(conflictRes.AutoTrustedHostKeys) != 0 {
		t.Fatalf("SECURITY FAILURE: conflicting pinned SSH host key must NEVER be silently auto-trusted, got %+v", conflictRes)
	}
}

// ── In-Process Mock SSH Server (Ed25519 Pubkey Auth + direct-tcpip Forwarding) ──────────────────

type mockTunnelSSHServer struct {
	Port     int
	ln       net.Listener
	forwards atomic.Int64
	mu       sync.Mutex
	targets  []string
	conns    map[net.Conn]struct{}
	wg       sync.WaitGroup
}

func startMockTunnelSSHServer(t *testing.T, wantUser string, wantClientPub ssh.PublicKey) *mockTunnelSSHServer {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}

	wantAuthorized := bytes.TrimSpace(ssh.MarshalAuthorizedKey(wantClientPub))
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(meta ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() != wantUser {
				return nil, fmt.Errorf("unexpected user %q", meta.User())
			}
			gotAuthorized := bytes.TrimSpace(ssh.MarshalAuthorizedKey(pub))
			if !bytes.Equal(gotAuthorized, wantAuthorized) {
				return nil, errors.New("public key rejected")
			}
			return &ssh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &mockTunnelSSHServer{
		Port:  ln.Addr().(*net.TCPAddr).Port,
		ln:    ln,
		conns: make(map[net.Conn]struct{}),
	}

	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		for {
			rawConn, err := ln.Accept()
			if err != nil {
				return
			}
			srv.mu.Lock()
			srv.conns[rawConn] = struct{}{}
			srv.mu.Unlock()
			srv.wg.Add(1)
			go func(c net.Conn) {
				defer srv.wg.Done()
				defer func() {
					srv.mu.Lock()
					delete(srv.conns, c)
					srv.mu.Unlock()
					_ = c.Close()
				}()
				sshConn, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sshConn.Close()
				go ssh.DiscardRequests(reqs)
				for newChan := range chans {
					if newChan.ChannelType() != "direct-tcpip" {
						_ = newChan.Reject(ssh.UnknownChannelType, "only direct-tcpip supported")
						continue
					}
					var payload struct {
						DestHost string
						DestPort uint32
						OrigHost string
						OrigPort uint32
					}
					if err := ssh.Unmarshal(newChan.ExtraData(), &payload); err != nil {
						_ = newChan.Reject(ssh.Prohibited, "bad direct-tcpip payload")
						continue
					}
					destAddr := net.JoinHostPort(payload.DestHost, strconv.Itoa(int(payload.DestPort)))
					targetConn, derr := net.DialTimeout("tcp", destAddr, 5*time.Second)
					if derr != nil {
						_ = newChan.Reject(ssh.ConnectionFailed, derr.Error())
						continue
					}
					ch, chanReqs, aerr := newChan.Accept()
					if aerr != nil {
						_ = targetConn.Close()
						continue
					}
					srv.forwards.Add(1)
					srv.mu.Lock()
					srv.targets = append(srv.targets, destAddr)
					srv.conns[targetConn] = struct{}{}
					srv.mu.Unlock()
					go ssh.DiscardRequests(chanReqs)
					go func() {
						defer ch.Close()
						defer func() {
							srv.mu.Lock()
							delete(srv.conns, targetConn)
							srv.mu.Unlock()
							_ = targetConn.Close()
						}()
						done := make(chan struct{}, 2)
						go func() { _, _ = io.Copy(targetConn, ch); done <- struct{}{} }()
						go func() { _, _ = io.Copy(ch, targetConn); done <- struct{}{} }()
						<-done
					}()
				}
			}(rawConn)
		}
	}()
	return srv
}

func (s *mockTunnelSSHServer) ForwardCount() int64 { return s.forwards.Load() }

func (s *mockTunnelSSHServer) Close() {
	_ = s.ln.Close()
	s.mu.Lock()
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// ── In-Process Mock RESP2 Redis Server ──────────────────────────────────────────────────────────

func startMockRESPServer(t *testing.T) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	var mu sync.Mutex
	conns := make(map[net.Conn]struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns[c] = struct{}{}
			mu.Unlock()
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer func() {
					mu.Lock()
					delete(conns, conn)
					mu.Unlock()
					_ = conn.Close()
				}()
				serveMockRESPConn(conn)
			}(c)
		}
	}()
	return port, func() {
		_ = ln.Close()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	}
}

func serveMockRESPConn(conn net.Conn) {
	r := bufio.NewReader(conn)
	w := bufio.NewWriter(conn)
	for {
		args, err := readRESPCommand(r)
		if err != nil || len(args) == 0 {
			return
		}
		cmd := strings.ToUpper(args[0])
		switch cmd {
		case "PING":
			_, _ = w.WriteString("+PONG\r\n")
		case "HELLO":
			_, _ = w.WriteString("*14\r\n$6\r\nserver\r\n$5\r\nredis\r\n$7\r\nversion\r\n$5\r\n7.2.4\r\n$5\r\nproto\r\n:2\r\n$2\r\nid\r\n:1\r\n$4\r\nmode\r\n$10\r\nstandalone\r\n$4\r\nrole\r\n$6\r\nmaster\r\n$7\r\nmodules\r\n*0\r\n")
		case "AUTH", "SELECT", "CLIENT":
			_, _ = w.WriteString("+OK\r\n")
		case "INFO":
			infoBody := "# Server\r\nredis_version:7.2.4\r\nos:Linux 6.8.0 aarch64\r\n# Keyspace\r\ndb0:keys=1,expires=0,avg_ttl=0\r\n"
			_, _ = fmt.Fprintf(w, "$%d\r\n%s\r\n", len(infoBody), infoBody)
		case "DBSIZE":
			_, _ = w.WriteString(":1\r\n")
		case "TYPE":
			if len(args) >= 2 && args[1] == "tunnel:hello" {
				_, _ = w.WriteString("+string\r\n")
			} else {
				_, _ = w.WriteString("+none\r\n")
			}
		case "PTTL":
			_, _ = w.WriteString(":-1\r\n")
		case "STRLEN":
			_, _ = w.WriteString(":17\r\n")
		case "GET", "GETRANGE":
			val := "hello-via-ssh-tun"
			_, _ = fmt.Fprintf(w, "$%d\r\n%s\r\n", len(val), val)
		case "SET":
			// Probe runs `SET gw:probe:... 1 NX XX` -> nil bulk string means read-write probe ran without creating key.
			_, _ = w.WriteString("$-1\r\n")
		case "ACL", "CONFIG":
			_, _ = w.WriteString("-NOPERM this user has no permissions to run the command\r\n")
		case "COMMAND":
			_, _ = w.WriteString("*0\r\n")
		case "QUIT":
			_, _ = w.WriteString("+OK\r\n")
			_ = w.Flush()
			return
		default:
			_, _ = fmt.Fprintf(w, "-ERR unknown command '%s'\r\n", cmd)
		}
		if err := w.Flush(); err != nil {
			return
		}
	}
}

func readRESPCommand(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return nil, nil
	}
	if !strings.HasPrefix(line, "*") {
		return strings.Fields(line), nil
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil || n <= 0 {
		return nil, err
	}
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		hdr = strings.TrimRight(hdr, "\r\n")
		if !strings.HasPrefix(hdr, "$") {
			out = append(out, hdr)
			continue
		}
		sz, err := strconv.Atoi(hdr[1:])
		if err != nil || sz < 0 {
			out = append(out, "")
			continue
		}
		buf := make([]byte, sz+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		out = append(out, string(buf[:sz]))
	}
	return out, nil
}
