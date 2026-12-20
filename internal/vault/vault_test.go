package vault

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestOpenCreatesSecureFilesAndReopens(t *testing.T) {
	home := t.TempDir()
	v, err := OpenWithOptions(home, OpenOptions{DisableOSKeystore: true})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer v.Close()

	vaultDir := filepath.Join(home, "vault")
	di, err := os.Stat(vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && di.Mode().Perm() != 0o700 {
		t.Fatalf("vault dir perm = %04o, want 0700", di.Mode().Perm())
	}

	for _, name := range []string{"master.key", "keyring.json"} {
		fi, err := os.Stat(filepath.Join(vaultDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s perm = %04o, want 0600", name, fi.Mode().Perm())
		}
	}

	meta := v.Keyring()
	if meta.FormatVersion != FormatVersion || meta.Mode != "file" || meta.KeyProtection != ProtectionFile || meta.Generation != 1 || meta.VaultID == "" {
		t.Fatalf("unexpected keyring meta: %+v", meta)
	}

	genMAC, err := v.GenerationMAC()
	if err != nil || !v.VerifyGenerationMAC(genMAC) {
		t.Fatalf("generation MAC verify failed: err=%v mac=%q", err, genMAC)
	}

	ct, err := v.EncryptSecretFor(ConnectionSecret("cn_1"), "/credentials/password", 1, []byte("super-secret-value"))
	if err != nil {
		t.Fatal(err)
	}

	// Re-open from disk and decrypt.
	v2, err := OpenWithOptions(home, OpenOptions{DisableOSKeystore: true})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer v2.Close()

	if v2.Keyring().VaultID != meta.VaultID {
		t.Fatalf("reopened vaultId mismatch: %q vs %q", v2.Keyring().VaultID, meta.VaultID)
	}
	if !v2.VerifyGenerationMAC(genMAC) {
		t.Fatal("reopened vault failed to verify generation MAC")
	}
	pt, err := v2.DecryptSecretFor(ConnectionSecret("cn_1"), "/credentials/password", 1, ct)
	if err != nil {
		t.Fatalf("decrypt after reopen: %v", err)
	}
	if string(pt) != "super-secret-value" {
		t.Fatalf("got %q, want %q", pt, "super-secret-value")
	}
}

// V-04 part 3: a ciphertext opens only in the slot it was written for: its owner's kind
// and id, its field and its version.
func TestSecretAADTamperDetection(t *testing.T) {
	v, err := OpenWithOptions(t.TempDir(), OpenOptions{DisableOSKeystore: true})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	prod := ConnectionSecret("cn_prod")
	ct, err := v.EncryptSecretFor(prod, "/credentials/password", 2, []byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := v.DecryptSecretFor(prod, "/credentials/password", 2, ct); err != nil || string(pt) != "hunter2" {
		t.Fatalf("own slot: %q %v", pt, err)
	}
	for name, try := range map[string]func() ([]byte, error){
		"version": func() ([]byte, error) { return v.DecryptSecretFor(prod, "/credentials/password", 1, ct) },
		"connection": func() ([]byte, error) {
			return v.DecryptSecretFor(ConnectionSecret("cn_dev"), "/credentials/password", 2, ct)
		},
		"field": func() ([]byte, error) { return v.DecryptSecretFor(prod, "/auth/token", 2, ct) },
		"draft of that id": func() ([]byte, error) {
			return v.DecryptSecretFor(DraftSecret("cn_prod"), "/credentials/password", 2, ct)
		},
		"legacy row id": func() ([]byte, error) { return v.DecryptLegacySecret("cn_prod:/credentials/password", 2, ct) },
	} {
		if _, err := try(); !errors.Is(err, ErrDecryptFailed) {
			t.Errorf("another %s opened the secret: %v", name, err)
		}
	}
	tampered := append([]byte(nil), ct...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := v.DecryptSecretFor(prod, "/credentials/password", 2, tampered); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on tampered tag, got %v", err)
	}
	for name, o := range map[string]SecretOwner{"kind": {Kind: "endpoint", ID: "ep_1"}, "id": {Kind: SecretOwnerConnection}} {
		if _, err := v.EncryptSecretFor(o, "/credentials/password", 1, []byte("x")); err == nil {
			t.Errorf("an owner without a valid %s was accepted", name)
		}
	}
	if _, err := v.EncryptSecretFor(prod, "", 1, []byte("x")); err == nil {
		t.Error("a secret without a field was accepted")
	}
	if _, err := v.EncryptSecretFor(prod, "/credentials/password", 0, []byte("x")); err == nil {
		t.Error("a secret without a version was accepted")
	}
}

// A ciphertext of an earlier release opens only through the legacy decrypt, under the
// row id it was written with.
func TestLegacySecretDecrypt(t *testing.T) {
	v, err := OpenWithOptions(t.TempDir(), OpenOptions{DisableOSKeystore: true})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	aad, err := legacySecretAAD("cn_1:/credentials/password", 3)
	if err != nil || string(aad) != "secret:cn_1:/credentials/password:v3" {
		t.Fatalf("legacy AAD %q %v", aad, err)
	}
	ct, err := v.sealSecret(aad, []byte("old"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := v.DecryptLegacySecret("cn_1:/credentials/password", 3, ct); err != nil || string(pt) != "old" {
		t.Fatalf("legacy decrypt: %q %v", pt, err)
	}
	if _, err := v.DecryptLegacySecret("cn_2:/credentials/password", 3, ct); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("legacy decrypt under another id: %v", err)
	}
	if _, err := v.DecryptSecretFor(ConnectionSecret("cn_1"), "/credentials/password", 3, ct); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("a legacy ciphertext opened for its slot: %v", err)
	}
}

func TestSymlinkAndPermissionRejection(t *testing.T) {
	// 1. Reject symlink vault directory.
	base := t.TempDir()
	target := t.TempDir()
	if err := os.Symlink(target, filepath.Join(base, "vault")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(base); !errors.Is(err, ErrSymlink) {
		t.Fatalf("expected ErrSymlink for symlinked vault dir, got %v", err)
	}

	// 2. Reject insecure vault dir permissions (Unix).
	home2 := t.TempDir()
	v2, err := OpenWithOptions(home2, OpenOptions{DisableOSKeystore: true})
	if err != nil {
		t.Fatal(err)
	}
	v2.Close()
	if runtime.GOOS != "windows" {
		if err := os.Chmod(filepath.Join(home2, "vault"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenWithOptions(home2, OpenOptions{DisableOSKeystore: true}); !errors.Is(err, ErrBadPermissions) {
			t.Fatalf("expected ErrBadPermissions for 0755 vault dir, got %v", err)
		}
		_ = os.Chmod(filepath.Join(home2, "vault"), 0o700)

		// 3. Reject insecure master.key permissions.
		if err := os.Chmod(filepath.Join(home2, "vault", "master.key"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenWithOptions(home2, OpenOptions{DisableOSKeystore: true}); !errors.Is(err, ErrBadPermissions) {
			t.Fatalf("expected ErrBadPermissions for 0644 master.key, got %v", err)
		}
		_ = os.Chmod(filepath.Join(home2, "vault", "master.key"), 0o600)
	}

	// 4. Reject symlinked master.key.
	realKey := filepath.Join(t.TempDir(), "real.key")
	_ = os.WriteFile(realKey, make([]byte, 32), 0o600)
	_ = os.Remove(filepath.Join(home2, "vault", "master.key"))
	if err := os.Symlink(realKey, filepath.Join(home2, "vault", "master.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWithOptions(home2, OpenOptions{DisableOSKeystore: true}); !errors.Is(err, ErrSymlink) {
		t.Fatalf("expected ErrSymlink for symlinked master.key, got %v", err)
	}
}

func TestRowMACAndAuditHeadMAC(t *testing.T) {
	v, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	data := []byte(`{"id":"c1","name":"prod"}`)
	mac := v.RowMAC("connection", data)
	if !v.VerifyRowMAC("connection", data, mac) {
		t.Fatal("VerifyRowMAC failed for valid MAC")
	}
	if v.VerifyRowMAC("approval", data, mac) {
		t.Fatal("VerifyRowMAC accepted wrong purpose")
	}
	if v.VerifyRowMAC("connection", []byte(`{"id":"c1","name":"dev"}`), mac) {
		t.Fatal("VerifyRowMAC accepted modified data")
	}

	hmacAudit := v.AuditHeadMAC(data)
	if !v.VerifyAuditHeadMAC(data, hmacAudit) {
		t.Fatal("VerifyAuditHeadMAC failed")
	}
	if v.VerifyRowMAC("audit-head/v1", data, hmacAudit) {
		t.Fatal("audit-head and row-mac keys must be domain-separated")
	}
}

func TestSealAndOpenHandle(t *testing.T) {
	now := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	v, err := openWithClock(t.TempDir(), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	payload := []byte(`{"offset":42,"cursor":"abc"}`)
	handle, err := v.SealHandle("logs.tail", "conn_1", payload, time.Hour)
	if err != nil {
		t.Fatalf("SealHandle: %v", err)
	}
	if !strings.HasPrefix(handle, "eyJ") {
		t.Fatalf("handle header must start with eyJ for masker compatibility, got %q", handle[:10])
	}

	got, err := v.OpenHandle("logs.tail", "conn_1", handle)
	if err != nil {
		t.Fatalf("OpenHandle: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %q, want %q", got, payload)
	}

	// Wrong purpose or connection rejected.
	if _, err := v.OpenHandle("redis.scan", "conn_1", handle); !errors.Is(err, ErrInvalidHandle) {
		t.Fatalf("expected ErrInvalidHandle on wrong purpose, got %v", err)
	}
	if _, err := v.OpenHandle("logs.tail", "conn_2", handle); !errors.Is(err, ErrInvalidHandle) {
		t.Fatalf("expected ErrInvalidHandle on wrong connID, got %v", err)
	}

	// Expired handle rejected.
	now = now.Add(2 * time.Hour)
	if _, err := v.OpenHandle("logs.tail", "conn_1", handle); !errors.Is(err, ErrInvalidHandle) {
		t.Fatalf("expected ErrInvalidHandle on expired handle, got %v", err)
	}

	// Max payload enforced.
	if _, err := v.SealHandle("logs.tail", "conn_1", make([]byte, MaxHandlePayloadBytes+1)); !errors.Is(err, ErrHandlePayloadSize) {
		t.Fatalf("expected ErrHandlePayloadSize, got %v", err)
	}
}

func TestWidgetEnvelopeECDHAndAESGCM(t *testing.T) {
	v, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	pub, err := v.SessionECDHPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	// Verify SPKI export parses back cleanly.
	spkiB64, err := v.WidgetPublicKeySPKI()
	if err != nil {
		t.Fatal(err)
	}
	spkiBytes, err := base64.RawURLEncoding.DecodeString(spkiB64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParsePKIXPublicKey(spkiBytes); err != nil {
		t.Fatalf("invalid SPKI: %v", err)
	}

	secret := []byte(`{"password":"my-super-secret-password"}`)
	env, err := EncryptWidgetEnvelope(pub, "tkt_12345", secret)
	if err != nil {
		t.Fatalf("EncryptWidgetEnvelope: %v", err)
	}

	// Decrypt with matching ticketID succeeds.
	got, err := v.DecryptWidgetEnvelope("tkt_12345", env)
	if err != nil {
		t.Fatalf("DecryptWidgetEnvelope: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("got %q, want %q", got, secret)
	}

	// Wrong ticketID fails AAD & HKDF binding.
	if _, err := v.DecryptWidgetEnvelope("tkt_other", env); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on wrong ticketID, got %v", err)
	}

	// Also verify SPKI-encoded client public key works (as browsers may export SPKI).
	clientPriv, _ := ecdh.P256().GenerateKey(rand.Reader)
	spkiClient, _ := x509.MarshalPKIXPublicKey(clientPriv.PublicKey())
	parsed, err := parseP256PublicKey(spkiClient)
	if err != nil || !bytes.Equal(parsed.Bytes(), clientPriv.PublicKey().Bytes()) {
		t.Fatalf("parseP256PublicKey(SPKI) failed: %v", err)
	}
}

func TestWidgetEnvelopeJWKTransportContractRoundTrip(t *testing.T) {
	v, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	jwk := v.WidgetPublicKeyJWK()
	if jwk["kty"] != "EC" || jwk["crv"] != "P-256" || jwk["x"] == "" || jwk["y"] == "" {
		t.Fatalf("invalid daemon JWK: %+v", jwk)
	}
	if strings.Contains(jwk["x"], "=") || strings.Contains(jwk["y"], "=") {
		t.Fatalf("JWK coords must be base64url without padding: %+v", jwk)
	}
	xRaw, err := base64.RawURLEncoding.DecodeString(jwk["x"])
	if err != nil || len(xRaw) != 32 {
		t.Fatalf("JWK x must decode to 32 bytes, got len=%d err=%v", len(xRaw), err)
	}
	yRaw, err := base64.RawURLEncoding.DecodeString(jwk["y"])
	if err != nil || len(yRaw) != 32 {
		t.Fatalf("JWK y must decode to 32 bytes, got len=%d err=%v", len(yRaw), err)
	}

	ticketID := "tkt_webcrypto_99"
	fieldPtr := "/credentials/password"
	secret := []byte("s3cr3t-p@ssw0rd-from-widget!")

	env, err := EncryptWidgetEnvelopeJWK(jwk, ticketID, fieldPtr, secret)
	if err != nil {
		t.Fatalf("EncryptWidgetEnvelopeJWK: %v", err)
	}
	if env.Alg != WidgetSecretAlg || env.Ticket != ticketID || env.Field != fieldPtr {
		t.Fatalf("unexpected JWK envelope metadata: %+v", env)
	}

	// Verify exact JSON wire schema matches ui/screens/transport.js.
	wireBytes, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	var wireMap map[string]any
	if err := json.Unmarshal(wireBytes, &wireMap); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"alg", "epk", "iv", "ct", "ticket", "field"} {
		if _, ok := wireMap[k]; !ok {
			t.Fatalf("missing wire key %q in %s", k, string(wireBytes))
		}
	}

	var decoded WidgetEnvelope
	if err := json.Unmarshal(wireBytes, &decoded); err != nil {
		t.Fatal(err)
	}

	got, err := v.DecryptWidgetEnvelope(ticketID, decoded)
	if err != nil {
		t.Fatalf("DecryptWidgetEnvelope (JWK): %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("decrypted = %q, want %q", got, secret)
	}

	// DecryptWidgetFieldEnvelope enforces field match.
	got2, err := v.DecryptWidgetFieldEnvelope(ticketID, fieldPtr, decoded)
	if err != nil || !bytes.Equal(got2, secret) {
		t.Fatalf("DecryptWidgetFieldEnvelope failed: got=%q err=%v", got2, err)
	}
	if _, err := v.DecryptWidgetFieldEnvelope(ticketID, "/credentials/other", decoded); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on wrong expectedField, got %v", err)
	}

	// Wrong ticket rejected.
	if _, err := v.DecryptWidgetEnvelope("tkt_wrong", decoded); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on wrong ticketID, got %v", err)
	}

	// Tampered field rejected by HKDF/AAD.
	badField := decoded
	badField.Field = "/credentials/other"
	if _, err := v.DecryptWidgetEnvelope(ticketID, badField); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on tampered field, got %v", err)
	}

	// Wrong alg rejected.
	badAlg := decoded
	badAlg.Alg = "AES-GCM"
	if _, err := v.DecryptWidgetEnvelope(ticketID, badAlg); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on wrong alg, got %v", err)
	}

	// Private key component 'd' in epk rejected.
	badEPK := decoded
	badEPK.EPK = map[string]string{
		"kty": "EC", "crv": "P-256", "x": decoded.EPK["x"], "y": decoded.EPK["y"], "d": "aaaa",
	}
	if _, err := v.DecryptWidgetEnvelope(ticketID, badEPK); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on epk containing private key d, got %v", err)
	}
}

func TestWidgetEnvelopeLiveTransportJSInterop(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available for live transport.js WebCrypto interop test")
	}
	transportPath, err := filepath.Abs(filepath.Join("..", "..", "ui", "screens", "transport.js"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(transportPath); err != nil {
		t.Skipf("transport.js not present at %s", transportPath)
	}

	v, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	jwkJSON, err := json.Marshal(v.WidgetPublicKeyJWK())
	if err != nil {
		t.Fatal(err)
	}
	ticketID := "tkt_live_interop_2026"
	fieldPtr := "/credentials/password"
	wantSecret := "live-js-webcrypto-to-go-vault-secret!@#$"

	script := `
import { pathToFileURL } from 'node:url';
const mod = await import(pathToFileURL(process.env.TRANSPORT_JS).href);
const env = await mod.encryptSecretEnvelope({
  plaintext: process.env.PLAIN,
  daemonPublicKeyJwk: JSON.parse(process.env.DAEMON_JWK),
  ticketId: process.env.TICKET,
  fieldName: process.env.FIELD,
});
process.stdout.write(JSON.stringify(env));
`
	cmd := exec.Command(nodeBin, "--input-type=module", "-e", script)
	cmd.Env = append(os.Environ(),
		"TRANSPORT_JS="+transportPath,
		"DAEMON_JWK="+string(jwkJSON),
		"TICKET="+ticketID,
		"FIELD="+fieldPtr,
		"PLAIN="+wantSecret,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node encryptSecretEnvelope failed: %v\noutput: %s", err, string(out))
	}

	var env WidgetEnvelope
	if err := json.Unmarshal(out, &env); err != nil {
		t.Fatalf("unmarshal transport.js envelope: %v\nraw: %s", err, string(out))
	}
	got, err := v.DecryptWidgetFieldEnvelope(ticketID, fieldPtr, env)
	if err != nil {
		t.Fatalf("Go DecryptWidgetFieldEnvelope failed on real transport.js WebCrypto output: %v", err)
	}
	if string(got) != wantSecret {
		t.Fatalf("interop decrypted = %q, want %q", string(got), wantSecret)
	}
}

func TestZeroBytesAndClose(t *testing.T) {
	b := []byte("top-secret")
	ZeroBytes(b)
	for i, c := range b {
		if c != 0 {
			t.Fatalf("byte %d not zeroed: %d", i, c)
		}
	}
	v, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	v.Close()
	if _, err := v.EncryptSecretFor(ConnectionSecret("cn_1"), "/f", 1, []byte("x")); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed, got %v", err)
	}
}
