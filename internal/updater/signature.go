package updater

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"
)

// A release is signed by checksums.txt.sig, a text file next to the
// release's merged checksums.txt:
//
//	grai-signature v1
//	<key-id> rsa-pkcs1v15-sha256 <base64 signature over the exact bytes of checksums.txt>
//
// with one line per signing key, so a release can carry the old and the new
// key while keys rotate. Verifiers ignore lines of keys or algorithms they
// do not know and accept when one line of a trusted key verifies.
const (
	// SignatureFormat is the first line of checksums.txt.sig.
	SignatureFormat = "grai-signature v1"
	// SignatureAlgorithm names RSA PKCS#1 v1.5 signatures over SHA-256.
	SignatureAlgorithm = "rsa-pkcs1v15-sha256"
	// MaxSignatureBytes caps checksums.txt.sig.
	MaxSignatureBytes = 64 << 10
	// TestKeyID is the key ID of the test key a test build sets with
	// -ldflags (see version.ExtraUpdateKey).
	TestKeyID = "test"
	// minKeyBits is the smallest RSA key any build trusts. GRAI's own
	// release keys need at least 3072 bits (TestReleaseKeysValid).
	minKeyBits = 2048
)

var keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// trustedKey is a parsed public key and its ID.
type trustedKey struct {
	id  string
	pub *rsa.PublicKey
}

// ParseReleaseKey parses a ReleaseKey: an ID of letters, digits, '.', '_'
// or '-', and one PEM PUBLIC KEY block holding an RSA key.
func ParseReleaseKey(k ReleaseKey) (*rsa.PublicKey, error) {
	if !keyIDPattern.MatchString(k.ID) {
		return nil, fmt.Errorf("updater: release key ID %q is not 1 to 64 letters, digits, '.', '_' or '-'", k.ID)
	}
	block, rest := pem.Decode([]byte(k.PEM))
	if block == nil || block.Type != "PUBLIC KEY" || strings.TrimSpace(string(rest)) != "" {
		return nil, fmt.Errorf("updater: release key %s is not one PEM PUBLIC KEY block", k.ID)
	}
	return parseKeyDER(k.ID, block.Bytes)
}

func parseKeyDER(id string, der []byte) (*rsa.PublicKey, error) {
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("updater: release key %s: %w", id, err)
	}
	pub, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("updater: release key %s is not an RSA key", id)
	}
	if pub.N.BitLen() < minKeyBits {
		return nil, fmt.Errorf("updater: release key %s has %d bits; at least %d are required", id, pub.N.BitLen(), minKeyBits)
	}
	return pub, nil
}

// loadTrustedKeys returns GRAI's release keys, the keys a test passes in
// Options.ExtraKeys and a test build's ldflags key (base64 DER, trusted as
// TestKeyID). A key that does not parse is an error, and the updater then
// refuses every release instead of skipping verification.
func loadTrustedKeys(extra []ReleaseKey, ldflagsKey string) ([]trustedKey, error) {
	var (
		keys []trustedKey
		errs []error
	)
	embedded := ReleaseKeys()
	if len(embedded) == 0 {
		return nil, errors.New("updater: no embedded release key")
	}
	for _, k := range append(embedded, extra...) {
		pub, err := ParseReleaseKey(k)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		keys = append(keys, trustedKey{id: k.ID, pub: pub})
	}
	if ldflagsKey != "" {
		der, err := base64.StdEncoding.DecodeString(ldflagsKey)
		var pub *rsa.PublicKey
		if err == nil {
			pub, err = parseKeyDER(TestKeyID, der)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("updater: the test update key of this build: %w", err))
		} else {
			keys = append(keys, trustedKey{id: TestKeyID, pub: pub})
		}
	}
	return keys, errors.Join(errs...)
}

// VerifyChecksumsSignature checks checksums.txt.sig against the exact bytes
// of checksums.txt with keys and returns the ID of the key that verified.
func VerifyChecksumsSignature(sums, sig []byte, keys []ReleaseKey) (string, error) {
	trusted := make([]trustedKey, 0, len(keys))
	for _, k := range keys {
		pub, err := ParseReleaseKey(k)
		if err != nil {
			return "", err
		}
		trusted = append(trusted, trustedKey{id: k.ID, pub: pub})
	}
	return verifySignature(sums, sig, trusted)
}

func verifySignature(sums, sig []byte, keys []trustedKey) (string, error) {
	if len(sig) > MaxSignatureBytes || !utf8.Valid(sig) {
		return "", fmt.Errorf("%w: checksums.txt.sig is malformed", ErrSignatureInvalid)
	}
	lines := strings.Split(strings.TrimSuffix(string(sig), "\n"), "\n")
	if strings.TrimSuffix(lines[0], "\r") != SignatureFormat {
		return "", fmt.Errorf("%w: checksums.txt.sig does not start with %q", ErrSignatureInvalid, SignatureFormat)
	}
	digest := sha256.Sum256(sums)
	for i, line := range lines[1:] {
		fields := strings.Split(strings.TrimSuffix(line, "\r"), " ")
		if len(fields) != 3 || !keyIDPattern.MatchString(fields[0]) || fields[1] == "" || fields[2] == "" {
			return "", fmt.Errorf("%w: line %d of checksums.txt.sig is malformed", ErrSignatureInvalid, i+2)
		}
		if fields[1] != SignatureAlgorithm {
			continue
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(fields[2])
		if err != nil {
			continue
		}
		for _, k := range keys {
			if k.id == fields[0] && rsa.VerifyPKCS1v15(k.pub, crypto.SHA256, digest[:], raw) == nil {
				return k.id, nil
			}
		}
	}
	return "", ErrSignatureInvalid
}

// requiresSignature reports whether releases must be signed: this build
// trusts at least one key, or its key list is broken.
func (u *Updater) requiresSignature() bool {
	return len(u.keys) > 0 || u.keyErr != nil
}

// verifyRelease checks that checksums.txt (sums, nil when the release has
// none) is signed by a trusted key and returns that key's ID.
func (u *Updater) verifyRelease(ctx context.Context, m *ReleaseManifest, v string, sums []byte) (string, error) {
	if u.keyErr != nil {
		return "", refuseRelease(ErrSignatureInvalid, v, "this GRAI build's release key list is unusable (%v)", u.keyErr)
	}
	if sums == nil {
		return "", refuseRelease(ErrSignatureMissing, v, "checksums.txt is not signed by a GRAI release key (the release has no checksums.txt)")
	}
	sig, err := u.releaseSignature(ctx, m)
	if err != nil {
		return "", err
	}
	if sig == nil {
		return "", refuseRelease(ErrSignatureMissing, v, "checksums.txt is not signed by a GRAI release key (checksums.txt.sig is missing)")
	}
	id, err := verifySignature(sums, sig, u.keys)
	if err != nil {
		return "", refuseRelease(ErrSignatureInvalid, v, "the signature of checksums.txt does not verify with any GRAI release key")
	}
	return id, nil
}

// releaseSignature returns the release's checksums.txt.sig, or nil when it
// has none: the GitHub release's asset of that name, a direct manifest's
// signatureUrl, or checksums.txt.sig next to the manifest.
func (u *Updater) releaseSignature(ctx context.Context, m *ReleaseManifest) ([]byte, error) {
	raw := strings.TrimSpace(m.SignatureURL)
	if raw == "" {
		if m.github {
			return nil, nil
		}
		sibling, err := siblingURL(u.opts.ManifestURL, "checksums.txt.sig")
		if err != nil {
			return nil, err
		}
		raw = sibling
	}
	b, err := u.f.fetchMetadata(ctx, raw, "checksums.txt.sig", "text/plain, */*", MaxSignatureBytes)
	var status *StatusError
	if errors.As(err, &status) && status.Code == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return b, nil
}
