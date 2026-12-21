// Package updatertest signs test releases for the tests of GRAI's updater,
// its CLI and its installers. It stores no key: every key is generated in
// memory by the test that uses it. It does not import the updater, so the
// updater's own tests can use it too.
package updatertest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"sort"
	"strings"
	"testing"
)

const (
	// TestKeyID is the ID of the key a test build trusts through
	// LdflagsVariable; it equals updater.TestKeyID.
	TestKeyID = "test"
	// LdflagsVariable is set with -ldflags "-X <LdflagsVariable>=<value>"
	// to make a test build trust a key (value from LdflagsValue).
	LdflagsVariable = "github.com/gaterook/grai/internal/version.extraUpdateKey"
)

// NewKey generates an RSA key: 2048 bits, the smallest the updater trusts,
// so that tests stay fast. GRAI's own release keys have at least 3072.
func NewKey(t testing.TB) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func publicDER(t testing.TB, key *rsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// PEM returns the public key as a PEM PUBLIC KEY block, the form of
// updater.ReleaseKey.PEM and of the keys in install.sh.
func PEM(t testing.TB, key *rsa.PrivateKey) string {
	t.Helper()
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER(t, key)}))
}

// LdflagsValue returns the value of LdflagsVariable for key: the base64 of
// its DER SubjectPublicKeyInfo.
func LdflagsValue(t testing.TB, key *rsa.PrivateKey) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(publicDER(t, key))
}

// Signer is one signing key of a release.
type Signer struct {
	ID  string
	Key *rsa.PrivateKey
}

// Sign returns checksums.txt.sig for sums: the "grai-signature v1" header and
// one line per signer.
func Sign(t testing.TB, sums []byte, signers ...Signer) []byte {
	t.Helper()
	digest := sha256.Sum256(sums)
	var b strings.Builder
	b.WriteString("grai-signature v1\n")
	for _, s := range signers {
		sig, err := rsa.SignPKCS1v15(rand.Reader, s.Key, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%s rsa-pkcs1v15-sha256 %s\n", s.ID, base64.StdEncoding.EncodeToString(sig))
	}
	return []byte(b.String())
}

// Checksums returns a checksums.txt with one "<sha256>  <name>" line per
// file, sorted by name.
func Checksums(files map[string][]byte) []byte {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		sum := sha256.Sum256(files[name])
		fmt.Fprintf(&b, "%s  %s\n", hex.EncodeToString(sum[:]), name)
	}
	return []byte(b.String())
}
