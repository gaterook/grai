package updatertest_test

import (
	"encoding/base64"
	"testing"

	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/updater/updatertest"
)

// The helpers produce what the updater verifies.
func TestHelpersMatchTheUpdater(t *testing.T) {
	if updatertest.TestKeyID != updater.TestKeyID {
		t.Fatal("TestKeyID differs from the updater's")
	}
	key := updatertest.NewKey(t)
	sums := updatertest.Checksums(map[string][]byte{"b": []byte("2"), "a": []byte("1")})
	if _, err := updater.ParseChecksums(sums); err != nil {
		t.Fatal(err)
	}
	sig := updatertest.Sign(t, sums, updatertest.Signer{ID: "k1", Key: key})
	id, err := updater.VerifyChecksumsSignature(sums, sig, []updater.ReleaseKey{{ID: "k1", PEM: updatertest.PEM(t, key)}})
	if err != nil || id != "k1" {
		t.Fatalf("%q %v", id, err)
	}
	der, err := base64.StdEncoding.DecodeString(updatertest.LdflagsValue(t, key))
	if err != nil || len(der) == 0 {
		t.Fatal(err)
	}
}
