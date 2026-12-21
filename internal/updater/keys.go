package updater

// ReleaseKey is a public key that signs GRAI releases.
type ReleaseKey struct {
	// ID names the key in the lines of checksums.txt.sig.
	ID string
	// PEM is the key's SubjectPublicKeyInfo as a PEM "PUBLIC KEY" block.
	PEM string
}

// releaseKeys are the keys GRAI trusts to sign checksums.txt: RSA, at least
// 3072 bits (4096 recommended), PKCS#1 v1.5 signatures over SHA-256. The
// same keys appear in scripts/install.sh and scripts/install.ps1
// (TestKeyListsMatch keeps the three lists identical). While the list is
// empty, updates are checked against checksums.txt from the release's own
// source only, and say so.
//
// To add a key: go run ./scripts/release-key snippets -id <id> -pem <file>
// prints the entries for this list and both installers.
var releaseKeys = []ReleaseKey{}

// ReleaseKeys returns a copy of the keys GRAI trusts for releases.
func ReleaseKeys() []ReleaseKey {
	return append([]ReleaseKey(nil), releaseKeys...)
}
