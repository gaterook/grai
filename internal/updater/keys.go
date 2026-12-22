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
// (TestKeyListsMatch keeps the three lists identical).
//
// To add a key: go run ./scripts/release-key snippets -id <id> -pem <file>
// prints the entries for this list and both installers.
var releaseKeys = []ReleaseKey{
	{ID: "grai-2026", PEM: `-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAnxxgZzAR6vfpXAsjZOt9
aOARlFZufQI+9bHE23B35c2+ZtmdI4p05pu/QWwpzhGGz95ufCJLXCxxUwZOTS/Q
1r2FnCPJTb+QAiVX6LF1oxylijF+8yLxpHMmoPno//gXW+MOLMzxPnXTD5CVkuOB
h6q1ejQx9kUBnZwRyFV8eKDnV0q6DLOpfytF7HXzuGEtlVrzeEehYPCLHiHW1yL2
jVDMI71dj+p92wY/84xyxI16zNBVjjjp4knJtVAvmfzQ/hJR2HL5Ws09JG4syzMu
GhuNkAOl15F3V6M4YcM0dfqyy2NKIh2vAqasKNwLrwxFStpV2JseJKtdtOjA3r+z
dyYKqbtnjJHhCr1qhy+4Wwwe2VxH/i5OHvK51gc/Ix5lOufV8k3ozmeGiZtU6dCX
u1x5hrzXN4b8gon7iy0PnXvQhoAA3m6NAgx8uJsvgD6Po5o2fQuhi8eSPBhZjh8Z
I56nm6lAQqFvwfI4kdl9g5NskOlalAp2/KaS9jPn+lSpOAWEL2MMWW3Gu3UjJ9/E
WOjjwpDxKA9wFIMpomUsnKXrTLTZ/liorLqb0aK6d5COKQ1aUeHy39J8IQbw4VAH
l6dgo+8HToUAQA1hEdR2FU8nCknDFCd+I/hBTaANKmlZ+SweFUcBMPhduAf2dsA/
/5sJYnUB4uCQvstl4XTXWIUCAwEAAQ==
-----END PUBLIC KEY-----
`},
}

// ReleaseKeys returns a copy of the keys GRAI trusts for releases.
func ReleaseKeys() []ReleaseKey {
	return append([]ReleaseKey(nil), releaseKeys...)
}
