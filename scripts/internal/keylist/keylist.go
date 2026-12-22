// Package keylist reads and writes the release key lists of GRAI's
// installers, which must equal internal/updater's list:
//
//   - install.sh keeps each key as a line "key <id>" followed by its PEM
//     public key, inside GRAI_RELEASE_KEYS='...';
//   - install.ps1 keeps each key's RSA modulus and exponent in base64,
//     because .NET Framework cannot import a PEM public key.
//
// Both lists sit between the lines "# >>> release-keys" and
// "# <<< release-keys".
package keylist

import (
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"

	"github.com/gaterook/grai/internal/updater"
)

const (
	beginMarker = "# >>> release-keys"
	endMarker   = "# <<< release-keys"
)

// Key is a release key as the installers hold it.
type Key struct {
	ID string
	N  *big.Int
	E  int
}

// Equal reports whether two keys have the same ID and public key.
func (k Key) Equal(o Key) bool {
	return k.ID == o.ID && k.E == o.E && k.N != nil && o.N != nil && k.N.Cmp(o.N) == 0
}

// FromRelease parses an updater.ReleaseKey.
func FromRelease(k updater.ReleaseKey) (Key, error) {
	pub, err := updater.ParseReleaseKey(k)
	if err != nil {
		return Key{}, err
	}
	return Key{ID: k.ID, N: pub.N, E: pub.E}, nil
}

func block(script []byte) ([]string, error) {
	text := strings.ReplaceAll(string(script), "\r\n", "\n")
	_, rest, ok := strings.Cut(text, "\n"+beginMarker+"\n")
	body, _, ok2 := strings.Cut(rest, "\n"+endMarker+"\n")
	if !ok || !ok2 {
		return nil, fmt.Errorf("keylist: no %q section", beginMarker)
	}
	return strings.Split(body, "\n"), nil
}

// ParseShell returns the keys of install.sh.
func ParseShell(script []byte) ([]updater.ReleaseKey, error) {
	lines, err := block(script)
	if err != nil {
		return nil, err
	}
	var (
		keys    []updater.ReleaseKey
		inList  bool
		closed  bool
		current *updater.ReleaseKey
	)
	for _, line := range lines {
		switch {
		case !inList && (line == "" || strings.HasPrefix(line, "#")):
			// Comments and blank lines around the list.
		case !inList && !closed && line == "GRAI_RELEASE_KEYS='":
			inList = true
		case !inList:
			return nil, fmt.Errorf("keylist: install.sh: unexpected line %q", line)
		case line == "'":
			if current != nil {
				return nil, fmt.Errorf("keylist: install.sh: key %s has no END line", current.ID)
			}
			inList, closed = false, true
		case current == nil && line == "":
			// A blank line between keys.
		case current == nil && strings.HasPrefix(line, "key "):
			current = &updater.ReleaseKey{ID: strings.TrimPrefix(line, "key ")}
		case current == nil:
			return nil, fmt.Errorf("keylist: install.sh: expected \"key <id>\", got %q", line)
		default:
			current.PEM += line + "\n"
			if line == "-----END PUBLIC KEY-----" {
				keys = append(keys, *current)
				current = nil
			}
		}
	}
	if !closed {
		return nil, errors.New("keylist: install.sh: GRAI_RELEASE_KEYS='...' is missing or not closed")
	}
	return keys, nil
}

var psEntry = regexp.MustCompile(`^\s*@\{\s*Id\s*=\s*"([^"]+)"\s*;\s*Modulus\s*=\s*"([A-Za-z0-9+/=]+)"\s*;\s*Exponent\s*=\s*"([A-Za-z0-9+/=]+)"\s*\}\s*$`)

// ParsePowerShell returns the keys of install.ps1.
func ParsePowerShell(script []byte) ([]Key, error) {
	lines, err := block(script)
	if err != nil {
		return nil, err
	}
	var (
		keys   []Key
		inList bool
		closed bool
	)
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "" || strings.HasPrefix(trimmed, "#"):
		case !inList && !closed && trimmed == "$GraiReleaseKeys = @(":
			inList = true
		case inList && trimmed == ")":
			inList, closed = false, true
		case inList:
			m := psEntry.FindStringSubmatch(line)
			if m == nil {
				return nil, fmt.Errorf("keylist: install.ps1: unexpected line %q", line)
			}
			n, err1 := base64.StdEncoding.DecodeString(m[2])
			e, err2 := base64.StdEncoding.DecodeString(m[3])
			if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
				return nil, fmt.Errorf("keylist: install.ps1: key %s has an unusable modulus or exponent", m[1])
			}
			keys = append(keys, Key{ID: m[1], N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())})
		default:
			return nil, fmt.Errorf("keylist: install.ps1: unexpected line %q", line)
		}
	}
	if !closed {
		return nil, errors.New("keylist: install.ps1: $GraiReleaseKeys = @( ... ) is missing or not closed")
	}
	return keys, nil
}

// GoEntry returns the line for internal/updater/keys.go.
func GoEntry(id, pem string) string {
	return fmt.Sprintf("\t{ID: %q, PEM: `%s`},", id, strings.TrimSpace(pem)+"\n")
}

// ShellEntry returns the lines for GRAI_RELEASE_KEYS in install.sh.
func ShellEntry(id, pem string) string {
	return "key " + id + "\n" + strings.TrimSpace(pem)
}

// PowerShellEntry returns the line for $GraiReleaseKeys in install.ps1.
func PowerShellEntry(id string, pub *rsa.PublicKey) string {
	e := big.NewInt(int64(pub.E)).Bytes()
	return fmt.Sprintf("    @{ Id = %q; Modulus = %q; Exponent = %q }", id,
		base64.StdEncoding.EncodeToString(pub.N.Bytes()), base64.StdEncoding.EncodeToString(e))
}
