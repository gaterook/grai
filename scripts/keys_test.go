package scripts

import (
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/updater/updatertest"
	"github.com/gaterook/grai/scripts/internal/keylist"
)

func sameKeys(what string, want, got []keylist.Key) error {
	if len(want) != len(got) {
		return fmt.Errorf("%s lists %d keys, internal/updater/keys.go %d", what, len(got), len(want))
	}
	for i := range want {
		if !want[i].Equal(got[i]) {
			return fmt.Errorf("%s key %d (%s) differs from internal/updater/keys.go (%s)", what, i, got[i].ID, want[i].ID)
		}
	}
	return nil
}

func goKeys(keys []updater.ReleaseKey) ([]keylist.Key, error) {
	var out []keylist.Key
	for _, k := range keys {
		key, err := keylist.FromRelease(k)
		if err != nil {
			return nil, err
		}
		out = append(out, key)
	}
	return out, nil
}

// checkLists compares the installers' key lists with release.
func checkLists(release []updater.ReleaseKey, sh, ps []byte) error {
	want, err := goKeys(release)
	if err != nil {
		return err
	}
	shRelease, err := keylist.ParseShell(sh)
	if err != nil {
		return err
	}
	shKeys, err := goKeys(shRelease)
	if err != nil {
		return err
	}
	if err := sameKeys("install.sh", want, shKeys); err != nil {
		return err
	}
	psKeys, err := keylist.ParsePowerShell(ps)
	if err != nil {
		return err
	}
	return sameKeys("install.ps1", want, psKeys)
}

// The installers trust exactly the keys the updater trusts.
func TestKeyListsMatch(t *testing.T) {
	sh, err := os.ReadFile(installScript)
	if err != nil {
		t.Fatal(err)
	}
	ps, err := os.ReadFile(powershellScript)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkLists(updater.ReleaseKeys(), sh, ps); err != nil {
		t.Fatal(err)
	}

	// The comparison itself, on the installers with two generated keys
	// added the way scripts/release-key prints them.
	big, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	k1, k2 := updatertest.NewKey(t), big
	keys := []updater.ReleaseKey{{ID: "grai-2027", PEM: updatertest.PEM(t, k1)}, {ID: "grai-2028", PEM: updatertest.PEM(t, k2)}}
	addSh := func(entries ...string) []byte {
		return []byte(strings.Replace(string(sh), "GRAI_RELEASE_KEYS='\n", "GRAI_RELEASE_KEYS='\n"+strings.Join(entries, "\n")+"\n", 1))
	}
	addPs := func(entries ...string) []byte {
		return []byte(strings.Replace(string(ps), "$GraiReleaseKeys = @(\n", "$GraiReleaseKeys = @(\n"+strings.Join(entries, "\n")+"\n", 1))
	}
	sh2 := addSh(keylist.ShellEntry(keys[0].ID, keys[0].PEM), keylist.ShellEntry(keys[1].ID, keys[1].PEM))
	ps2 := addPs(keylist.PowerShellEntry(keys[0].ID, &k1.PublicKey), keylist.PowerShellEntry(keys[1].ID, &k2.PublicKey))
	if err := checkLists(keys, sh2, ps2); err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct{ sh, ps []byte }{
		"install.sh misses a key":    {addSh(keylist.ShellEntry(keys[0].ID, keys[0].PEM)), ps2},
		"install.ps1 misses a key":   {sh2, addPs(keylist.PowerShellEntry(keys[0].ID, &k1.PublicKey))},
		"install.sh has other key":   {addSh(keylist.ShellEntry(keys[0].ID, keys[0].PEM), keylist.ShellEntry(keys[1].ID, keys[0].PEM)), ps2},
		"install.ps1 has other key":  {sh2, addPs(keylist.PowerShellEntry(keys[0].ID, &k1.PublicKey), keylist.PowerShellEntry(keys[1].ID, &k1.PublicKey))},
		"install.ps1 renames a key":  {sh2, addPs(keylist.PowerShellEntry(keys[0].ID, &k1.PublicKey), keylist.PowerShellEntry("grai-2029", &k2.PublicKey))},
		"install.ps1 other exponent": {sh2, addPs(keylist.PowerShellEntry(keys[0].ID, &k1.PublicKey), keylist.PowerShellEntry(keys[1].ID, &rsa.PublicKey{N: k2.N, E: 3}))},
		"install.sh unreadable":      {addSh("not a key"), ps2},
		"install.ps1 unreadable":     {sh2, addPs("    @{ Id = \"x\" }")},
	} {
		if err := checkLists(keys, tc.sh, tc.ps); err == nil {
			t.Errorf("%s: passed", name)
		}
	}
}
