package scripts

import (
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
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

// withInstallerKeys replaces only the contents of the embedded key list in a
// test copy. The real installers and the release binaries stay untouched.
func withInstallerKeys(t *testing.T, script []byte, name string, entries ...string) []byte {
	t.Helper()
	open, close := "GRAI_RELEASE_KEYS='\n", "'\n"
	if name == powershellScript {
		open, close = "$GraiReleaseKeys = @(\n", ")\n"
	}
	before, list, ok := strings.Cut(strings.ReplaceAll(string(script), "\r\n", "\n"), open)
	_, after, closed := strings.Cut(list, close+"# <<< release-keys\n")
	if !ok || !closed {
		t.Fatalf("missing release key list in %s", name)
	}
	return []byte(before + open + strings.Join(entries, "\n") + "\n" + close + "# <<< release-keys\n" + after)
}

// fixtureInstaller is the same installer used by this platform's release
// checks, with an ephemeral public key. No signing material is written to disk.
func fixtureInstaller(t *testing.T, signer updatertest.Signer) string {
	t.Helper()
	name := installScript
	if runtime.GOOS == "windows" {
		name = powershellScript
	}
	script, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var entries []string
	if signer.Key != nil {
		if runtime.GOOS == "windows" {
			entries = append(entries, keylist.PowerShellEntry(signer.ID, &signer.Key.PublicKey))
		} else {
			entries = append(entries, keylist.ShellEntry(signer.ID, updatertest.PEM(t, signer.Key)))
		}
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, withInstallerKeys(t, script, name, entries...), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// signedMirrorInstaller signs the exact checksum bytes served by the local
// mirror. The Windows guest only has install.ps1, and Linux only install.sh.
func signedMirrorInstaller(t *testing.T) (command []string, sign func([]byte) []byte) {
	t.Helper()
	signer := updatertest.Signer{ID: "mirror", Key: updatertest.NewKey(t)}
	path := fixtureInstaller(t, signer)
	command = []string{"sh", path}
	if runtime.GOOS == "windows" {
		command = []string{"powershell.exe", "-NoProfile", "-NonInteractive", "-File", path, "-NoPathUpdate"}
	}
	return command, func(sums []byte) []byte { return updatertest.Sign(t, sums, signer) }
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
	release := updater.ReleaseKeys()
	if len(release) == 0 {
		t.Fatal("the updater and installers must pin at least one release key")
	}
	if err := checkLists(release, sh, ps); err != nil {
		t.Fatal(err)
	}
	for _, key := range release {
		doc, err := os.ReadFile(filepath.Join("..", "docs", "release-keys", key.ID+".pem"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.ReplaceAll(string(doc), "\r\n", "\n") != key.PEM {
			t.Fatalf("published public key %s differs from the updater", key.ID)
		}
	}

	// Check mismatches independently of the number of real keys in use.
	big, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	k1, k2 := updatertest.NewKey(t), big
	keys := []updater.ReleaseKey{{ID: "grai-2027", PEM: updatertest.PEM(t, k1)}, {ID: "grai-2028", PEM: updatertest.PEM(t, k2)}}
	addSh := func(entries ...string) []byte {
		return withInstallerKeys(t, sh, installScript, entries...)
	}
	addPs := func(entries ...string) []byte {
		return withInstallerKeys(t, ps, powershellScript, entries...)
	}
	sh2 := addSh(keylist.ShellEntry(keys[0].ID, keys[0].PEM), keylist.ShellEntry(keys[1].ID, keys[1].PEM))
	ps2 := addPs(keylist.PowerShellEntry(keys[0].ID, &k1.PublicKey), keylist.PowerShellEntry(keys[1].ID, &k2.PublicKey))
	if err := checkLists(keys, sh2, ps2); err != nil {
		t.Fatal(err)
	}
	// Git may check out the installers with CRLF on Windows.
	if err := checkLists(keys, sh2, []byte(strings.ReplaceAll(string(ps2), "\n", "\r\n"))); err != nil {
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
