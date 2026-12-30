package updater

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/updater/updatertest"
)

// validateReleaseKeys is what GRAI's embedded key list must satisfy.
func validateReleaseKeys(keys []ReleaseKey) error {
	if len(keys) == 0 {
		return errors.New("at least one release signing key is required")
	}
	seen := map[string]bool{}
	for _, k := range keys {
		pub, err := ParseReleaseKey(k)
		if err != nil {
			return err
		}
		if pub.N.BitLen() < 3072 {
			return fmt.Errorf("release key %s has %d bits; release keys need at least 3072", k.ID, pub.N.BitLen())
		}
		if k.ID == TestKeyID {
			return fmt.Errorf("release key ID %s is reserved for test builds", k.ID)
		}
		if seen[k.ID] {
			return fmt.Errorf("release key ID %s is used twice", k.ID)
		}
		seen[k.ID] = true
	}
	return nil
}

func TestReleaseKeysValid(t *testing.T) {
	if err := validateReleaseKeys(ReleaseKeys()); err != nil {
		t.Fatal(err)
	}
	// The rules themselves, on generated keys.
	big, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	small := updatertest.NewKey(t)
	tiny, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	tinyDER, err := x509.MarshalPKIXPublicKey(&tiny.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	good := ReleaseKey{ID: "grai-2027", PEM: updatertest.PEM(t, big)}
	if err := validateReleaseKeys([]ReleaseKey{good}); err != nil {
		t.Fatal(err)
	}
	for name, keys := range map[string][]ReleaseKey{
		"no release keys": nil,
		"below 3072 bits": {{ID: "k", PEM: updatertest.PEM(t, small)}},
		"below 2048 bits": {{ID: "k", PEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: tinyDER}))}},
		"not RSA":         {{ID: "k", PEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecDER}))}},
		"not PEM":         {{ID: "k", PEM: "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA"}},
		"PEM of a cert":   {{ID: "k", PEM: strings.Replace(good.PEM, "PUBLIC KEY", "CERTIFICATE", 2)}},
		"two PEM blocks":  {{ID: "k", PEM: good.PEM + good.PEM}},
		"ID with space":   {{ID: "grai 2027", PEM: good.PEM}},
		"empty ID":        {{ID: "", PEM: good.PEM}},
		"test ID":         {{ID: TestKeyID, PEM: good.PEM}},
		"duplicate ID":    {good, {ID: good.ID, PEM: good.PEM}},
	} {
		if err := validateReleaseKeys(keys); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestVerifyChecksumsSignature(t *testing.T) {
	k1, k2 := updatertest.NewKey(t), updatertest.NewKey(t)
	trusted := []ReleaseKey{{ID: "k1", PEM: updatertest.PEM(t, k1)}}
	sums := []byte(strings.Repeat("a", 64) + "  grai-9.9.9-linux-amd64.tar.gz\n")
	good := updatertest.Sign(t, sums, updatertest.Signer{ID: "k1", Key: k1})
	byK2 := updatertest.Sign(t, sums, updatertest.Signer{ID: "k2", Key: k2})
	k2AsK1 := updatertest.Sign(t, sums, updatertest.Signer{ID: "k1", Key: k2})
	lines := strings.Split(string(good), "\n")

	accept := map[string][]byte{
		"signed":                  good,
		"no final newline":        bytes.TrimSuffix(good, []byte("\n")),
		"CRLF":                    bytes.ReplaceAll(good, []byte("\n"), []byte("\r\n")),
		"unknown key first":       append(append([]byte{}, byK2...), []byte(lines[1]+"\n")...),
		"bad line of a known key": []byte(lines[0] + "\nk1 rsa-pkcs1v15-sha256 AAAA\n" + lines[1] + "\n"),
		"unknown algorithm first": []byte(lines[0] + "\nk1 ed25519 AAAA\n" + lines[1] + "\n"),
	}
	for name, sig := range accept {
		if id, err := VerifyChecksumsSignature(sums, sig, trusted); err != nil || id != "k1" {
			t.Errorf("%s: %q %v", name, id, err)
		}
	}
	refuse := map[string][]byte{
		"altered checksums": nil, // below
		"our key, other ID": updatertest.Sign(t, sums, updatertest.Signer{ID: "k9", Key: k1}),
		"unknown key":       byK2,
		"other key, our ID": k2AsK1,
		"header only":       []byte(SignatureFormat + "\n"),
		"empty":             {},
		"version 2":         bytes.Replace(good, []byte("v1"), []byte("v2"), 1),
		"no header":         []byte(lines[1] + "\n"),
		"two fields":        []byte(lines[0] + "\nk1 " + strings.Fields(lines[1])[2] + "\n"),
		"four fields":       []byte(lines[0] + "\n" + lines[1] + " extra\n"),
		"double space":      []byte(lines[0] + "\n" + strings.Replace(lines[1], " ", "  ", 1) + "\n"),
		"empty line":        []byte(lines[0] + "\n\n" + lines[1] + "\n"),
		"unknown algorithm": []byte(lines[0] + "\n" + strings.Replace(lines[1], SignatureAlgorithm, "rsa-pss-sha256", 1) + "\n"),
		"lenient base64":    []byte(lines[0] + "\n" + strings.TrimRight(lines[1], "=") + "\n"),
		"not UTF-8":         append(append([]byte{}, good...), 0xff),
		"too large":         append(append([]byte{}, good...), bytes.Repeat([]byte("x 1 2\n"), MaxSignatureBytes/6)...),
	}
	for name, sig := range refuse {
		s := sums
		if name == "altered checksums" {
			sig, s = good, append(append([]byte{}, sums...), []byte(strings.Repeat("b", 64)+"  extra\n")...)
		}
		if id, err := VerifyChecksumsSignature(s, sig, trusted); !errors.Is(err, ErrSignatureInvalid) || id != "" {
			t.Errorf("%s: %q %v", name, id, err)
		}
	}
	if _, err := VerifyChecksumsSignature(sums, good, nil); !errors.Is(err, ErrSignatureInvalid) {
		t.Errorf("no keys: %v", err)
	}
	if _, err := VerifyChecksumsSignature(sums, good, []ReleaseKey{{ID: "k1", PEM: "nope"}}); err == nil {
		t.Error("an unusable key was accepted")
	}
}

func TestParseReleaseKey(t *testing.T) {
	key := updatertest.NewKey(t)
	if pub, err := ParseReleaseKey(ReleaseKey{ID: "grai-2027.a_b", PEM: updatertest.PEM(t, key)}); err != nil || pub.N.Cmp(key.N) != 0 {
		t.Fatalf("%v", err)
	}
	tiny, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	tinyDER, err := x509.MarshalPKIXPublicKey(&tiny.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseReleaseKey(ReleaseKey{ID: "k", PEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: tinyDER}))}); err == nil || !strings.Contains(err.Error(), "1024 bits") {
		t.Fatalf("1024 bits: %v", err)
	}
	for _, id := range []string{"", "-k", ".k", "k k", "k/k", strings.Repeat("k", 65), "k\u00e9y"} {
		if _, err := ParseReleaseKey(ReleaseKey{ID: id, PEM: updatertest.PEM(t, key)}); err == nil {
			t.Errorf("ID %q accepted", id)
		}
	}
	if _, err := ParseReleaseKey(ReleaseKey{ID: strings.Repeat("k", 64), PEM: updatertest.PEM(t, key)}); err != nil {
		t.Errorf("64-character ID: %v", err)
	}
	if _, err := ParseReleaseKey(ReleaseKey{ID: "k", PEM: updatertest.PEM(t, key) + "trailing"}); err == nil {
		t.Error("text after the PEM block accepted")
	}
}

// A test build's ldflags key is trusted under TestKeyID; one that does not
// parse makes the key list unusable.
func TestLoadTrustedKeys(t *testing.T) {
	key := updatertest.NewKey(t)
	keys, err := loadTrustedKeys(nil, updatertest.LdflagsValue(t, key))
	if err != nil || len(keys) != len(ReleaseKeys())+1 {
		t.Fatalf("%d keys, %v", len(keys), err)
	}
	last := keys[len(keys)-1]
	if last.id != TestKeyID || last.pub.N.Cmp(key.N) != 0 {
		t.Fatalf("ldflags key loaded as %q", last.id)
	}
	tiny, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	tinyDER, err := x509.MarshalPKIXPublicKey(&tiny.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"not base64": "%%%",
		"not a key":  "AAAA",
		"1024 bits":  base64.StdEncoding.EncodeToString(tinyDER),
	} {
		if _, err := loadTrustedKeys(nil, raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	extra := []ReleaseKey{{ID: "k1", PEM: updatertest.PEM(t, key)}, {ID: "k2", PEM: "nope"}}
	if keys, err := loadTrustedKeys(extra, ""); err == nil || len(keys) != len(ReleaseKeys())+1 {
		t.Fatalf("a broken extra key: %d keys, %v", len(keys), err)
	}
	if keys, err := loadTrustedKeys(nil, ""); err != nil || len(keys) != len(ReleaseKeys()) {
		t.Fatalf("no extra keys: %d keys, %v", len(keys), err)
	}
}

// signedRelease publishes v9.9.9 on rs: the exact archive, checksums.txt
// and, unless sig is nil, checksums.txt.sig.
func signedRelease(t *testing.T, rs *releaseServer, archive []byte, sums, sig []byte, stated string) {
	t.Helper()
	exact := AssetName("9.9.9", runtime.GOOS, runtime.GOARCH)
	none := ""
	rs.publish(t, "9.9.9", map[string][]byte{exact: archive}, map[string]string{exact: stated}, &none)
	if sums != nil {
		rs.set("/rel/checksums.txt", sums)
	}
	if sig != nil {
		rs.set("/rel/checksums.txt.sig", sig)
	}
}

func TestSignedRelease(t *testing.T) {
	k1, k0, k2 := updatertest.NewKey(t), updatertest.NewKey(t), updatertest.NewKey(t)
	trusted := []ReleaseKey{{ID: "k1", PEM: updatertest.PEM(t, k1)}}
	exact := AssetName("9.9.9", runtime.GOOS, runtime.GOARCH)
	archive := platformArchive(t, "new")
	sums := updatertest.Checksums(map[string][]byte{exact: archive, "grai-9.9.9.mcpb": []byte("bundle")})
	sign := func(signers ...updatertest.Signer) []byte { return updatertest.Sign(t, sums, signers...) }
	signedBy := func(id string, key *rsa.PrivateKey) []byte { return sign(updatertest.Signer{ID: id, Key: key}) }
	other := strings.Repeat("0", 64)
	dup := append(append([]byte{}, sums...), []byte(other+"  "+exact+"\n")...)

	for _, tc := range []struct {
		name   string
		sums   []byte
		sig    []byte
		stated string
		noSums bool
		want   error
		msg    string
	}{
		{name: "signed", sig: signedBy("k1", k1)},
		{name: "manifest agrees", sig: signedBy("k1", k1), stated: sha256Hex(archive)},
		{name: "rotation: old and new key", sig: sign(updatertest.Signer{ID: "k0", Key: k0}, updatertest.Signer{ID: "k1", Key: k1})},
		{name: "missing signature", want: ErrSignatureMissing, msg: "GRAI did not install v9.9.9: checksums.txt is not signed by a GRAI release key (checksums.txt.sig is missing). Nothing was changed."},
		{name: "unknown key", sig: signedBy("k2", k2), want: ErrSignatureInvalid, msg: "GRAI did not install v9.9.9: the signature of checksums.txt does not verify with any GRAI release key. Nothing was changed."},
		{name: "other key under our ID", sig: signedBy("k1", k2), want: ErrSignatureInvalid},
		{name: "altered checksums.txt", sums: append(append([]byte{}, sums...), []byte(other+"  extra.txt\n")...), sig: signedBy("k1", k1), want: ErrSignatureInvalid},
		{name: "malformed header", sig: bytes.Replace(signedBy("k1", k1), []byte("v1"), []byte("v9"), 1), want: ErrSignatureInvalid},
		{name: "signed duplicate line", sums: dup, sig: updatertest.Sign(t, dup, updatertest.Signer{ID: "k1", Key: k1}), want: ErrInvalidChecksums},
		{name: "manifest disagrees with the signed hash", sig: signedBy("k1", k1), stated: other, want: ErrChecksumConflict, msg: "GRAI did not install v9.9.9: the release manifest disagrees with the signed checksums.txt about " + exact + ". Nothing was changed."},
		{name: "no checksums.txt", noSums: true, stated: sha256Hex(archive), want: ErrSignatureMissing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rs := newReleaseServer(t)
			s := sums
			if tc.sums != nil {
				s = tc.sums
			}
			if tc.noSums {
				s = nil
			}
			signedRelease(t, rs, archive, s, tc.sig, tc.stated)
			u := New(Options{CurrentVersion: "1.0.0", ManifestURL: rs.URL + "/rel/manifest.json", ExtraKeys: trusted})
			target := writeTarget(t)
			res, err := u.ApplyRelease(t.Context(), ReleaseRequest{Target: target})
			if tc.want != nil {
				if !errors.Is(err, tc.want) || (tc.msg != "" && err.Error() != tc.msg) {
					t.Fatalf("got %v, want %v %q", err, tc.want, tc.msg)
				}
				if targetBody(t, target) != "old" || rs.fetched("/rel/"+exact) {
					t.Fatal("the archive was downloaded or the binary replaced")
				}
				return
			}
			if err != nil || !res.SignatureVerified || targetBody(t, target) != "new" {
				t.Fatalf("got %+v %v", res, err)
			}
			if len(res.Notices) != 1 || res.Notices[0] != "checksums.txt of v9.9.9 is signed by GRAI release key k1." {
				t.Fatalf("notices %q", res.Notices)
			}
		})
	}
}

// The GitHub feed takes the signature from the release asset of that name.
func TestSignedGitHubRelease(t *testing.T) {
	key := updatertest.NewKey(t)
	trusted := []ReleaseKey{{ID: "k1", PEM: updatertest.PEM(t, key)}}
	name := AssetName("9.9.9", runtime.GOOS, runtime.GOARCH)
	archive := platformArchive(t, "new")
	sums := updatertest.Checksums(map[string][]byte{name: archive})
	base := "https://github.com/gaterook/grai/releases/download/v9.9.9/"
	for _, signed := range []bool{true, false} {
		assets := []map[string]any{
			{"name": name, "browser_download_url": base + name},
			{"name": "checksums.txt", "browser_download_url": base + "checksums.txt"},
		}
		net := &fakeNet{routes: map[string]func() *http.Response{
			base + name:            ok(archive),
			base + "checksums.txt": ok(sums),
		}}
		if signed {
			assets = append(assets, map[string]any{"name": "checksums.txt.sig", "browser_download_url": base + "checksums.txt.sig"})
			net.routes[base+"checksums.txt.sig"] = ok(updatertest.Sign(t, sums, updatertest.Signer{ID: "k1", Key: key}))
		}
		rel, err := json.Marshal(map[string]any{"tag_name": "v9.9.9", "assets": assets})
		if err != nil {
			t.Fatal(err)
		}
		net.routes[githubLatestURL] = ok(rel)
		u := New(Options{CurrentVersion: "1.0.0", ManifestURL: githubLatestURL, HTTPClient: &http.Client{Transport: net}, ExtraKeys: trusted})
		target := writeTarget(t)
		res, err := u.ApplyRelease(t.Context(), ReleaseRequest{Target: target})
		if signed && (err != nil || !res.SignatureVerified || targetBody(t, target) != "new") {
			t.Fatalf("signed: %+v %v", res, err)
		}
		if !signed && (!errors.Is(err, ErrSignatureMissing) || targetBody(t, target) != "old") {
			t.Fatalf("unsigned: %v", err)
		}
		// Only the release's own assets are fetched: no guessed .sig URL.
		for _, seen := range net.seen {
			if _, listed := net.routes[seen]; !listed && seen != githubLatestURL {
				t.Fatalf("fetched %s", seen)
			}
		}
	}
}

// Model a pre-signing client for backward compatibility tests. Keep the
// embedded keys intact for every other updater instance.
func legacyUpdater(opts Options) *Updater {
	u := New(opts)
	u.keys = nil
	return u
}

// Without keys the release's signature is not consulted and the update
// says what it was checked against.
func TestUnsignedTransition(t *testing.T) {
	rs := newReleaseServer(t)
	exact := AssetName("9.9.9", runtime.GOOS, runtime.GOARCH)
	archive := platformArchive(t, "new")
	signedRelease(t, rs, archive, updatertest.Checksums(map[string][]byte{exact: archive}), []byte("garbage"), "")
	u := legacyUpdater(Options{CurrentVersion: "1.0.0", ManifestURL: rs.URL + "/rel/manifest.json"})
	target := writeTarget(t)
	res, err := u.ApplyRelease(t.Context(), ReleaseRequest{Target: target})
	if err != nil || res.SignatureVerified || targetBody(t, target) != "new" || rs.fetched("/rel/checksums.txt.sig") {
		t.Fatalf("%+v %v", res, err)
	}
	want := "This GRAI build has no release signing key; the update was checked against checksums.txt from the same source only."
	if len(res.Notices) != 1 || res.Notices[0] != want {
		t.Fatalf("notices %q", res.Notices)
	}
}

// A key that does not parse refuses every release instead of turning
// verification off. The check and installation both require signatures.
func TestBrokenOrPresentKeysFailClosed(t *testing.T) {
	rs := newReleaseServer(t)
	exact := AssetName("9.9.9", runtime.GOOS, runtime.GOARCH)
	archive := platformArchive(t, "new")
	signedRelease(t, rs, archive, updatertest.Checksums(map[string][]byte{exact: archive}), nil, "")
	u := New(Options{CurrentVersion: "1.0.0", ManifestURL: rs.URL + "/rel/manifest.json", ExtraKeys: []ReleaseKey{{ID: "k1", PEM: "not a key"}}})
	target := writeTarget(t)
	if _, err := u.ApplyRelease(t.Context(), ReleaseRequest{Target: target}); !errors.Is(err, ErrSignatureInvalid) || !strings.Contains(err.Error(), "release key list is unusable") {
		t.Fatalf("broken key list: %v", err)
	}
	u = New(Options{CurrentVersion: "1.0.0", ManifestURL: rs.URL + "/rel/manifest.json", ExtraKeys: []ReleaseKey{{ID: "k1", PEM: updatertest.PEM(t, updatertest.NewKey(t))}}})
	if _, err := u.ForceCheck(t.Context()); !errors.Is(err, ErrSignatureMissing) {
		t.Fatalf("unsigned check: %v", err)
	}
	if _, err := u.ApplyRelease(t.Context(), ReleaseRequest{Target: target}); !errors.Is(err, ErrSignatureMissing) {
		t.Fatalf("unsigned installation: %v", err)
	}
	if targetBody(t, target) != "old" || rs.fetched("/rel/"+exact) {
		t.Fatal("the archive was downloaded or the binary replaced")
	}
}

// A check verifies the signature when keys exist, so it never offers a
// release that ApplyRelease would refuse.
func TestCheckVerifiesSignature(t *testing.T) {
	t.Setenv("GRAI_NO_AUTO_UPDATE", "")
	key := updatertest.NewKey(t)
	trusted := []ReleaseKey{{ID: "k1", PEM: updatertest.PEM(t, key)}}
	exact := AssetName("9.9.9", runtime.GOOS, runtime.GOARCH)
	archive := platformArchive(t, "new")
	sums := updatertest.Checksums(map[string][]byte{exact: archive})

	rs := newReleaseServer(t)
	signedRelease(t, rs, archive, sums, nil, "")
	home := t.TempDir()
	u := New(Options{CurrentVersion: "1.0.0", GraiHome: home, ManifestURL: rs.URL + "/rel/manifest.json", ExtraKeys: trusted})
	_, err := u.ForceCheck(t.Context())
	want := "GRAI will not install v9.9.9: checksums.txt is not signed by a GRAI release key (checksums.txt.sig is missing)."
	if !errors.Is(err, ErrSignatureMissing) || err.Error() != want {
		t.Fatalf("got %v", err)
	}
	if res, err := u.Check(t.Context()); err != nil || res.UpdateAvailable || !res.Cached {
		t.Fatalf("cached check after a refusal: %+v %v", res, err)
	}
	if rs.fetched("/rel/" + exact) {
		t.Fatal("a check downloaded the archive")
	}

	rs.set("/rel/checksums.txt.sig", updatertest.Sign(t, sums, updatertest.Signer{ID: "k1", Key: key}))
	if res, err := u.ForceCheck(t.Context()); err != nil || !res.UpdateAvailable {
		t.Fatalf("signed: %+v %v", res, err)
	}

	// A release a signed build cannot install is not offered either.
	legacy := newReleaseServer(t)
	none := ""
	legacy.publish(t, "9.9.9", map[string][]byte{"grai-legacy.tar.gz": archive}, map[string]string{"grai-legacy.tar.gz": sha256Hex(archive)}, &none)
	u2 := New(Options{CurrentVersion: "1.0.0", GraiHome: t.TempDir(), ManifestURL: legacy.URL + "/rel/manifest.json", ExtraKeys: trusted})
	if _, err := u2.ForceCheck(t.Context()); !errors.Is(err, ErrAssetNotFound) || err.Error() != "GRAI will not install v9.9.9: the release has no "+exact+"." {
		t.Fatalf("legacy asset: %v", err)
	}

	// Without keys a check does not look for a signature.
	rs.set("/rel/checksums.txt.sig", nil)
	u = legacyUpdater(Options{CurrentVersion: "1.0.0", ManifestURL: rs.URL + "/rel/manifest.json"})
	if res, err := u.ForceCheck(t.Context()); err != nil || !res.UpdateAvailable {
		t.Fatalf("no keys: %+v %v", res, err)
	}
}

// A build made with -ldflags -X <updatertest.LdflagsVariable>=<key> trusts
// that key under TestKeyID and says so in its version information.
func TestLdflagsTestKey(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a program")
	}
	key := updatertest.NewKey(t)
	exact := AssetName("9.9.9", runtime.GOOS, runtime.GOARCH)
	archive := platformArchive(t, "new")
	sums := updatertest.Checksums(map[string][]byte{exact: archive})
	rs := newReleaseServer(t)
	signedRelease(t, rs, archive, sums, updatertest.Sign(t, sums, updatertest.Signer{ID: updatertest.TestKeyID, Key: key}), "")

	probe := filepath.Join(t.TempDir(), "probe")
	if runtime.GOOS == "windows" {
		probe += ".exe"
	}
	build := exec.Command("go", "build", "-o", probe, "-ldflags", "-X "+updatertest.LdflagsVariable+"="+updatertest.LdflagsValue(t, key), "./testdata/keyprobe")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	target := writeTarget(t)
	out, err := exec.Command(probe, rs.URL+"/rel/manifest.json", target).Output()
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	var got struct {
		ExtraUpdateKeys   bool
		SignatureVerified bool
		Notices           []string
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if !got.ExtraUpdateKeys || !got.SignatureVerified || targetBody(t, target) != "new" {
		t.Fatalf("%s", out)
	}
	if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The same build refuses an unsigned release.
	rs.set("/rel/checksums.txt.sig", nil)
	if out, err := exec.Command(probe, rs.URL+"/rel/manifest.json", target).CombinedOutput(); err == nil || !strings.Contains(string(out), "checksums.txt.sig is missing") || targetBody(t, target) != "old" {
		t.Fatalf("unsigned: %v %s", err, out)
	}
}
