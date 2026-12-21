package main

import (
	"crypto/rand"
	"crypto/rsa"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/updater/updatertest"
	"github.com/gaterook/grai/scripts/internal/keylist"
)

func TestSnippetsAndVerify(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	pemFile := filepath.Join(dir, "public.pem")
	if err := os.WriteFile(pemFile, []byte(updatertest.PEM(t, key)), 0o600); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := run([]string{"snippets", "-id", "grai-2027", "-pem", pemFile}, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		keylist.GoEntry("grai-2027", updatertest.PEM(t, key)),
		keylist.ShellEntry("grai-2027", updatertest.PEM(t, key)),
		keylist.PowerShellEntry("grai-2027", &key.PublicKey),
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in:\n%s", want, out.String())
		}
	}

	small := filepath.Join(dir, "small.pem")
	if err := os.WriteFile(small, []byte(updatertest.PEM(t, updatertest.NewKey(t))), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"2048 bits": {"snippets", "-id", "k", "-pem", small},
		"test ID":   {"snippets", "-id", "test", "-pem", pemFile},
		"bad ID":    {"snippets", "-id", "a b", "-pem", pemFile},
		"not PEM":   {"snippets", "-id", "k", "-pem", filepath.Join(dir, "missing.pem")},
		"no ID":     {"snippets", "-pem", pemFile},
	} {
		if err := run(args, &strings.Builder{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	sums := updatertest.Checksums(map[string][]byte{"grai-1.0.0-linux-amd64.tar.gz": []byte("a")})
	sumsFile, sigFile := filepath.Join(dir, "checksums.txt"), filepath.Join(dir, "checksums.txt.sig")
	if err := os.WriteFile(sumsFile, sums, 0o600); err != nil {
		t.Fatal(err)
	}
	verifyArgs := []string{"verify", "-sums", sumsFile, "-sig", sigFile, "-id", "grai-2027", "-pem", pemFile}
	for name, sig := range map[string][]byte{
		"signed":    updatertest.Sign(t, sums, updatertest.Signer{ID: "grai-2027", Key: key}),
		"other key": updatertest.Sign(t, sums, updatertest.Signer{ID: "grai-2027", Key: updatertest.NewKey(t)}),
		"other ID":  updatertest.Sign(t, sums, updatertest.Signer{ID: "grai-2026", Key: key}),
	} {
		if err := os.WriteFile(sigFile, sig, 0o600); err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		err := run(verifyArgs, &out)
		if (name == "signed") != (err == nil) {
			t.Errorf("%s: %v", name, err)
		}
		if err == nil && out.String() != sumsFile+" is signed by GRAI release key grai-2027 and lists 1 files.\n" {
			t.Errorf("%s: %q", name, out.String())
		}
	}
}
