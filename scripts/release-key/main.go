// Command release-key helps with GRAI's release signing keys. It never reads
// a private key.
//
//	go run ./scripts/release-key snippets -id grai-2027 -pem public.pem
//
// prints the entries that add a public key to internal/updater/keys.go,
// scripts/install.sh and scripts/install.ps1, which must change together
// (TestKeyListsMatch).
//
//	go run ./scripts/release-key verify -sums checksums.txt -sig checksums.txt.sig [-id grai-2027 -pem public.pem]
//
// checks a release's signature the way the updater does, with the keys this
// checkout trusts or with the one key given.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/scripts/internal/keylist"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "release-key:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: release-key snippets|verify [flags]")
	}
	switch args[0] {
	case "snippets":
		return snippets(args[1:], stdout)
	case "verify":
		return verify(args[1:], stdout)
	default:
		return fmt.Errorf("unknown command %q (snippets or verify)", args[0])
	}
}

func readKey(id, file string) (updater.ReleaseKey, error) {
	if id == "" || file == "" {
		return updater.ReleaseKey{}, errors.New("-id and -pem are required")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return updater.ReleaseKey{}, err
	}
	k := updater.ReleaseKey{ID: id, PEM: string(data)}
	pub, err := updater.ParseReleaseKey(k)
	if err != nil {
		return updater.ReleaseKey{}, err
	}
	if pub.N.BitLen() < 3072 {
		return updater.ReleaseKey{}, fmt.Errorf("the key has %d bits; release keys need at least 3072 (4096 recommended)", pub.N.BitLen())
	}
	if id == updater.TestKeyID {
		return updater.ReleaseKey{}, fmt.Errorf("the key ID %q is reserved for test builds", id)
	}
	return k, nil
}

func snippets(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("snippets", flag.ContinueOnError)
	id := fs.String("id", "", "key ID, e.g. grai-2027")
	file := fs.String("pem", "", "public key file (PEM PUBLIC KEY)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	k, err := readKey(*id, *file)
	if err != nil {
		return err
	}
	pub, err := updater.ParseReleaseKey(k)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "internal/updater/keys.go, inside releaseKeys:\n%s\n\nscripts/install.sh, inside GRAI_RELEASE_KEYS='...':\n%s\n\nscripts/install.ps1, inside $GraiReleaseKeys = @(...):\n%s\n",
		keylist.GoEntry(k.ID, k.PEM), keylist.ShellEntry(k.ID, k.PEM), keylist.PowerShellEntry(k.ID, pub))
	return err
}

func readLimited(file string, limit int64) ([]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", file, limit)
	}
	return b, nil
}

func verify(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	sumsFile := fs.String("sums", "checksums.txt", "the release's merged checksums.txt")
	sigFile := fs.String("sig", "checksums.txt.sig", "its signature file")
	id := fs.String("id", "", "verify with this key instead of the trusted list (with -pem)")
	file := fs.String("pem", "", "public key file for -id")
	if err := fs.Parse(args); err != nil {
		return err
	}
	keys := updater.ReleaseKeys()
	if *id != "" || *file != "" {
		k, err := readKey(*id, *file)
		if err != nil {
			return err
		}
		keys = []updater.ReleaseKey{k}
	}
	if len(keys) == 0 {
		return errors.New("this checkout trusts no release key; pass -id and -pem")
	}
	sums, err := readLimited(*sumsFile, updater.MaxChecksumsBytes)
	if err != nil {
		return err
	}
	sig, err := readLimited(*sigFile, updater.MaxSignatureBytes)
	if err != nil {
		return err
	}
	table, err := updater.ParseChecksums(sums)
	if err != nil {
		return err
	}
	signer, err := updater.VerifyChecksumsSignature(sums, sig, keys)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "%s is signed by GRAI release key %s and lists %d files.\n", *sumsFile, signer, len(table))
	return err
}
