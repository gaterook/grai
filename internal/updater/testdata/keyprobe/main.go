// Command keyprobe installs a release with an updater that also trusts the
// test key set at build time with -ldflags. TestLdflagsTestKey builds and
// runs it with a manifest URL and a binary to replace.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/version"
)

func main() {
	u := updater.New(updater.Options{CurrentVersion: "1.0.0", ManifestURL: os.Args[1]})
	res, err := u.ApplyRelease(context.Background(), updater.ReleaseRequest{Target: os.Args[2]})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
		"ExtraUpdateKeys":   version.Current().ExtraUpdateKeys,
		"SignatureVerified": res.SignatureVerified,
		"Notices":           res.Notices,
	})
}
