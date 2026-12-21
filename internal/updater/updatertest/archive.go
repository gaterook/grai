package updatertest

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"runtime"
	"testing"
)

// Archive builds the current platform's release with a single root executable.
func Archive(t testing.TB, payload []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	if runtime.GOOS == "windows" {
		z := zip.NewWriter(&b)
		f, err := z.Create("grai.exe")
		check(err)
		_, err = f.Write(payload)
		check(err)
		check(z.Close())
	} else {
		gz, err := gzip.NewWriterLevel(&b, gzip.BestSpeed)
		check(err)
		tw := tar.NewWriter(gz)
		check(tw.WriteHeader(&tar.Header{Name: "grai", Mode: 0755, Size: int64(len(payload))}))
		_, err = tw.Write(payload)
		check(err)
		check(tw.Close())
		check(gz.Close())
	}
	return b.Bytes()
}
