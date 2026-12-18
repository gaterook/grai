package ops

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
)

func TestExplicitRuntimeTakesPriorityOverEarlierPath(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	write := func(dir string) string {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "db.jar")
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		z := zip.NewWriter(f)
		entry, err := z.Create("mcp-gateway-plugin.json")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(`{"id":"sql","version":"1","type":"sqlite"}`)); err != nil {
			t.Fatal(err)
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		return path
	}
	other, selected := filepath.Join(root, "a"), filepath.Join(root, "z")
	write(other)
	want := write(selected)
	t.Setenv("GRAI_RUNTIME_DIR", other)
	if got := DiscoverRuntime("", selected).ByType["sqlite"].JARPath; got != want {
		t.Fatalf("selected %q instead of %q", got, want)
	}
}
