// Package packages manages release-pinned connector artifacts. Only the local
// build supplies executable names and digests. Mirrors supply untrusted bytes.
package packages

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type Asset struct {
	ID        string
	File      string
	Name      string
	SHA256    string
	RawSHA256 string
	Size      int64
	RawSize   int64
	Manifest  json.RawMessage `json:",omitempty"`
	Platform  string          `json:",omitempty"`
}

type Index struct {
	Version string
	Assets  []Asset
}

func (idx Index) Find(id string) (Asset, bool) {
	for _, a := range idx.Assets {
		if a.ID == id {
			return a, true
		}
	}
	return Asset{}, false
}

// Without the build overlay a source checkout uses the existing local runtime.
var Release = sync.OnceValue(func() Index {
	if len(releaseData) == 0 {
		return Index{}
	}
	zr, err := gzip.NewReader(bytes.NewBufferString(releaseData))
	if err != nil {
		panic(err)
	}
	defer zr.Close()
	var idx Index
	if err = json.NewDecoder(io.LimitReader(zr, 16<<20)).Decode(&idx); err != nil {
		panic(err)
	}
	return idx
})

type Sources struct {
	BaseURL  string
	JavaBase string

	// Only builds without an installer or mirror may look beside the CLI.
	// A source file must never be able to supply a filesystem path.
	executableDir string
}

func sourceFile(home, version string) string {
	return filepath.Join(home, "packages", "source-"+filepath.Base(version)+".json")
}

func (s Sources) Save(home, version string) error {
	path := sourceFile(home, version)
	session, err := openJob(home, false)
	if err != nil {
		return err
	}
	defer session.Close()
	f, err := os.CreateTemp(filepath.Dir(path), ".sources-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	encErr := json.NewEncoder(f).Encode(s)
	if err = f.Close(); err != nil {
		return err
	}
	if encErr != nil {
		return encErr
	}
	return os.Rename(f.Name(), path)
}

func LoadSources(home, version string) Sources {
	var s Sources
	b, err := os.ReadFile(sourceFile(home, version))
	if err == nil {
		_ = json.Unmarshal(b, &s)
	}
	if v := os.Getenv("GRAI_BASE_URL"); v != "" {
		s.BaseURL = v
	}
	if v := os.Getenv("GRAI_JAVA_BASE_URL"); v != "" {
		s.JavaBase = v
	}
	if s.BaseURL == "" {
		repo := os.Getenv("GRAI_REPO")
		if repo == "" {
			repo = "gaterook/grai"
			if os.IsNotExist(err) {
				s.executableDir = executableDir()
			}
		}
		s.BaseURL = fmt.Sprintf("https://github.com/%s/releases/download/v%s", repo, strings.TrimPrefix(version, "v"))
	}
	return s
}
