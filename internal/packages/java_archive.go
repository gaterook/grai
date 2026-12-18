package packages

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// extractJava strips the pinned top-level directory and confines all writes
// and link resolution to an empty, private staging directory.
func extractJava(ctx context.Context, archive, name, stage string) error {
	root, err := os.OpenRoot(stage)
	if err != nil {
		return err
	}
	defer root.Close()
	j := javaTree{root: root, base: strings.TrimSuffix(strings.TrimSuffix(name, ".tar.gz"), ".zip"), remaining: maxPayloadBytes}
	if strings.HasSuffix(name, ".zip") {
		r, err := zip.OpenReader(archive)
		if err != nil {
			return err
		}
		defer r.Close()
		for _, z := range r.File {
			f, err := z.Open()
			if err != nil {
				return err
			}
			err = j.add(ctx, z.Name, z.Mode(), "", f)
			f.Close()
			if err != nil {
				return err
			}
		}
		return nil
	}

	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	stream := &io.LimitedReader{R: cancellableReader{ctx, gz}, N: maxPayloadBytes + 1}
	tr := tar.NewReader(stream)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		switch h.Typeflag {
		case tar.TypeReg, tar.TypeDir, tar.TypeSymlink:
		default:
			return fmt.Errorf("unexpected JRE archive entry %q", h.Name)
		}
		if err := j.add(ctx, h.Name, h.FileInfo().Mode(), h.Linkname, tr); err != nil {
			return err
		}
	}
	// Read through the gzip footer to check its CRC, including any padding.
	if _, err := io.Copy(io.Discard, stream); err != nil {
		return err
	}
	if stream.N == 0 {
		return errors.New("JRE exceeds extraction budget")
	}
	// Zulu uses relative symlinks for license files. Resolve each via Root,
	// including chains, before validating the staged executable.
	for _, link := range j.links {
		if _, err := root.Stat(link); err != nil {
			return fmt.Errorf("invalid JRE symlink: %w", err)
		}
	}
	return nil
}

type javaTree struct {
	root      *os.Root
	base      string
	remaining int64
	entries   int
	links     []string
}

func (j *javaTree) add(ctx context.Context, name string, mode os.FileMode, link string, r io.Reader) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	j.entries++
	if j.entries > 10000 {
		return errors.New("too many JRE archive entries")
	}
	name = strings.TrimSuffix(name, "/")
	if name == j.base && mode.IsDir() {
		return nil
	}
	rel, ok := strings.CutPrefix(name, j.base+"/")
	local, err := filepath.Localize(rel)
	if !ok || err != nil || local == "." || strings.ContainsAny(rel, "\\:") {
		return fmt.Errorf("invalid JRE archive path %q", name)
	}
	if mode.IsDir() {
		return j.root.MkdirAll(local, 0700)
	}
	if err := j.root.MkdirAll(filepath.Dir(local), 0700); err != nil {
		return err
	}
	if mode.Type() == os.ModeSymlink && link != "" {
		if path.IsAbs(link) || strings.ContainsAny(link, "\\:") || !filepath.IsLocal(path.Join(path.Dir(rel), link)) {
			return fmt.Errorf("invalid JRE symlink %q", name)
		}
		j.links = append(j.links, local)
		return j.root.Symlink(link, local)
	}
	if !mode.IsRegular() {
		return fmt.Errorf("unexpected JRE archive entry %q", name)
	}
	f, err := j.root.OpenFile(local, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600|mode.Perm()&0100)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(cancellableReader{ctx, r}, j.remaining+1))
	closeErr := f.Close()
	if err != nil {
		return err
	}
	j.remaining -= n
	if j.remaining < 0 {
		return errors.New("JRE exceeds extraction budget")
	}
	return closeErr
}
