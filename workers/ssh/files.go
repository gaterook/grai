package ssh

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/pkg/sftp"
)

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func reviewable(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, func(v rune) bool { return control(v) && v != '\n' && v != '\t' && v != '\r' }) < 0
}
func before(fs *sftp.Client, target, mode string) ([]byte, os.FileInfo, error) {
	if _, e := checkPath(fs, path.Dir(target), true); e != nil {
		return nil, nil, e
	}
	if mode == "create" {
		if _, e := fs.Lstat(target); !os.IsNotExist(e) {
			return nil, nil, worker.PublicError("Create requires an unused file name.")
		}
		return nil, nil, nil
	}
	f, info, e := file(fs, target)
	if e != nil {
		return nil, nil, e
	}
	defer f.Close()
	if info.Size() > 1<<20 {
		return nil, nil, invalid
	}
	b, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if e != nil || int64(len(b)) != info.Size() || !reviewable(string(b)) {
		return nil, nil, unreadable
	}
	return b, info, nil
}
func (r request) prepareWrite(ctx context.Context, s worker.Session, x *session) (gpp.PreparedAction, error) {
	fs, e := x.sftp()
	if e != nil {
		return gpp.PreparedAction{}, e
	}
	data, info, e := before(fs, r.Path, r.Mode)
	if e != nil {
		return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: e.Error()}, nil
	}
	var hash any
	if info != nil {
		if bytes.Equal(data, []byte(r.Content)) {
			return gpp.PreparedAction{Outcome: gpp.PreparedNoChange, Message: "The file already contains the requested text."}, nil
		}
		hash = digest(data)
	}
	r.payload["sha256Before"] = hash
	v := r.action()
	v.Kind = "TEXT"
	v.Language = "diff"
	v.Summary = r.Mode + " " + r.Path
	oldText, e := maskText(ctx, s, string(data))
	if e != nil {
		return gpp.PreparedAction{}, e
	}
	newText, e := maskText(ctx, s, r.Content)
	if e != nil {
		return gpp.PreparedAction{}, e
	}
	v.Text = "--- " + r.Path + "\n+++ " + r.Path + "\n"
	for _, pair := range []struct{ prefix, body string }{{"-", oldText}, {"+", newText}} {
		if pair.body != "" {
			v.Text += pair.prefix + strings.ReplaceAll(strings.TrimSuffix(pair.body, "\n"), "\n", "\n"+pair.prefix) + "\n"
			if !strings.HasSuffix(pair.body, "\n") {
				v.Text += "\\ No newline at end of file\n"
			}
		}
	}
	v.Fields = []gpp.ActionField{{Label: "Mode", Value: r.Mode}, {Label: "New SHA-256", Value: text(r.payload["sha256"])}}
	v.AuditFacets = map[string]string{"path": r.Path, "mode": r.Mode}
	return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &v, PreparedState: raw(obj{"path": r.Path, "mode": r.Mode, "sha256": hash})}, nil
}
func fileInfo(info os.FileInfo) obj {
	typ := "unknown"
	switch {
	case info.Mode().IsRegular():
		typ = "file"
	case info.IsDir():
		typ = "directory"
	case info.Mode()&os.ModeSymlink != 0:
		typ = "symlink"
	}
	m := obj{"size": info.Size(), "type": typ, "modified": info.ModTime().UTC().Format(time.RFC3339), "permissions": info.Mode().String(), "mode": fmt.Sprintf("%04o", info.Mode().Perm()), "owner": "", "group": "", "links": nil}
	if d, ok := info.Sys().(*sftp.FileStat); ok {
		m["owner"] = fmt.Sprint(d.UID)
		m["group"] = fmt.Sprint(d.GID)
	}
	return m
}
func (r request) write(fs *sftp.Client, a obj) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	expected, ok := a["sha256Before"]
	if !ok || r.Mode == "create" && expected != nil || r.Mode == "replace" && len(text(expected)) != 64 {
		return empty, denied
	}
	verify := func() (os.FileInfo, error) {
		data, info, e := before(fs, r.Path, r.Mode)
		if e != nil {
			return nil, e
		}
		if info != nil && digest(data) != expected {
			return nil, worker.PublicError("File changed after review. Request a new approval.")
		}
		return info, nil
	}
	prev, e := verify()
	if e != nil {
		return empty, e
	}
	// Stage in the destination directory. The commit uses a hard link for
	// create (never overwrite) or the server's atomic POSIX rename for replace.
	tmp := path.Join(path.Dir(r.Path), ".grai-"+rand.Text())
	f, e := fs.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL)
	if e != nil {
		return empty, refused
	}
	defer fs.Remove(tmp)
	if f.Chmod(0600) != nil {
		f.Close()
		return empty, refused
	}
	n, e := f.Write([]byte(r.Content))
	if e != nil || n != len(r.Content) {
		f.Close()
		return empty, refused
	}
	if prev != nil {
		if st, ok := prev.Sys().(*sftp.FileStat); ok {
			now, err := f.Stat()
			if err != nil {
				f.Close()
				return empty, refused
			}
			if current, ok := now.Sys().(*sftp.FileStat); ok && (st.UID != current.UID || st.GID != current.GID) {
				if f.Chown(int(st.UID), int(st.GID)) != nil {
					f.Close()
					return empty, refused
				}
			}
		}
		if f.Chmod(prev.Mode().Perm()) != nil {
			f.Close()
			return empty, refused
		}
	}
	if f.Close() != nil {
		return empty, refused
	}
	staged, _, e := before(fs, tmp, "replace")
	if e != nil || digest(staged) != a["sha256"] {
		return empty, refused
	}
	if _, e := verify(); e != nil {
		return empty, e
	}
	if r.Mode == "create" {
		e = fs.Link(tmp, r.Path)
	} else {
		e = fs.PosixRename(tmp, r.Path)
	}
	if e != nil {
		return empty, worker.PublicError("The remote write was not confirmed. Check the destination before retrying.")
	}
	out := obj{"path": r.Path, "mode": r.Mode, "bytes": n, "sha256": a["sha256"], "sha256Before": expected}
	if info, e := fs.Lstat(r.Path); e == nil {
		meta := fileInfo(info)
		for _, k := range []string{"permissions", "owner", "group", "modified"} {
			out[k] = meta[k]
		}
	}
	return result(out), nil
}
func (r request) files(ctx context.Context, s worker.Session, x *session, a obj) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	fs, e := x.sftp()
	if e != nil {
		return empty, e
	}
	if r.tool == writeTool {
		return r.write(fs, a)
	}
	if r.tool == readTool {
		f, info, e := file(fs, r.Path)
		if e != nil {
			return empty, e
		}
		defer f.Close()
		if info.Size() < r.Offset {
			return empty, invalid
		}
		n := int64(r.MaxBytes)
		if r.limits.MaxOutputBytes > 0 {
			n = min(n, r.limits.MaxOutputBytes)
		}
		data, e := readAt(f, r.Offset, min(info.Size()-r.Offset, n))
		if e != nil {
			return empty, e
		}
		from := r.Offset
		for r.Offset > 0 && len(data) > 0 && !utf8.RuneStart(data[0]) && from-r.Offset < 3 {
			data = data[1:]
			from++
		}
		if from+int64(len(data)) < info.Size() {
			for i := 0; i < 3 && len(data) > 0 && !utf8.Valid(data); i++ {
				data = data[:len(data)-1]
			}
		}
		if !reviewable(string(data)) || len(data) == 0 && from < info.Size() {
			return empty, unreadable
		}
		body, e := maskText(ctx, s, string(data))
		if e != nil {
			return empty, e
		}
		m := fileInfo(info)
		for _, k := range []string{"links", "mode", "type"} {
			delete(m, k)
		}
		next := from + int64(len(data))
		m["path"] = r.Path
		m["offset"] = from
		m["text"] = body
		m["bytes"] = len(data)
		m["truncated"] = next < info.Size()
		if next < info.Size() {
			m["nextOffset"] = next
		}
		v := result(m)
		if next < info.Size() {
			v.Truncated = true
			v.TruncatedReason = "size_limit"
		}
		return v, nil
	}
	dirs := []string{r.Path}
	entries := []obj{}
	skipped := []string{}
	reason := ""
	cap := 1000
	if r.limits.MaxRows > 0 {
		cap = min(cap, r.limits.MaxRows)
	}
	budget := int64(2 << 20)
	if r.limits.MaxResponseBytes > 0 {
		budget = min(budget, r.limits.MaxResponseBytes)
	}
	for i := 0; i < len(dirs) && reason == ""; i++ {
		dir := dirs[i]
		if _, e := checkPath(fs, dir, true); e != nil {
			return empty, e
		}
		files, e := fs.ReadDir(dir)
		if e != nil {
			if i == 0 {
				return empty, unreadable
			}
			skipped = append(skipped, dir)
			continue
		}
		slices.SortFunc(files, func(a, b os.FileInfo) int { return strings.Compare(a.Name(), b.Name()) })
		for _, info := range files {
			if !relative(info.Name()) || strings.Contains(info.Name(), "/") {
				continue
			}
			full := path.Join(dir, info.Name())
			if info.IsDir() && r.Depth == 2 && i == 0 && len(dirs) <= 1000 {
				dirs = append(dirs, full)
			}
			if ok, _ := path.Match(r.Pattern, info.Name()); r.Pattern != "" && !ok {
				continue
			}
			if len(entries) >= cap {
				reason = "row_limit"
				break
			}
			meta := fileInfo(info)
			meta["name"] = strings.TrimPrefix(full, strings.TrimSuffix(r.Path, "/")+"/")
			if info.Mode()&os.ModeSymlink != 0 {
				if target, e := fs.ReadLink(full); e == nil {
					meta["target"] = sanitized(target)
				}
			}
			budget -= int64(len(raw(meta)) + 1)
			if budget < 512 {
				reason = "size_limit"
				break
			}
			entries = append(entries, meta)
		}
	}
	out := obj{"path": r.Path, "depth": r.Depth, "pattern": nil, "entries": entries, "unreadable": skipped, "truncated": reason != "", "truncatedReason": nil}
	if r.Pattern != "" {
		out["pattern"] = r.Pattern
	}
	if reason != "" {
		out["truncatedReason"] = reason
	}
	v := result(out)
	v.Truncated = reason != ""
	v.TruncatedReason = reason
	return v, nil
}
