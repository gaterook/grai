package ssh

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/pkg/sftp"
)

const purpose = "ssh-logs.scan"
const lineBytes = 256 << 10

type logCursor struct {
	Connection, Tool, Query, Proof          string
	Version, Position, Size, Line, Modified int64
	Index                                   int
	Anchor                                  time.Time
	Discard                                 bool
}

func resume(ctx context.Context, s worker.Session, p gpp.ExecuteParams) (logCursor, error) {
	var x logCursor
	var args obj
	if decode(p.Arguments, &args) != nil || args == nil {
		return x, invalid
	}
	handle := text(args["cursor"])
	delete(args, "cursor")
	delete(args, "connection")
	delete(args, "offset")
	digest := fmt.Sprintf("%x", sha256.Sum256(raw(args)))
	if handle != "" {
		h, ok := strings.CutPrefix(handle, "lc1.")
		if !ok || len(h) > 8192 || h == "" {
			return x, invalid
		}
		b, e := s.Open(ctx, purpose, h)
		if e != nil || json.Unmarshal(b, &x) != nil || x.Connection != p.Connection.ID || x.Version != p.Connection.Version || x.Tool != p.Tool || x.Query != digest || x.Anchor.IsZero() {
			return x, invalid
		}
	} else {
		x = logCursor{Connection: p.Connection.ID, Version: p.Connection.Version, Tool: p.Tool, Query: digest, Size: -1, Anchor: time.Now().UTC()}
	}
	return x, nil
}
func readAt(f *sftp.File, pos, n int64) ([]byte, error) {
	if pos < 0 || n < 0 || n > 64<<20 {
		return nil, invalid
	}
	b := make([]byte, n)
	if n > 0 {
		if got, _ := f.ReadAt(b, pos); int64(got) != n {
			return nil, changed
		}
	}
	return b, nil
}
func (d *logDriver) proof(f *sftp.File, x logCursor) (string, error) {
	head, e := readAt(f, 0, min(256, x.Size))
	if e != nil {
		return "", e
	}
	for _, sig := range [][]byte{{31, 139}, {80, 75, 3, 4}, {0xfd, 55, 122, 88, 90}, {66, 90, 104}, {0x28, 0xb5, 0x2f, 0xfd}} {
		if bytes.HasPrefix(head, sig) {
			return "", worker.PublicError("Select an uncompressed log file.")
		}
	}
	start := max(0, x.Position-128)
	near, e := readAt(f, start, min(x.Size-start, 256))
	if e != nil {
		return "", e
	}
	m := hmac.New(sha256.New, d.key[:])
	fmt.Fprintf(m, "%s:%d:%d:%d:%d:%s", x.Connection, x.Version, x.Index, x.Position, x.Size, x.Query)
	m.Write(head)
	m.Write(near)
	return hex.EncodeToString(m.Sum(nil)), nil
}

type page struct {
	logQuery
	logCursor
	entries           []obj
	budget, scanned   int64
	skipped, unparsed int
	reason            string
}

func (p *page) line(ctx context.Context, s worker.Session, l logSettings, b []byte, start, end int64) (bool, error) {
	if len(b) > lineBytes {
		p.skipped++
		return true, nil
	}
	if p.StartLine > 0 && p.Line+1 < p.StartLine {
		return true, nil
	}
	masked, lev, stamp, e := l.parse(ctx, s, strings.TrimSuffix(string(b), "\r"))
	if e != nil {
		return false, e
	}
	if !p.to.IsZero() {
		if stamp.IsZero() {
			p.unparsed++
			return true, nil
		}
		if stamp.Before(p.from) || !stamp.Before(p.to) {
			return true, nil
		}
	}
	if len(p.Levels) > 0 && !slices.Contains(p.Levels, lev) || p.filter != nil && !p.filter.MatchString(masked) {
		return true, nil
	}
	entry := obj{"file": p.Files[p.Index], "offset": start, "endOffset": end, "text": masked, "level": nil, "timestamp": nil}
	if lev != "" {
		entry["level"] = lev
	}
	if !stamp.IsZero() {
		entry["timestamp"] = stamp.UTC().Format(time.RFC3339Nano)
	}
	cost := int64(len(raw(entry)) + len(raw(masked)) + 2)
	if cost > p.budget {
		if len(p.entries) == 0 {
			return false, worker.PublicError("One log line exceeds the configured output limit.")
		}
		p.reason = "output_limit"
		return false, nil
	}
	p.budget -= cost
	p.entries = append(p.entries, entry)
	if len(p.entries) >= p.MaxLines {
		p.reason = "line_limit"
	}
	return true, nil
}

// Process a bounded window in either direction. Re-read the incomplete edge
// of a window on continuation so a split record is never treated as a match.
func (p *page) window(ctx context.Context, s worker.Session, l logSettings, f *sftp.File) error {
	remaining := p.ScanBytes - p.scanned
	if remaining <= 0 {
		p.reason = "scan_limit"
		return nil
	}
	length := min(1<<20, remaining)
	offset := p.Position
	if p.Tail {
		length = min(length, p.Position)
		offset -= length
	} else {
		length = min(length, p.Size-p.Position)
	}
	buf, e := readAt(f, offset, length)
	if e != nil {
		return e
	}
	for len(buf) > 0 && p.reason == "" {
		if e := ctx.Err(); e != nil {
			return e
		}
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= 300*time.Millisecond {
			p.reason = "timeout"
			break
		}
		var data []byte
		var begin, end int64
		if p.Tail {
			line := bytes.TrimSuffix(buf, []byte{'\n'})
			i := bytes.LastIndexByte(line, '\n')
			if i < 0 && offset > 0 && len(buf) <= lineBytes && !p.Discard {
				break
			}
			data = line[i+1:]
			begin = offset + int64(i+1)
			end = p.Position
			buf = buf[:i+1]
			if i < 0 && offset > 0 {
				if !p.Discard {
					p.skipped++
				}
				p.Discard = true
				p.scanned += end - begin
				p.Position = begin
				continue
			}
		} else {
			i := bytes.IndexByte(buf, '\n')
			if i < 0 && p.Position+int64(len(buf)) < p.Size {
				if len(buf) <= lineBytes && !p.Discard {
					break
				}
				if !p.Discard {
					p.skipped++
				}
				p.Discard = true
				p.Position += int64(len(buf))
				p.scanned += int64(len(buf))
				break
			}
			n := i + 1
			if i < 0 {
				n = len(buf)
				i = n
			}
			data = buf[:i]
			begin = p.Position
			end = begin + int64(n)
			buf = buf[n:]
		}
		if !p.Discard {
			accepted, e := p.line(ctx, s, l, data, begin, end)
			if e != nil {
				return e
			}
			if !accepted {
				break
			}
		}
		p.Line++
		p.Discard = false
		p.scanned += end - begin
		if p.Tail {
			p.Position = begin
		} else {
			p.Position = end
		}
		if p.EndLine > 0 && p.Line == p.EndLine {
			p.Position = p.Size
			break
		}
	}
	if p.reason == "" && remaining <= 1<<20 && len(buf) > 0 {
		p.reason = "scan_limit"
	}
	return nil
}
func (d *logDriver) one(ctx context.Context, s worker.Session, fs *sftp.Client, l logSettings, p *page) error {
	f, info, e := file(fs, path.Join(l.Root, p.Files[p.Index]))
	if e != nil {
		return e
	}
	defer f.Close()
	if p.Size < 0 {
		p.Size = info.Size()
		p.Modified = info.ModTime().UnixNano()
		if p.Tail {
			p.Position = p.Size
		}
		if p.Position < 0 || p.Position > p.Size {
			return invalid
		}
		if !p.Tail && p.Position > 0 {
			prev, e := readAt(f, p.Position-1, 1)
			if e != nil {
				return e
			}
			p.Discard = prev[0] != '\n'
		}
	} else if p.Size > info.Size() || p.Size == info.Size() && p.Modified != info.ModTime().UnixNano() || p.Position < 0 || p.Position > p.Size {
		return changed
	}
	proof, e := d.proof(f, p.logCursor)
	if e != nil {
		return e
	}
	if p.Proof != "" && !hmac.Equal([]byte(proof), []byte(p.Proof)) {
		return changed
	}
	for p.reason == "" && (!p.Tail && p.Position < p.Size || p.Tail && p.Position > 0) {
		if e := p.window(ctx, s, l, f); e != nil {
			return e
		}
	}
	now, e := f.Stat()
	if e != nil || now.Size() < p.Size || now.Size() == p.Size && now.ModTime().UnixNano() != p.Modified {
		return changed
	}
	p.Proof, e = d.proof(f, p.logCursor)
	return e
}
func (d *logDriver) scan(ctx context.Context, s worker.Session, fs *sftp.Client, params gpp.ExecuteParams, l logSettings, q logQuery, x logCursor) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	p := page{logQuery: q, logCursor: x, entries: []obj{}, budget: 3 << 20}
	if q.Cursor == "" {
		p.Position = q.Offset
		if q.Tail {
			p.Index = len(q.Files) - 1
		}
	}
	if p.Index < 0 || p.Index >= len(q.Files) {
		return empty, invalid
	}
	for _, n := range []int64{params.Limits.MaxResponseBytes, params.Limits.MaxOutputBytes} {
		if n > 0 {
			p.budget = min(p.budget, n)
		}
	}
	p.budget -= int64(2048 + len(raw(q.Files)))
	if p.budget < 256 {
		return empty, invalid
	}
	for p.reason == "" && p.Index >= 0 && p.Index < len(q.Files) {
		if e := d.one(ctx, s, fs, l, &p); e != nil {
			return empty, e
		}
		if !q.Tail && p.Position == p.Size || q.Tail && p.Position == 0 {
			if q.Tail {
				p.Index--
			} else {
				p.Index++
			}
			p.Size = -1
			p.Proof = ""
			p.Line = 0
			p.Discard = false
			if p.Index >= 0 && p.Index < len(q.Files) {
				p.Position = 0
			}
		}
	}
	complete := p.Index < 0 || p.Index >= len(q.Files)
	if q.Tail {
		slices.Reverse(p.entries)
	}
	lines := []string{}
	for _, v := range p.entries {
		lines = append(lines, text(v["text"]))
	}
	fileName := ""
	if len(q.Files) == 1 {
		fileName = q.Files[0]
	}
	warnings := []string{}
	if p.skipped > 0 || p.Discard {
		warnings = append(warnings, "Oversized or partial log records were skipped.")
	}
	out := obj{"file": fileName, "files": q.Files, "offset": q.Offset, "nextOffset": p.Position, "bytesRead": p.scanned, "tail": q.Tail, "truncated": !complete, "partialLine": false, "scannedBytes": p.scanned, "scanComplete": complete, "diagnosticCountsComplete": true, "skippedLines": p.skipped, "unparsedLines": p.unparsed, "anchor": x.Anchor, "maxLines": q.MaxLines, "entries": p.entries, "lines": lines, "warnings": warnings, "nextCursor": nil, "truncationReason": nil}
	if !complete {
		handle, e := s.Seal(ctx, purpose, raw(p.logCursor), 86400)
		if e != nil {
			return empty, e
		}
		out["nextCursor"] = "lc1." + handle
		out["truncationReason"] = p.reason
	}
	r := result(out)
	if !complete {
		r.Truncated = true
		r.TruncatedReason = p.reason
	}
	return r, nil
}
