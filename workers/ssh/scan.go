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
	"sync"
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

// A search reads a file in windows and masks their lines in batches: asking the
// daemon to mask one line costs several times what masking it does. A few
// batches are masked at once. The 16 calls that a worker runs at a time then
// stay below the 64 requests that the daemon answers at a time.
const (
	// The newest lines are often enough, so the first window is small.
	firstWindow = 128 << 10
	lastWindow  = 1 << 20
	batchBytes  = 64 << 10
	batchLines  = 512
	batchesOpen = 3
	// What a call keeps of its time to check the file again and to answer.
	timeReserve = 300 * time.Millisecond
)

// record is a line of a window, or a part of a line that is too long for one.
type record struct {
	data       []byte
	begin, end int64
	part       bool
	// wanted lines go to the masker. What follows is known after that.
	wanted, object, found, undated bool
	text, level                    string
	stamp                          time.Time
}

// cutter cuts a window into records in the order of the search. It follows the
// page's line number and discard flag ahead of the page.
type cutter struct {
	*logQuery
	buf        []byte
	begin, end int64
	more       bool // the file goes on beyond the window
	line       int64
	discard    bool
}

// next returns no record at the end of the window. An incomplete line at its
// edge then stays in buf: the next window reads it again, so a split line is
// never treated as a match.
func (c *cutter) next() (record, bool) {
	if len(c.buf) == 0 || c.EndLine > 0 && c.line >= c.EndLine {
		return record{}, false
	}
	r := record{begin: c.begin, end: c.end}
	if c.Tail {
		line := bytes.TrimSuffix(c.buf, []byte{'\n'})
		i := bytes.LastIndexByte(line, '\n')
		r.part = i < 0 && c.more
		r.data, r.begin = line[i+1:], c.begin+int64(i+1)
	} else {
		i := bytes.IndexByte(c.buf, '\n')
		r.part = i < 0 && c.more
		if r.data = c.buf; i >= 0 {
			r.data, r.end = c.buf[:i], c.begin+int64(i+1)
		}
	}
	if r.part && len(c.buf) <= lineBytes && !c.discard {
		return record{}, false
	}
	if c.Tail {
		c.buf, c.end = c.buf[:r.begin-c.begin], r.begin
	} else {
		c.buf, c.begin = c.buf[r.end-c.begin:], r.end
	}
	if !r.part {
		c.line++
		r.wanted = !c.discard && len(r.data) <= lineBytes && c.line >= c.StartLine
	}
	c.discard = r.part
	return r, true
}

// batch is a run of records that is masked in one call.
type batch struct {
	records []record
	done    chan error
}

func (c *cutter) batch() batch {
	b := batch{done: make(chan error, 1)}
	for size := 0; size < batchBytes && len(b.records) < batchLines; {
		r, ok := c.next()
		if !ok {
			break
		}
		b.records = append(b.records, r)
		size += len(r.data)
	}
	return b
}

type page struct {
	logQuery
	logCursor
	entries               []obj
	budget, scanned, span int64
	skipped, unparsed     int
	reason                string
	pace                  float64 // nanoseconds per byte of the last window
}

// take moves the page past a record and adds its line if it was found. It
// returns false, and stays in front of the record, when the answer is full.
func (p *page) take(r *record) (bool, error) {
	switch {
	case p.Discard:
	case r.part || len(r.data) > lineBytes:
		p.skipped++
	case r.undated:
		p.unparsed++
	case r.found:
		if fits, e := p.add(r); !fits {
			return false, e
		}
	}
	if p.Discard = r.part; !r.part {
		p.Line++
	}
	p.scanned += r.end - r.begin
	p.Position = r.end
	if p.Tail {
		p.Position = r.begin
	}
	if p.EndLine > 0 && p.Line == p.EndLine {
		p.Position = p.Size
	}
	return true, nil
}
func (p *page) add(r *record) (bool, error) {
	entry := obj{"file": p.Files[p.Index], "offset": r.begin, "endOffset": r.end, "text": r.text, "level": nil, "timestamp": nil}
	if r.level != "" {
		entry["level"] = r.level
	}
	if !r.stamp.IsZero() {
		entry["timestamp"] = r.stamp.UTC().Format(time.RFC3339Nano)
	}
	cost := int64(len(raw(entry)) + len(raw(r.text)) + 2)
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

// window reads and searches the next part of a file in either direction.
func (p *page) window(ctx context.Context, s worker.Session, l logSettings, f *sftp.File) error {
	remaining := p.ScanBytes - p.scanned
	if remaining <= 0 {
		p.reason = "scan_limit"
		return nil
	}
	ahead := p.Size - p.Position
	if p.Tail {
		ahead = p.Position
	}
	length := min(p.span, remaining, ahead)
	p.span = min(2*p.span, lastWindow)
	deadline, limited := ctx.Deadline()
	deadline = deadline.Add(-timeReserve)
	if limited {
		// A distant server may need seconds for a window. Ask only for what it
		// can send in time: a read that runs into the limit fails the call.
		left := time.Until(deadline)
		fits := length
		if p.pace > 0 {
			fits = int64(float64(left) / p.pace)
		}
		if left <= 0 || fits < min(length, firstWindow) {
			p.reason = "timeout"
			return nil
		}
		length = min(length, fits)
	}
	c := cutter{logQuery: &p.logQuery, begin: p.Position, end: p.Position, more: length < ahead, line: p.Line, discard: p.Discard}
	if p.Tail {
		c.begin -= length
	} else {
		c.end += length
	}
	start := time.Now()
	var e error
	if c.buf, e = readAt(f, c.begin, length); e != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return e
	}
	p.pace = float64(time.Since(start)) / float64(length)
	var late <-chan time.Time
	if limited {
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		late = timer.C
	}
	var busy sync.WaitGroup
	defer busy.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var queue []batch
	for p.reason == "" {
		for len(queue) < batchesOpen {
			b := c.batch()
			if len(b.records) == 0 {
				break
			}
			busy.Go(func() { b.done <- l.readSafely(ctx, s, &p.logQuery, b.records) })
			queue = append(queue, b)
		}
		if len(queue) == 0 {
			break
		}
		select {
		case <-late:
			p.reason = "timeout"
			return nil
		case e := <-queue[0].done:
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if e != nil {
				return e
			}
		}
		for i := 0; i < len(queue[0].records) && p.reason == ""; i++ {
			if fits, e := p.take(&queue[0].records[i]); !fits {
				return e
			}
		}
		queue = queue[1:]
	}
	if p.reason == "" && length == remaining && len(c.buf) > 0 {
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
	p := page{logQuery: q, logCursor: x, entries: []obj{}, budget: 3 << 20, span: firstWindow}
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
