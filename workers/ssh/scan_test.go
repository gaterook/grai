package ssh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/mask"
)

// masking answers mask/preview as the daemon does: with the real masker, behind
// the connector protocol, so that every call pays for its frames.
type masking struct{ taint *mask.Taint }

func (m masking) HandleNotification(string, json.RawMessage) {}
func (m masking) HandleRequest(_ context.Context, _ string, params json.RawMessage) (any, error) {
	var p gpp.MaskPreviewParams
	if e := json.Unmarshal(params, &p); e != nil {
		return nil, e
	}
	tree, _, e := mask.Standard().TreeJSON(p.Tree, m.taint, mask.SecretsOnly)
	return gpp.MaskPreviewResult{Tree: tree}, e
}

// daemon replaces the fixture's masking with the daemon's, over two pipes.
func (f *fixture) daemon(t testing.TB) {
	t.Helper()
	fromWorker, toDaemon, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	fromDaemon, toWorker, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	taint := mask.NewTaint()
	taint.Add("test-only")
	host := gpp.NewPeer(fromWorker, toWorker, masking{taint}, gpp.PeerOptions{}).Start()
	peer := gpp.NewPeer(fromDaemon, toDaemon, nil, gpp.PeerOptions{HostIDs: true}).Start()
	t.Cleanup(func() { peer.Close(); host.Close() })
	f.session.Mask = func(ctx context.Context, tree json.RawMessage) (json.RawMessage, error) {
		b, e := peer.Call(ctx, gpp.MethodMaskPreview, gpp.MaskPreviewParams{CallToken: "call", Tree: tree})
		var v gpp.MaskPreviewResult
		if e != nil || json.Unmarshal(b, &v) != nil || len(v.Tree) == 0 {
			return nil, refused
		}
		return v.Tree, nil
	}
}

// webLog is a day of a web server: 43,000 JSON lines, 5.4 MB. The last line is
// the only one with the word "needle".
func webLog() []byte {
	var b bytes.Buffer
	r := rand.New(rand.NewPCG(7, 7))
	day := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	paths := []string{"/", "/cart", "/api/products", "/api/orders", "/checkout", "/assets/app.js"}
	for i := range 43000 {
		level, status, more := "info", 200, ""
		if i%400 == 399 {
			level, status, more = "error", 502, `,"upstream":"10.0.4.12:8080","error":"connect() failed (111: Connection refused)"`
		}
		if i == 42999 {
			more = `,"note":"needle"`
		}
		fmt.Fprintf(&b, `{"time":"%s","level":"%s","remote":"203.0.113.%d","method":"GET","path":"%s","status":%d,"ms":%d%s}`+"\n", day.Add(time.Duration(i)*2*time.Second).Format(time.RFC3339), level, 1+r.IntN(250), paths[r.IntN(len(paths))], status, 8+r.IntN(90), more)
	}
	return b.Bytes()
}

func BenchmarkLogSearch(b *testing.B) {
	f := server(b, nil)
	f.daemon(b)
	log := webLog()
	if e := os.WriteFile(filepath.Join(f.root, "a.log"), log, 0600); e != nil {
		b.Fatal(e)
	}
	d := Drivers()["ssh-logs"]
	for _, c := range []struct {
		name, tool string
		args       obj
		entries    int
	}{
		{"whole file", logSearch, obj{"files": []string{"a.log"}, "query": "needle"}, 1},
		{"newest 20 errors", logSearch, obj{"files": []string{"a.log"}, "levels": []string{"ERROR"}, "tail": true, "maxLines": 20}, 20},
		{"newest 200 lines", logRead, obj{"file": "a.log", "tail": true, "maxLines": 200}, 200},
	} {
		b.Run(c.name, func(b *testing.B) {
			for b.Loop() {
				v, e := d.Execute(b.Context(), f.session, gpp.ExecuteParams{Connection: f.conn, Tool: c.tool, Arguments: raw(c.args)})
				var out struct{ Entries []obj }
				if e != nil || json.Unmarshal(v.StructuredContent, &out) != nil || len(out.Entries) != c.entries {
					b.Fatal(e, len(out.Entries))
				}
			}
			b.ReportMetric(float64(b.Elapsed().Milliseconds())/float64(b.N), "ms/op")
		})
	}
}

// searcher returns a function that runs a call of one driver within a time
// limit. It returns the answer without what differs from call to call, the
// anchor and the cursor, and the cursor apart.
func (f *fixture) searcher(t *testing.T) func(string, obj, time.Duration) (obj, any) {
	d := Drivers()["ssh-logs"]
	return func(tool string, args obj, limit time.Duration) (obj, any) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), limit)
		defer cancel()
		v, e := d.Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: tool, Arguments: raw(args)})
		if e != nil {
			t.Fatal(e)
		}
		var out obj
		if e := json.Unmarshal(v.StructuredContent, &out); e != nil {
			t.Fatal(e)
		}
		next := out["nextCursor"]
		delete(out, "anchor")
		delete(out, "nextCursor")
		return out, next
	}
}
func (f *fixture) write(t *testing.T, name string, data []byte) {
	t.Helper()
	if e := os.WriteFile(filepath.Join(f.root, name), data, 0600); e != nil {
		t.Fatal(e)
	}
}

// One search covers a log of 5.4 MB, and asks the daemon to mask batches of
// lines: a request for each line took longer than a call in PROD may take.
func TestLogSearchCoversTheFile(t *testing.T) {
	f := server(t, nil)
	f.daemon(t)
	f.write(t, "a.log", webLog())
	var calls atomic.Int32
	daemon := f.session.Mask
	f.session.Mask = func(ctx context.Context, b json.RawMessage) (json.RawMessage, error) {
		calls.Add(1)
		return daemon(ctx, b)
	}
	out, next := f.searcher(t)(logSearch, obj{"files": []string{"a.log"}, "query": "needle"}, time.Minute)
	if out["scanComplete"] != true || next != nil || len(out["lines"].([]any)) != 1 {
		t.Fatalf("%.600s", raw(out))
	}
	if n := calls.Load(); n > 200 {
		t.Fatalf("%d requests to the masker", n)
	}
}

// What the daemon is asked to mask must not depend on the query. Otherwise the
// time of a search, or the limit it stops at, would tell whether the raw log
// holds a text that masking hides.
func TestLogSearchMasksWhateverTheQuery(t *testing.T) {
	f := server(t, nil)
	var b bytes.Buffer
	for i := range 20000 {
		fmt.Fprintf(&b, "2026-10-25T12:00:00Z INFO request %d token PRIVATE\n", i)
		fmt.Fprintf(&b, `{"level":"info","request":%d,"token":"PRIVATE"}`+"\n", i)
	}
	f.write(t, "a.log", b.Bytes())
	search, mask := f.searcher(t), f.session.Mask
	run := func(query string) (obj, []string) {
		var mu sync.Mutex
		var seen []string
		f.session.Mask = func(ctx context.Context, b json.RawMessage) (json.RawMessage, error) {
			mu.Lock()
			seen = append(seen, string(b))
			mu.Unlock()
			return mask(ctx, b)
		}
		out, _ := search(logSearch, obj{"files": []string{"a.log"}, "query": query}, time.Minute)
		slices.Sort(seen)
		return out, seen
	}
	hidden, asked := run("PRIVATE")
	absent, same := run("NOTHING")
	if !reflect.DeepEqual(hidden, absent) || len(hidden["lines"].([]any)) != 0 || hidden["scanComplete"] != true {
		t.Fatalf("a hidden text changes the answer:\n%.400s\n%.400s", raw(hidden), raw(absent))
	}
	if !slices.Equal(asked, same) {
		t.Fatal("a hidden text changes what is masked")
	}
	if out, _ := run("token ***"); len(out["lines"].([]any)) != 200 {
		t.Fatal("masked text is not searched")
	}
}

// Batches end in any order; the lines stay in the order of the file. A batch
// that is not masked, or not as a whole, fails the call.
func TestLogBatches(t *testing.T) {
	f := server(t, nil)
	var b bytes.Buffer
	for i := range 6000 {
		fmt.Fprintf(&b, "line %d of a log with some more text in each of its lines\n", i)
	}
	f.write(t, "a.log", b.Bytes())
	search, mask := f.searcher(t), f.session.Mask
	var calls atomic.Int32
	f.session.Mask = func(ctx context.Context, b json.RawMessage) (json.RawMessage, error) {
		time.Sleep(time.Duration(3-calls.Add(1)%3) * 5 * time.Millisecond)
		return mask(ctx, b)
	}
	for _, tail := range []bool{false, true} {
		a := obj{"file": "a.log", "tail": tail, "maxLines": 1000}
		var got []string
		for range 6 {
			out, next := search(logRead, a, time.Minute)
			var page []string
			for _, v := range out["lines"].([]any) {
				page = append(page, text(v))
			}
			if tail {
				got = append(page, got...)
			} else {
				got = append(got, page...)
			}
			a["cursor"] = next
		}
		if strings.Join(got, "\n")+"\n" != b.String() {
			t.Fatalf("tail %v: %d lines, not those of the file", tail, len(got))
		}
	}
	for name, answer := range map[string]string{"error": "", "panic": "panic", "fewer": `["one"]`, "no list": `"PRIVATE"`, "no text": `[` + strings.Repeat(`1,`, 511) + `1]`} {
		f.session.Mask = func(context.Context, json.RawMessage) (json.RawMessage, error) {
			switch answer {
			case "":
				return nil, errors.New("no answer")
			case "panic":
				panic("in a batch")
			}
			return json.RawMessage(answer), nil
		}
		if _, e := Drivers()["ssh-logs"].Execute(t.Context(), f.session, gpp.ExecuteParams{Connection: f.conn, Tool: logRead, Arguments: raw(obj{"file": "a.log"})}); e != refused {
			t.Errorf("%s: %v", name, e)
		}
	}
}

// slow sends what the SFTP server answers at 1 MB a second.
type slow struct{ io.ReadWriteCloser }

func (s slow) Write(b []byte) (int, error) {
	time.Sleep(time.Duration(len(b)) * time.Microsecond)
	return s.ReadWriteCloser.Write(b)
}

// A search that runs out of time answers with what it has and a cursor, whether
// the masker or the server is slow, and the next calls find the rest. A window
// of a slow server must not run into the limit: that fails the call.
func TestLogSearchOutOfTime(t *testing.T) {
	log := webLog()
	log = log[len(log)-2200<<10:]
	for name, option := range map[string]func(*fixture){
		"server": func(f *fixture) { f.tap = func(rw io.ReadWriteCloser) io.ReadWriteCloser { return slow{rw} } },
		"masker": func(*fixture) {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := server(t, nil, option)
			f.write(t, "a.log", log)
			if mask := f.session.Mask; name == "masker" {
				f.session.Mask = func(ctx context.Context, b json.RawMessage) (json.RawMessage, error) {
					select {
					case <-time.After(200 * time.Millisecond):
						return mask(ctx, b)
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
			}
			search, a := f.searcher(t), obj{"files": []string{"a.log"}, "query": "needle"}
			cut := 0
			for range 40 {
				out, next := search(logSearch, a, 1500*time.Millisecond)
				if next == nil {
					if cut == 0 || len(out["lines"].([]any)) != 1 {
						t.Fatalf("after %d partial answers: %.400s", cut, raw(out))
					}
					return
				}
				if out["truncationReason"] != "timeout" || out["scannedBytes"].(float64) == 0 {
					t.Fatalf("%.400s", raw(out))
				}
				cut++
				a["cursor"] = next
			}
			t.Fatal("no end")
		})
	}
}

// A line longer than a window is skipped once, whichever way the file is read,
// and the lines around it are found.
func TestLogOversizedLines(t *testing.T) {
	f := server(t, nil)
	search, long := f.searcher(t), strings.Repeat("x", 3<<20)
	f.write(t, "a.log", []byte("first\n"+long+"\n"+long[:200<<10]+"\nlast"))
	for _, a := range []obj{{}, {"tail": true}, {"startLine": 1, "endLine": 4}} {
		a["file"] = "a.log"
		out, next := search(logRead, a, time.Minute)
		lines := out["lines"].([]any)
		if next != nil || out["skippedLines"] != 1.0 || len(lines) != 3 || lines[0] != "first" || len(text(lines[1])) != 200<<10 || lines[2] != "last" {
			t.Errorf("%v: %d lines, skipped %v", a, len(lines), out["skippedLines"])
		}
	}
	a := obj{"file": "a.log", "scanBytes": 1 << 20}
	for range 3 {
		out, next := search(logRead, a, time.Minute)
		if out["truncationReason"] != "scan_limit" || next == nil {
			t.Fatalf("%.300s", raw(out))
		}
		a["cursor"] = next
	}
	if out, next := search(logRead, a, time.Minute); next != nil || len(out["lines"].([]any)) != 2 {
		t.Fatal("the lines after an oversized one")
	}
}
