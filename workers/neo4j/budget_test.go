package neo4j

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
	bolt "github.com/neo4j/neo4j-go-driver/v6/neo4j"
)

// frameCounter reads what reaches the driver as the driver's dechunker does,
// keeping only the size and digest of each message that ends.
type frameCounter struct {
	skip  int // handshake bytes not yet seen
	head  []byte
	left  int // payload bytes left in the chunk
	open  int // payload bytes of the message not yet ended
	sum   hash.Hash
	sizes []int
	sums  [][]byte
}

func (f *frameCounter) Write(p []byte) (int, error) {
	n := len(p)
	if f.sum == nil {
		f.sum = sha256.New()
	}
	for len(p) > 0 {
		switch {
		case f.skip > 0:
			k := min(f.skip, len(p))
			f.skip -= k
			p = p[k:]
		case f.left > 0:
			k := min(f.left, len(p))
			f.sum.Write(p[:k])
			f.open += k
			f.left -= k
			p = p[k:]
		default:
			f.head = append(f.head, p[0])
			p = p[1:]
			if len(f.head) == 2 {
				f.left = int(binary.BigEndian.Uint16(f.head))
				f.head = f.head[:0]
				if f.left == 0 && f.open > 0 {
					f.sizes = append(f.sizes, f.open)
					f.sums = append(f.sums, f.sum.Sum(nil))
					f.sum.Reset()
					f.open = 0
				}
			}
		}
	}
	return n, nil
}

// writeRecord writes a RECORD of one string whose payload is size bytes, in
// chunks of maxChunk, without holding it. With chunks false it writes the
// payload alone.
func writeRecord(w io.Writer, size int, chunks bool) error {
	head := append([]byte{0xB1, msgRecord, 0x91, 0xD2}, binary.BigEndian.AppendUint32(nil, uint32(size-8))...)
	buf := bytes.Repeat([]byte{'x'}, 2+maxChunk)
	copy(buf[2:], head)
	for sent := 0; sent < size; {
		n := min(maxChunk, size-sent)
		b := buf[:2+n]
		binary.BigEndian.PutUint16(b, uint16(n))
		if !chunks {
			b = b[2:]
		}
		if _, err := w.Write(b); err != nil {
			return err
		}
		copy(buf[2:], "xxxxxxxx") // the head goes in the first chunk only
		sent += n
	}
	if chunks {
		_, err := w.Write([]byte{0, 0})
		return err
	}
	return nil
}

// framedSize is the size of a payload of size bytes in chunks of maxChunk.
func framedSize(size int) int { return size + 2*((size+maxChunk-1)/maxChunk) + 2 }

// hugeRow stands for a RECORD of 66 MiB that the fake server streams
// without holding it.
var hugeRow = []byte("huge row")

// TestReadBudgetBoundary passes a stream of exactly the call's budget, then
// one byte more: the first reaches the driver whole, the second does not.
func TestReadBudgetBoundary(t *testing.T) {
	for _, extra := range []int{0, 1} {
		// Keep-alives, then a RECORD of 64 MiB that ends at the budget or
		// one byte beyond it.
		size := 64<<20 + extra
		pad := maxCallRead + extra - 4 - framedSize(size)
		if pad < 0 || pad%2 != 0 {
			t.Fatalf("padding %d", pad)
		}
		r, w := io.Pipe()
		go func() {
			w.Write(legacy(5, 4))
			w.Write(make([]byte, pad))
			w.CloseWithError(writeRecord(w, size, true))
		}()
		g := newGuard()
		out := &frameCounter{skip: 4}
		err := g.pass(out, r)
		r.Close()
		want := sha256.New()
		writeRecord(want, size, false)
		whole := len(out.sizes) == 1 && out.sizes[0] == size && bytes.Equal(out.sums[0], want.Sum(nil))
		if extra == 0 && !whole || extra == 1 && len(out.sizes) != 0 {
			t.Fatalf("over by %d: forwarded %v (%v)", extra, out.sizes, err)
		}
		// Either way the call has read all it may.
		if !errors.Is(g.refusal(), errTooMuch) {
			t.Fatalf("over by %d: refusal %v", extra, g.refusal())
		}
	}
}

// call runs one worker call against the fake server.
func call(t testing.TB, f *boltServer, tool, cypher string) (gpp.ToolResult, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	args, _ := json.Marshal(map[string]any{"cypher": cypher})
	p := gpp.ExecuteParams{Connection: demo(), Tool: tool, Limits: testLimits, Arguments: args}
	if tool == execute {
		p.Approved, p.ApprovedPayload = true, args
	}
	return perform(ctx, f.session(), p)
}

// TestReadKeepsRowsWithinBudget reads more than a call may: the rows that
// passed are kept, cut for size, as SQL reads are.
func TestReadKeepsRowsWithinBudget(t *testing.T) {
	var mib bytes.Buffer
	writeRecord(&mib, 1<<20, false)
	cases := []struct {
		name string
		row  []byte
		want error
	}{
		{"bytes", mib.Bytes(), errTooMuch},
		{"heap", recordOf(build(func(p *ps) {
			p.list(50_000)
			for range 50_000 {
				p.raw(0xA1, 0x81, 'a', 0x01)
			}
		})), jsonbudget.ErrTooLarge},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rows := make([][]byte, 90)
			for i := range rows {
				rows[i] = c.row
			}
			f := (&boltServer{answer: answering([]string{"x"}, rows...)}).start(t)
			var result gpp.ToolResult
			var err error
			start := time.Now()
			used := allocated(func() { result, err = call(t, f, query, "MATCH (n) RETURN n.x AS x") })
			if err != nil {
				t.Fatal(err)
			}
			if !result.Truncated || result.TruncatedReason != "size_limit" || result.Table == nil || len(result.Table.Rows) == 0 || len(result.Table.Rows) >= len(rows) {
				t.Fatalf("truncated %v %q with %d rows", result.Truncated, result.TruncatedReason, len(result.Table.Rows))
			}
			t.Logf("kept %d of %d rows in %v, allocating %d MiB", len(result.Table.Rows), len(rows), time.Since(start), used>>20)
		})
	}
}

// TestBudgetFailures checks the calls that cannot keep rows: a read with
// none, a read the protocol ended, and changes, whose outcome the worker no
// longer knows once the guard refused an answer.
func TestBudgetFailures(t *testing.T) {
	broken := build(func(p *ps) { p.st(1, msgRecord).str("not a list") })
	var mib bytes.Buffer
	writeRecord(&mib, 1<<20, false)
	write := func(msgs ...[]byte) func(string) ([]byte, [][]byte) {
		return func(statement string) ([]byte, [][]byte) {
			run := meta(msgSuccess, 1, func(p *ps) { p.str("fields").strs("n") })
			end := meta(msgSuccess, 2, func(p *ps) { p.str("type").str("w").str("stats").dict(1).str("nodes-created").int(1) })
			if len(statement) >= 7 && statement[:7] == "EXPLAIN" {
				return run, [][]byte{end}
			}
			return run, append(append([][]byte(nil), msgs...), end)
		}
	}
	committed := meta(msgSuccess, 1, func(p *ps) { p.str("bookmark").str("b:1") })
	cases := []struct {
		name    string
		tool    string
		answer  func(string) ([]byte, [][]byte)
		commit  []byte
		want    error
		commits int
	}{
		{"read of one huge row", query, answering([]string{"x"}, hugeRow), nil, errTooMuch, 0},
		{"read broken after rows", query, answering([]string{"x"}, recordOf([]byte{1}), broken), nil, errBolt, 0},
		{"write broken", execute, write(recordOf([]byte{1}), broken), nil, errCommit, 0},
		{"write too large", execute, write(mib.Bytes(), hugeRow), nil, errCommit, 0},
		{"commit answer broken", execute, write(recordOf([]byte{1})), meta(msgSuccess, 1, func(p *ps) { p.str("bookmark").int(1) }), errCommit, 1},
		{"commit answer cut", execute, write(recordOf([]byte{1})), []byte{0xB1, 0x70}, errCommit, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &boltServer{answer: c.answer}
			if c.commit != nil {
				f.frame = func(msg []byte) []byte {
					if bytes.Equal(msg, committed) {
						msg = c.commit
					}
					return chunk(msg, maxChunk)
				}
			}
			_, err := call(t, f.start(t), c.tool, map[string]string{query: "MATCH (n) RETURN n", execute: "CREATE (n:X) RETURN n"}[c.tool])
			if !errors.Is(err, c.want) {
				t.Fatalf("call failed with %v, want %v", err, c.want)
			}
			var public worker.PublicError
			if !errors.As(err, &public) {
				t.Fatalf("%v is not public", err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.commits != c.commits {
				t.Fatalf("%d commits reached the server, want %d", f.commits, c.commits)
			}
		})
	}
}

// TestRelayEndsAfterRefusal checks that after a refusal the driver gets the
// messages that passed, and that the call does not reach the server again.
func TestRelayEndsAfterRefusal(t *testing.T) {
	broken := build(func(p *ps) { p.st(1, msgRecord).str("not a list") })
	f := (&boltServer{answer: answering([]string{"x"}, recordOf([]byte{1}), recordOf([]byte{2}), broken)}).start(t)
	c := f.guarded(t)
	var rows []object
	err := c.transaction("demo", "test", false, 10, func(tx bolt.ExplicitTransaction) error {
		r, err := tx.Run(c.ctx, "RETURN x", nil)
		if err != nil {
			return err
		}
		for r.Next(c.ctx) {
			rows = append(rows, r.Record().AsMap())
		}
		_, err = r.Consume(c.ctx)
		return err
	})
	if err == nil || len(rows) != 2 || !errors.Is(c.guard.refusal(), errBolt) {
		t.Fatalf("rows %v, error %v, refusal %v", rows, err, c.guard.refusal())
	}
	f.mu.Lock()
	before := len(f.conns)
	f.mu.Unlock()
	if _, _, err := c.lookup("demo", "test", "RETURN 1", nil, 1); !errors.Is(err, errBolt) {
		t.Fatalf("lookup after a refusal: %v", err)
	}
	f.mu.Lock()
	after := len(f.conns)
	f.mu.Unlock()
	if after != before {
		t.Fatalf("the call reached the server again")
	}
}
