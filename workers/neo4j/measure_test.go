package neo4j

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	bolt "github.com/neo4j/neo4j-go-driver/v6/neo4j"
)

// framedOnce has the fake server send each message in chunks of size,
// framed before the measurement starts.
func framedOnce(size int, msgs ...[]byte) func([]byte) []byte {
	framed := map[string][]byte{}
	for _, m := range msgs {
		framed[string(m)] = chunk(m, size)
	}
	return func(msg []byte) []byte {
		if b, ok := framed[string(msg)]; ok {
			return b
		}
		return chunk(msg, maxChunk)
	}
}

// readGuarded reads through the guarded relay with the driver alone, as
// read does directly.
func readGuarded(t *testing.T, f *boltServer, statement string) (fetched, *guard) {
	c, done := f.open(t)
	defer done()
	var out fetched
	out.err = c.transaction("demo", "test", false, 10, func(tx bolt.ExplicitTransaction) error {
		r, err := tx.Run(c.ctx, statement, nil)
		if err != nil {
			return err
		}
		for r.Next(c.ctx) {
			out.records = append(out.records, r.Record().Values)
		}
		out.summary, err = r.Consume(c.ctx)
		return err
	})
	return out, c.guard
}

// measured runs f once and reports what it allocated and how long it took.
func measured(f func()) (uint64, time.Duration) {
	start := time.Now()
	used := allocated(f)
	return used, time.Since(start)
}

// TestMeasure prints what hostile answers cost the driver alone and through
// the guard, what the guard costs valid traffic, and what chunking costs the
// driver's dechunker. It runs only when GRAI_NEO4J_MEASURE is set.
func TestMeasure(t *testing.T) {
	if os.Getenv("GRAI_NEO4J_MEASURE") == "" {
		t.Skip("set GRAI_NEO4J_MEASURE to measure")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()

	t.Run("hostile", func(t *testing.T) {
		shapes := bypasses()
		shapes = append(shapes,
			bypass{"million small maps", build(func(p *ps) {
				p.st(1, msgRecord).list(1_000_000)
				for range 1_000_000 {
					p.raw(0xA1, 0x81, 'a', 0x01)
				}
			})},
			bypass{"500,000 statuses", build(func(p *ps) {
				p.st(1, msgSuccess).dict(1).str("statuses").list(500_000)
				for range 500_000 {
					p.raw(0xA0)
				}
			})},
			bypass{"list nesting 100,000", append(append([]byte{0xB1, 0x71}, bytes.Repeat([]byte{0x91}, 100_000)...), 0x90)},
		)
		for _, s := range shapes {
			f := &boltServer{answer: answering([]string{"x"}, s.msg)}
			if s.msg[1] == msgSuccess && !strings.Contains(s.name, "statuses") {
				f.hello = s.msg
			}
			f.start(t)
			var direct fetched
			before, beforeTime := measured(func() { direct = read(ctx, f.direct(t), "demo", "RETURN x") })
			var g *guard
			var err error
			after, afterTime := measured(func() { g, _, err = lookupThrough(t, f) })
			t.Logf("%-50s %6d wire bytes: driver alone %9d B in %9v (error %t); guarded %7d B in %9v, %v",
				s.name, len(s.msg), before, beforeTime.Round(time.Microsecond), direct.err != nil, after, afterTime.Round(time.Microsecond), g.refusal())
			if err == nil {
				t.Errorf("%s: the guarded call succeeded", s.name)
			}
		}
	})

	t.Run("zones", func(t *testing.T) {
		const n = 20_000
		values := make([][]byte, n)
		for i, id := range unknownZones(42, n) {
			values[i] = build(func(p *ps) { p.st(3, 'i').int(1).int(0).str(id) })
		}
		f := (&boltServer{answer: answering([]string{"x"}, recordOf(values...))}).start(t)
		start := heap()
		if out := read(ctx, f.direct(t), "demo", "RETURN x"); out.err != nil {
			t.Fatal(out.err)
		}
		kept := heap() - start
		start = heap()
		g, _, _ := lookupThrough(t, f)
		guarded := int64(heap()) - int64(start)
		t.Logf("%d unknown zone ids: the driver alone keeps %d B for the life of the process; guarded %d B (%v)", n, kept, guarded, g.refusal())
	})

	t.Run("valid traffic", func(t *testing.T) {
		// The guard alone against a plain copy, over 24 MB of records.
		var stream []byte
		stream = append(stream, legacy(5, 4)...)
		stream = append(stream, chunk(meta(msgSuccess, 0, nil), maxChunk)...)
		long := strings.Repeat("v", 100)
		row := recordOf(build(func(p *ps) { p.str(long) }), build(func(p *ps) { p.int(1 << 40) }),
			build(func(p *ps) { p.float(0.5) }), build(func(p *ps) { node5(p, 7) }))
		for len(stream) < 24<<20 {
			stream = append(stream, chunk(row, maxChunk)...)
		}
		copied, copyTime := measured(func() { io.Copy(io.Discard, bytes.NewReader(stream)) })
		g := newGuard()
		var err error
		passed, passTime := measured(func() { err = g.pass(io.Discard, bytes.NewReader(stream)) })
		if g.refusal() != nil {
			t.Fatalf("refused valid traffic: %v %v", err, g.refusal())
		}
		mb := float64(len(stream)) / (1 << 20)
		t.Logf("%.0f MiB of records: copy %v (%d B), guard %v (%d B), %.0f MiB/s through the guard, modeled heap %d MiB",
			mb, copyTime.Round(time.Microsecond), copied, passTime.Round(time.Microsecond), passed, mb/passTime.Seconds(), spent(g)>>20)

		// A read of 10,000 rows through the driver, directly and guarded.
		rows := make([][]byte, 10_000)
		for i := range rows {
			rows[i] = row
		}
		f := (&boltServer{answer: answering([]string{"s", "i", "f", "n"}, rows...)}).start(t)
		d := f.direct(t)
		read(ctx, d, "demo", "RETURN x")
		var direct, through fetched
		before, beforeTime := measured(func() { direct = read(ctx, d, "demo", "RETURN x") })
		readGuarded(t, f, "RETURN x")
		after, afterTime := measured(func() { through, _ = readGuarded(t, f, "RETURN x") })
		if direct.err != nil || through.err != nil || len(through.records) != len(rows) {
			t.Fatalf("reads failed: %v %v %d", direct.err, through.err, len(through.records))
		}
		t.Logf("10,000 rows: driver alone %d B in %v; through the relay and the guard %d B in %v (with a new connection)",
			before, beforeTime.Round(time.Microsecond), after, afterTime.Round(time.Microsecond))
	})

	t.Run("chunks", func(t *testing.T) {
		// 4 MiB in one-byte chunks: the driver grows its buffer by 4 KiB a
		// chunk, the guard forwards chunks of 64 KiB.
		big := recordOf(build(func(p *ps) { p.str(strings.Repeat("c", 4<<20)) }))
		f := (&boltServer{answer: answering([]string{"x"}, big), frame: framedOnce(1, big)}).start(t)
		var direct fetched
		before, beforeTime := measured(func() { direct = read(ctx, f.direct(t), "demo", "RETURN x") })
		var through fetched
		after, afterTime := measured(func() { through, _ = readGuarded(t, f, "RETURN x") })
		if direct.err != nil || through.err != nil {
			t.Fatalf("reads failed: %v %v", direct.err, through.err)
		}
		t.Logf("4 MiB in one-byte chunks: driver alone %d MiB allocated in %v; guarded %d MiB in %v",
			before>>20, beforeTime.Round(time.Millisecond), after>>20, afterTime.Round(time.Millisecond))

		// 16 MiB in chunks of 64 KiB: what the dechunker still costs.
		big = recordOf(build(func(p *ps) { p.str(strings.Repeat("c", 16<<20)) }))
		f = (&boltServer{answer: answering([]string{"x"}, big), frame: framedOnce(maxChunk, big)}).start(t)
		after, afterTime = measured(func() { through, _ = readGuarded(t, f, "RETURN x") })
		if through.err != nil {
			t.Fatal(through.err)
		}
		t.Logf("16 MiB in chunks of 64 KiB, guarded: %d MiB allocated in %v", after>>20, afterTime.Round(time.Millisecond))
	})

	t.Run("budget", func(t *testing.T) {
		// A read that keeps sending 1 MiB rows: the call stops at its budget.
		var mib bytes.Buffer
		writeRecord(&mib, 1<<20, false)
		rows := make([][]byte, 200)
		for i := range rows {
			rows[i] = mib.Bytes()
		}
		f := (&boltServer{answer: answering([]string{"x"}, rows...)}).start(t)
		var direct fetched
		before, beforeTime := measured(func() { direct = read(ctx, f.direct(t), "demo", "RETURN x") })
		var through fetched
		var g *guard
		after, afterTime := measured(func() { through, g = readGuarded(t, f, "RETURN x") })
		t.Logf("200 rows of 1 MiB: driver alone %d MiB in %v (%d rows); guarded %d MiB in %v (%d rows, %v)",
			before>>20, beforeTime.Round(time.Millisecond), len(direct.records), after>>20, afterTime.Round(time.Millisecond), len(through.records), g.refusal())
		if !errors.Is(g.refusal(), errTooMuch) {
			t.Errorf("refusal %v", g.refusal())
		}
	})
}
