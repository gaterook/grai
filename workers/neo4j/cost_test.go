package neo4j

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

// raceEnabled is set when the race detector runs, which changes what the
// driver allocates.
var raceEnabled bool

// costShape is a message holding n copies of one value, where the driver
// keeps it: a RECORD's values or an entry of a SUCCESS or FAILURE.
type costShape struct {
	name  string
	major byte
	wrap  string
	n     int
	value func(p *ps, i int)
}

// message returns the shape's message with n values.
func (s costShape) message(n int) []byte {
	values := build(func(p *ps) {
		for i := range n {
			s.value(p, i)
		}
	})
	switch s.wrap {
	case "record":
		return build(func(p *ps) { p.st(1, msgRecord).list(n).raw(values...) })
	case "plan", "profile":
		return meta(msgSuccess, 2, func(p *ps) {
			p.str("type").str("r").str(s.wrap).dict(2).str("operatorType").str("Root").str("children").list(n).raw(values...)
		})
	case "stats", "hints", "unknown map":
		key := map[string]string{"stats": "stats", "hints": "hints", "unknown map": "future"}[s.wrap]
		return meta(msgSuccess, 2, func(p *ps) { p.str("type").str("r").str(key).dict(n).raw(values...) })
	case "diagnostic_record":
		return meta(msgFailure, 2, func(p *ps) { p.str("message").str("m").str(s.wrap).dict(n).raw(values...) })
	case "cause":
		return build(func(p *ps) { p.st(1, msgFailure).raw(values...).dict(0) })
	default: // a list in a SUCCESS
		return meta(msgSuccess, 2, func(p *ps) { p.str("type").str("r").str(s.wrap).list(n).raw(values...) })
	}
}

// answer is the fake server's answer to a read: msg is a record of the
// result or, for a SUCCESS or FAILURE, the end of it.
func (s costShape) answer(msg []byte) func(string) ([]byte, [][]byte) {
	if s.wrap == "record" {
		return answering([]string{"x"}, msg)
	}
	return func(string) ([]byte, [][]byte) {
		return meta(msgSuccess, 1, func(p *ps) { p.str("fields").strs("x") }), [][]byte{msg}
	}
}

// readAllocation returns the least the driver allocates over reads with the
// answer, on a connection whose buffers already hold it.
func readAllocation(t *testing.T, major byte, answer func(string) ([]byte, [][]byte)) int64 {
	f := &boltServer{handshake: legacy(major, 4), answer: answer}
	if major == 6 {
		f.handshake = legacy(6, 1)
	}
	// The fake server frames each message once, so that what a read
	// allocates is the driver's.
	var mu sync.Mutex
	framed := map[string][]byte{}
	f.frame = func(msg []byte) []byte {
		mu.Lock()
		defer mu.Unlock()
		b, ok := framed[string(msg)]
		if !ok {
			b = chunk(msg, maxChunk)
			framed[string(msg)] = b
		}
		return b
	}
	d := f.start(t).direct(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	read(ctx, d, "demo", "RETURN x")
	least := ^uint64(0)
	for range 3 {
		least = min(least, allocated(func() { read(ctx, d, "demo", "RETURN x") }))
	}
	return int64(least)
}

// modeled returns what the guard charges for msg after a HELLO.
func modeled(major byte, msg []byte) (int64, error) {
	minor := byte(4)
	if major == 6 {
		minor = 1
	}
	_, g, _ := run(legacy(major, minor), framed(maxChunk, meta(msgSuccess, 0, nil), msg))
	return spent(g), g.refusal()
}

// TestCostModel checks that the heap the guard charges for a message is at
// least what the driver allocates to read it, shape by shape: what n more
// values of each shape cost.
func TestCostModel(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("measures allocation, which the race detector changes")
	}
	node5 := func(p *ps, i int) { p.st(4, 'N').int(int64(i)).strs("L").dict(1).str("k").int(1).str("4:x") }
	shapes := []costShape{
		{"tiny int", 5, "record", 20000, func(p *ps, i int) { p.raw(0x01) }},
		{"large int", 5, "record", 20000, func(p *ps, i int) { p.int(1 << 40) }},
		{"float", 5, "record", 20000, func(p *ps, i int) { p.float(0.5) }},
		{"null", 5, "record", 20000, func(p *ps, i int) { p.null() }},
		{"short string", 5, "record", 20000, func(p *ps, i int) { p.str("abcdefghij") }},
		{"empty string", 5, "record", 20000, func(p *ps, i int) { p.str("") }},
		{"bytes", 5, "record", 20000, func(p *ps, i int) { p.bin([]byte("abcdefghij")) }},
		{"empty list", 5, "record", 20000, func(p *ps, i int) { p.list(0) }},
		{"list of three", 5, "record", 20000, func(p *ps, i int) { p.list(3).raw(1, 2, 3) }},
		{"empty map", 5, "record", 20000, func(p *ps, i int) { p.dict(0) }},
		{"map of one", 5, "record", 20000, func(p *ps, i int) { p.dict(1).str("a").raw(1) }},
		{"map of nine", 5, "record", 5000, func(p *ps, i int) {
			p.dict(9)
			for k := range 9 {
				p.str(string(rune('a' + k))).raw(1)
			}
		}},
		{"map of thirty", 5, "record", 2000, func(p *ps, i int) {
			p.dict(30)
			for k := range 30 {
				p.str(fmt.Sprint(k)).raw(1)
			}
		}},
		{"node", 5, "record", 10000, node5},
		{"bare node", 5, "record", 10000, func(p *ps, i int) { p.st(4, 'N').int(1).list(0).dict(0).str("") }},
		{"relationship", 5, "record", 10000, func(p *ps, i int) {
			p.st(8, 'R').int(1).int(2).int(3).str("T").dict(0).str("").str("").str("")
		}},
		{"path", 5, "record", 2000, func(p *ps, i int) {
			p.st(3, 'P').list(3)
			for range 3 {
				p.st(4, 'N').int(1).list(0).dict(0).str("")
			}
			p.list(2)
			for range 2 {
				p.st(4, 'r').int(1).str("T").dict(0).str("")
			}
			p.list(4).int(1).int(1).int(-2).int(2)
		}},
		{"path of indexes", 5, "record", 100, func(p *ps, i int) {
			p.st(3, 'P').list(1).st(4, 'N').int(1).list(0).dict(0).str("").list(1).st(4, 'r').int(1).str("T").dict(0).str("")
			p.list(400)
			for range 200 {
				p.int(1).int(0)
			}
		}},
		{"point", 5, "record", 10000, func(p *ps, i int) { p.st(3, 'X').int(1).float(1).float(2) }},
		{"point 3d", 5, "record", 10000, func(p *ps, i int) { p.st(4, 'Y').int(1).float(1).float(2).float(3) }},
		{"date", 5, "record", 10000, func(p *ps, i int) { p.st(1, 'D').int(1) }},
		{"time", 5, "record", 10000, func(p *ps, i int) { p.st(2, 'T').int(1).int(60) }},
		{"local time", 5, "record", 10000, func(p *ps, i int) { p.st(1, 't').int(1) }},
		{"local date-time", 5, "record", 10000, func(p *ps, i int) { p.st(2, 'd').int(1).int(1) }},
		{"date-time", 5, "record", 10000, func(p *ps, i int) { p.st(3, 'I').int(1).int(1).int(60) }},
		{"date-time in a zone", 5, "record", 10000, func(p *ps, i int) { p.st(3, 'i').int(1).int(1).str("Europe/Paris") }},
		{"duration", 5, "record", 10000, func(p *ps, i int) { p.st(4, 'E').int(1).int(1).int(1).int(1) }},
		{"vector", 5, "record", 10000, func(p *ps, i int) { p.st(2, 'V').bin([]byte{0xC8}).bin(make([]byte, 16)) }},
		{"empty vector", 5, "record", 10000, func(p *ps, i int) { p.st(2, 'V').bin([]byte{0xC1}).bin(nil) }},
		{"unsupported", 5, "record", 10000, func(p *ps, i int) { p.st(4, '?').str("x").int(1).int(1).dict(0) }},
		{"uuid", 6, "record", 10000, func(p *ps, i int) { p.raw(0xE0).raw(make([]byte, 16)...) }},
		{"Bolt 4 node", 4, "record", 10000, func(p *ps, i int) { p.st(3, 'N').int(1 << 40).list(0).dict(0) }},
		{"Bolt 4 relationship", 4, "record", 10000, func(p *ps, i int) {
			p.st(5, 'R').int(1 << 40).int(1 << 40).int(1 << 40).str("T").dict(0)
		}},
		{"Bolt 4 path", 4, "record", 2000, func(p *ps, i int) {
			p.st(3, 'P').list(2).st(3, 'N').int(1<<40).list(0).dict(0).st(3, 'N').int(1 << 40).list(0).dict(0)
			p.list(1).st(3, 'r').int(1 << 40).str("T").dict(0).list(2).int(1).int(1)
		}},
		{"Bolt 4 date-time", 4, "record", 10000, func(p *ps, i int) { p.st(3, 'F').int(1).int(1).int(60) }},
		{"Bolt 4 date-time in a zone", 4, "record", 10000, func(p *ps, i int) { p.st(3, 'f').int(1).int(1).str("Europe/Paris") }},
		{"empty statuses", 5, "statuses", 20000, func(p *ps, i int) { p.dict(0) }},
		{"statuses", 5, "statuses", 5000, func(p *ps, i int) {
			p.dict(4).str("gql_status").str("01N00").str("status_description").str("d").str("neo4j_code").str("c").
				str("diagnostic_record").dict(2).str("_severity").str("WARNING").str("_position").dict(1).str("line").int(1)
		}},
		{"empty notifications", 5, "notifications", 20000, func(p *ps, i int) { p.dict(0) }},
		{"notifications", 5, "notifications", 5000, func(p *ps, i int) {
			p.dict(3).str("code").str("c").str("title").str("t").str("position").dict(2).str("line").int(1).str("column").int(1)
		}},
		{"plan children", 5, "plan", 10000, func(p *ps, i int) { p.dict(1).str("operatorType").str("x") }},
		{"plan children with identifiers", 5, "plan", 5000, func(p *ps, i int) {
			p.dict(2).str("operatorType").str("x").str("identifiers").strs("a", "b")
		}},
		{"profile children", 5, "profile", 10000, func(p *ps, i int) {
			p.dict(3).str("operatorType").str("x").str("dbHits").int(1).str("rows").int(1)
		}},
		{"stats", 5, "stats", 20000, func(p *ps, i int) { p.str(fmt.Sprint(i)).int(1) }},
		{"hints", 5, "hints", 20000, func(p *ps, i int) { p.str(fmt.Sprint(i)).int(1) }},
		{"unknown list", 5, "future", 20000, func(p *ps, i int) { p.dict(1).str("a").raw(1) }},
		{"unknown map", 5, "unknown map", 20000, func(p *ps, i int) { p.str(fmt.Sprint(i)).list(0) }},
		{"diagnostic record", 5, "diagnostic_record", 20000, func(p *ps, i int) { p.str(fmt.Sprint(i)).raw(1) }},
		{"causes", 5, "cause", 200, func(p *ps, i int) { p.dict(2).str("message").str("m").str("cause") }},
	}
	for _, s := range shapes {
		// What n more values cost the driver and the guard.
		small, large := s.message(s.n), s.message(2*s.n)
		chargedSmall, err := modeled(s.major, small)
		chargedLarge, err2 := modeled(s.major, large)
		if err != nil || err2 != nil {
			t.Errorf("%s: refused %v %v", s.name, err, err2)
			continue
		}
		used := readAllocation(t, s.major, s.answer(large)) - readAllocation(t, s.major, s.answer(small))
		charged := chargedLarge - chargedSmall
		t.Logf("%-32s driver %7.1f B per value, guard %7.1f, ratio %.2f", s.name, float64(used)/float64(s.n), float64(charged)/float64(s.n), float64(charged)/float64(max(used, 1)))
		if charged < used {
			t.Errorf("%s: the guard charges %d bytes for %d more values, the driver allocates %d", s.name, charged, s.n, used)
		}
	}
}
