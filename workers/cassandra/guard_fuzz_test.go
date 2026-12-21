package cassandra

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	gocql "github.com/apache/cassandra-gocql-driver/v2"
)

// genType is a type of a column of a random result, and its random values.
type genType struct {
	option []byte
	value  func(r *rand.Rand) []byte
}

func genBytes(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func genText(r *rand.Rand) []byte {
	b := make([]byte, r.IntN(20))
	for i := range b {
		b[i] = byte('a' + r.IntN(26))
	}
	return b
}

func genFloat(r *rand.Rand) []byte {
	return binary.BigEndian.AppendUint32(nil, math.Float32bits(float32(r.NormFloat64()*100)))
}

// genCells returns n cells of value, some null when nulls is set.
func genCells(r *rand.Rand, n int, nulls bool, value func(r *rand.Rand) []byte) [][]byte {
	cells := make([][]byte, n)
	for i := range cells {
		if !nulls || r.IntN(5) > 0 {
			cells[i] = value(r)
		}
	}
	return cells
}

// lengthed writes cells as gocql reads the elements of collections, tuples
// and UDTs: each after its length, a null as -1.
func lengthed(cells ...[]byte) []byte {
	b := new(frame)
	for _, c := range cells {
		cellOf(b, c)
	}
	return b.Bytes()
}

func genTypes() []genType {
	fixed := func(n int) func(r *rand.Rand) []byte {
		return func(r *rand.Rand) []byte { return genBytes(r, n) }
	}
	ints := func(r *rand.Rand) []byte { return int32Cell(int(r.Int32())) }
	list := func(value func(r *rand.Rand) []byte) func(r *rand.Rand) []byte {
		return func(r *rand.Rand) []byte {
			n := r.IntN(6)
			return append(int32Cell(n), lengthed(genCells(r, n, false, value)...)...)
		}
	}
	return []genType{
		{typeBytes(9), ints},
		{typeBytes(2), fixed(8)},
		{typeBytes(0xd), genText},
		{typeBytes(1), genText},
		{typeBytes(3), func(r *rand.Rand) []byte { return genBytes(r, r.IntN(20)) }},
		{typeBytes(4), func(r *rand.Rand) []byte { return []byte{byte(r.IntN(2))} }},
		{typeBytes(7), func(r *rand.Rand) []byte {
			return binary.BigEndian.AppendUint64(nil, math.Float64bits(r.NormFloat64()*1e6))
		}},
		{typeBytes(8), genFloat},
		{typeBytes(0xc), fixed(16)},
		{typeBytes(0xf), fixed(16)},
		{typeBytes(0xb), func(r *rand.Rand) []byte { return binary.BigEndian.AppendUint64(nil, uint64(r.Int64N(1<<42))) }},
		{typeBytes(0x10), func(r *rand.Rand) []byte { return genBytes(r, []int{4, 16}[r.IntN(2)]) }},
		{typeBytes(0x13), fixed(2)},
		{typeBytes(0x14), fixed(1)},
		{typeBytes(0x11), fixed(4)},
		{typeBytes(0x12), func(r *rand.Rand) []byte { return binary.BigEndian.AppendUint64(nil, uint64(r.Int64N(86400e9))) }},
		{typeBytes(0xe), func(r *rand.Rand) []byte { return genBytes(r, 1+r.IntN(9)) }},
		{typeBytes(6), func(r *rand.Rand) []byte { return append(int32Cell(r.IntN(10)), genBytes(r, 1+r.IntN(9))...) }},
		{typeBytes(0x20, 9), list(ints)},
		{typeBytes(0x22, 0xd), list(genText)},
		{typeBytes(0x21, 0xd, 9), func(r *rand.Rand) []byte {
			n := r.IntN(5)
			var pairs [][]byte
			for range n {
				pairs = append(pairs, genText(r), ints(r))
			}
			return append(int32Cell(n), lengthed(pairs...)...)
		}},
		{typeBytes(0x21, 9, 0x20, 0xd), func(r *rand.Rand) []byte {
			n := r.IntN(4)
			var pairs [][]byte
			for range n {
				pairs = append(pairs, ints(r), list(genText)(r))
			}
			return append(int32Cell(n), lengthed(pairs...)...)
		}},
		{typeBytes(0x31, 2, 9, 0xd), func(r *rand.Rand) []byte {
			return lengthed(genCells(r, 1, true, ints)[0], genCells(r, 1, true, genText)[0])
		}},
		{build(func(b *frame) {
			b.s(0x30)
			b.text("demo")
			b.text("p")
			b.s(2)
			b.text("x")
			b.s(9)
			b.text("tags")
			b.Write(typeBytes(0x22, 0xd))
		}), func(r *rand.Rand) []byte {
			return lengthed(genCells(r, 1, true, ints)[0], genCells(r, 1, true, list(genText))[0])
		}},
		{customType("org.apache.cassandra.db.marshal.VectorType(org.apache.cassandra.db.marshal.FloatType,3)"), func(r *rand.Rand) []byte {
			return bytes.Join([][]byte{genFloat(r), genFloat(r), genFloat(r)}, nil)
		}},
		{customType("org.apache.cassandra.db.marshal.ListType(org.apache.cassandra.db.marshal.Int32Type)"), list(ints)},
	}
}

// genAnswer is a random valid answer to an EXECUTE of a SELECT: rows of
// random columns, after warnings and a custom payload at random.
func genAnswer(r *rand.Rand, stream int16) []byte {
	types := genTypes()
	var flags byte
	b := new(frame)
	if r.IntN(3) == 0 {
		flags |= flagWarning
		b.warn("first", "second")
	}
	if r.IntN(4) == 0 {
		flags |= flagPayload
		b.s(1)
		b.text("key")
		cellOf(b, genText(r))
	}
	cols := make([]genType, 1+r.IntN(6))
	options := make([][]byte, len(cols))
	for i := range cols {
		cols[i] = types[r.IntN(len(types))]
		options[i] = cols[i].option
	}
	rows := make([][][]byte, r.IntN(20))
	for i := range rows {
		for _, c := range cols {
			rows[i] = append(rows[i], genCells(r, 1, true, c.value)[0])
		}
	}
	b.Write(rowsBody(r.IntN(2), nil, options, rows))
	return head(0x84, flags, stream, opResult, b.Bytes())
}

// TestGuardPassesRandomFrames passes random valid answers byte for byte,
// however they arrive.
func TestGuardPassesRandomFrames(t *testing.T) {
	for seed := range uint64(300) {
		r := rand.New(rand.NewPCG(seed, 1))
		want := genAnswer(r, 2)
		w := newWatch(time.Second, 1)
		got, _, err := through(w, [][]byte{ask(2, opExecute, []byte("id"))}, want, r.IntN(len(want)+1))
		if err != nil || !bytes.Equal(got, want) || held(w) != 0 {
			t.Fatalf("seed %d: %v", seed, err)
		}
	}
}

// guardDialer dials the hostile server, through a guard when watch is set.
type guardDialer struct {
	h     *hostile
	watch *watch
}

func (d guardDialer) DialHost(ctx context.Context, _ *gocql.HostInfo) (*gocql.DialedHost, error) {
	conn, err := d.h.dial(ctx, "demo.example:9042")
	if err != nil {
		return nil, err
	}
	var c net.Conn = tunneledConn{conn}
	if d.watch != nil {
		c = newGuard(c, d.watch)
	}
	return &gocql.DialedHost{Conn: c, DisableCoalesce: true}, nil
}

// TestGuardChangesNoValue decodes random rows with gocql, with and without
// the guard, and finds the same values.
func TestGuardChangesNoValue(t *testing.T) {
	h := &hostile{answer: func(s served) ([]byte, bool) {
		_, n, ok := strings.Cut(s.q, "demo.fuzz_")
		if s.op != opExecute || !ok {
			return nil, false
		}
		seed, _ := strconv.ParseUint(n, 10, 64)
		return genAnswer(rand.New(rand.NewPCG(seed, 2)), s.stream), false
	}}
	w := newWatch(5*time.Second, 1)
	sessions := make([]*gocql.Session, 2)
	for i, d := range []guardDialer{{h: h}, {h: h, watch: w}} {
		cluster := gocql.NewCluster("127.0.0.1:9042")
		cluster.Logger = gocql.NewLogger(gocql.LogLevelNone)
		cluster.ProtoVersion = 4
		cluster.DisableSkipMetadata = true
		cluster.Events.DisableNodeStatusEvents = true
		cluster.Events.DisableSchemaEvents = true
		cluster.Events.DisableTopologyEvents = true
		cluster.Metadata.CacheMode = gocql.Disabled
		cluster.HostDialer = d
		cluster.Timeout = 5 * time.Second
		s, err := cluster.CreateSession()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		sessions[i] = s
	}
	total := 0
	for n := range 80 {
		q := fmt.Sprintf("SELECT * FROM demo.fuzz_%d", n)
		plain, err := sessions[0].Query(q).Iter().SliceMap()
		guarded, gerr := sessions[1].Query(q).Iter().SliceMap()
		if err != nil || gerr != nil || !reflect.DeepEqual(plain, guarded) {
			t.Fatalf("%s: %v %v\n%v\n%v", q, err, gerr, plain, guarded)
		}
		total += len(guarded)
	}
	if w.refusal() != nil || total < 300 {
		t.Fatal(w.refusal(), total)
	}
}

// FuzzGuardFrames passes any bytes that answer any request: what reaches
// gocql is the bytes as they came, the guard never fails within itself and
// holds nothing after.
func FuzzGuardFrames(f *testing.F) {
	for _, x := range session() {
		f.Add(x.request, x.answer)
	}
	for _, tc := range refusalCases() {
		if len(tc.bad) < 1<<16 {
			f.Add(bytes.Join(tc.asks, nil), append(bytes.Join(tc.prefix, nil), tc.bad...))
		}
	}
	for seed := range uint64(8) {
		f.Add(ask(2, opExecute, []byte("id")), genAnswer(rand.New(rand.NewPCG(seed, 3)), 2))
	}
	f.Fuzz(func(t *testing.T, requests, answers []byte) {
		w := newWatch(time.Second, 1)
		got, _, err := through(w, [][]byte{requests}, answers)
		if errors.Is(err, errGuard) || !bytes.HasPrefix(answers, got) || held(w) != 0 {
			t.Fatalf("%v, %d of %d bytes, %d held", err, len(got), len(answers), held(w))
		}
	})
}
