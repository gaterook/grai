package neo4j

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"flag"

	"math"
	"math/rand/v2"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bolt "github.com/neo4j/neo4j-go-driver/v6/neo4j"
)

// entropy is a random source that reads a fuzz input, then zeros. With
// zeros every choice of the generator is its first, simplest one.
// entropy is a rand.Source that returns the fuzz input eight bytes at a
// time, then a SplitMix64 sequence the input seeded: a source that ran dry
// would return zero forever, and rand's rejection sampling would never end.
type entropy struct {
	b     []byte
	state uint64
}

func (e *entropy) Uint64() uint64 {
	if len(e.b) >= 8 {
		x := binary.LittleEndian.Uint64(e.b)
		e.b = e.b[8:]
		e.state = e.state*0x9E3779B97F4A7C15 ^ x
		return x
	}
	for _, c := range e.b {
		e.state = e.state*31 + uint64(c)
	}
	e.b = nil
	e.state += 0x9E3779B97F4A7C15
	z := e.state
	z = (z ^ z>>30) * 0xBF58476D1CE4E5B9
	z = (z ^ z>>27) * 0x94D049BB133111EB
	return z ^ z>>31
}

// versions lists the Bolt versions the driver negotiates, as handshake
// answers: Bolt 6 and some of 5 through a manifest, the others legacy.
var versions = []struct {
	major, minor byte
	manifest     bool
}{{3, 0, false}, {4, 2, false}, {4, 4, false}, {5, 0, false}, {5, 4, true}, {5, 8, false}, {6, 0, true}, {6, 1, true}}

// zonesInUse are zone ids the generator writes. All of them load.
var zonesInUse = []string{"Europe/Paris", "America/New_York", "UTC", "Asia/Kolkata", "Australia/Lord_Howe"}

// gen writes random messages that the driver hydrates without error.
type gen struct {
	r         *rand.Rand
	major     int
	utc, uuid bool
}

func (g *gen) n(k int) int { return g.r.IntN(k) }

// int writes v in an encoding that holds it, not always the shortest.
func (g *gen) int(p *ps) {
	v := []int64{0, -1, 127, -16, -17, 128, -129, 32767, -32769, 1 << 40, math.MinInt64, math.MaxInt64, 5}[g.n(13)]
	if g.n(3) == 0 {
		v = int64(g.r.Uint64()) >> g.n(64)
	}
	width := 8
	switch {
	case v >= -16 && v < 128:
		width = 0
	case v >= math.MinInt8 && v <= math.MaxInt8:
		width = 1
	case v >= math.MinInt16 && v <= math.MaxInt16:
		width = 2
	case v >= math.MinInt32 && v <= math.MaxInt32:
		width = 4
	}
	if g.n(4) == 0 {
		width = []int{width, 1, 2, 4, 8}[g.n(5)]
		for width != 0 && width < 8 && (v < -1<<(8*width-1) || v >= 1<<(8*width-1)) {
			width *= 2
		}
	}
	switch width {
	case 0:
		p.raw(byte(v))
	case 1:
		p.raw(0xC8, byte(v))
	case 2:
		p.raw(0xC9).raw(binary.BigEndian.AppendUint16(nil, uint16(v))...)
	case 4:
		p.raw(0xCA).raw(binary.BigEndian.AppendUint32(nil, uint32(v))...)
	default:
		p.raw(0xCB).raw(binary.BigEndian.AppendUint64(nil, uint64(v))...)
	}
}

// text returns a string of a length around the boundaries of its encodings.
func (g *gen) text() string {
	n := []int{0, 1, 5, 15, 16, 255, 256, 3}[g.n(8)]
	if g.n(60) == 0 {
		n = 65535 + g.n(3)
	}
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(g.r.UintN(256))
	}
	return string(b)
}

func (g *gen) key() string {
	return []string{"a", "name", "since", "x", "", "operatorType", "code", "Ω"}[g.n(8)]
}

func (g *gen) float(p *ps) {
	p.float([]float64{0, -0.5, 1e300, math.Inf(1), math.Inf(-1), g.r.NormFloat64()}[g.n(6)])
}

// value writes any value, scalars only below depth 3.
func (g *gen) value(p *ps, depth int) {
	kinds := 19
	if depth >= 3 {
		kinds = 6
	}
	switch g.n(kinds) {
	case 0:
		g.int(p)
	case 1:
		g.float(p)
	case 2:
		p.str(g.text())
	case 3:
		p.bin([]byte(g.text()))
	case 4:
		p.raw([]byte{0xC0, 0xC2, 0xC3}[g.n(3)])
	case 5:
		if g.uuid {
			p.raw(0xE0).raw(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, g.r.Uint64()), g.r.Uint64())...)
		} else {
			g.int(p)
		}
	case 6:
		n := g.n(5)
		if g.n(20) == 0 {
			n = 16
		}
		p.list(n)
		for range n {
			g.value(p, depth+1)
		}
	case 7:
		g.dict(p, depth)
	case 8:
		g.node(p, depth)
	case 9:
		g.rel(p, depth)
	case 10:
		g.path(p, depth)
	case 11:
		p.st(3, 'X')
		g.int(p)
		g.float(p)
		g.float(p)
	case 12:
		p.st(4, 'Y')
		g.int(p)
		g.float(p)
		g.float(p)
		g.float(p)
	case 13:
		g.temporal(p)
	case 14:
		g.vector(p)
	case 15:
		p.st(4, '?').str(g.text())
		g.int(p)
		g.int(p)
		if g.n(2) == 0 {
			p.dict(1).str("message").str(g.text())
		} else {
			g.dict(p, depth)
		}
	default:
		g.temporal(p)
	}
}

func (g *gen) dict(p *ps, depth int) {
	n := g.n(4)
	p.dict(n)
	for range n {
		p.str(g.key())
		g.value(p, depth+1)
	}
}

func (g *gen) node(p *ps, depth int) {
	if g.major >= 5 {
		p.st(4, 'N')
	} else {
		p.st(3, 'N')
	}
	g.int(p)
	labels := make([]string, g.n(3))
	for i := range labels {
		labels[i] = g.key()
	}
	p.strs(labels...)
	g.dict(p, depth+1)
	if g.major >= 5 {
		p.str(g.text())
	}
}

func (g *gen) rel(p *ps, depth int) {
	if g.major >= 5 {
		p.st(8, 'R')
	} else {
		p.st(5, 'R')
	}
	g.int(p)
	g.int(p)
	g.int(p)
	p.str(g.key())
	g.dict(p, depth+1)
	if g.major >= 5 {
		p.str(g.text()).str(g.text()).str(g.text())
	}
}

func (g *gen) relNode(p *ps, depth int) {
	if g.major >= 5 {
		p.st(4, 'r')
	} else {
		p.st(3, 'r')
	}
	g.int(p)
	p.str(g.key())
	g.dict(p, depth+1)
	if g.major >= 5 {
		p.str(g.text())
	}
}

func (g *gen) path(p *ps, depth int) {
	p.st(3, 'P')
	nodes, rels := 1+g.n(3), g.n(3)
	p.list(nodes)
	for range nodes {
		g.node(p, depth+1)
	}
	p.list(rels)
	for range rels {
		g.relNode(p, depth+1)
	}
	pairs := 0
	if rels > 0 {
		pairs = g.n(4)
	}
	p.list(2 * pairs)
	for range pairs {
		rel := int64(1 + g.n(rels))
		if g.n(2) == 0 {
			rel = -rel
		}
		p.int(rel).int(int64(g.n(nodes)))
	}
}

func (g *gen) temporal(p *ps) {
	ints := func(n int) {
		for range n {
			g.int(p)
		}
	}
	switch g.n(7) {
	case 0:
		p.st(1, 'D')
		ints(1)
	case 1:
		p.st(2, 'T')
		ints(2)
	case 2:
		p.st(1, 't')
		ints(1)
	case 3:
		p.st(2, 'd')
		ints(2)
	case 4:
		p.st(4, 'E')
		ints(4)
	case 5:
		p.st(3, map[bool]byte{false: 'F', true: 'I'}[g.utc])
		ints(3)
	default:
		p.st(3, map[bool]byte{false: 'f', true: 'i'}[g.utc])
		ints(2)
		p.str(zonesInUse[g.n(len(zonesInUse))])
	}
}

func (g *gen) vector(p *ps) {
	kinds := []struct {
		marker byte
		width  int
	}{{0xC1, 8}, {0xC6, 4}, {0xC8, 1}, {0xC9, 2}, {0xCA, 4}, {0xCB, 8}}
	k := kinds[g.n(len(kinds))]
	n := g.n(5)
	var b []byte
	for range n {
		switch k.marker {
		case 0xC1:
			b = binary.BigEndian.AppendUint64(b, math.Float64bits(g.r.NormFloat64()))
		case 0xC6:
			b = binary.BigEndian.AppendUint32(b, math.Float32bits(float32(g.r.NormFloat64())))
		default:
			for range k.width {
				b = append(b, byte(g.r.UintN(256)))
			}
		}
	}
	p.st(2, 'V').bin([]byte{k.marker}).bin(b)
}

// summary writes the SUCCESS that ends a stream of records.
func (g *gen) summary() []byte {
	var p ps
	entries := 0
	var body ps
	add := func(key string, f func()) {
		if g.n(2) == 0 {
			return
		}
		entries++
		body.str(key)
		f()
	}
	add("type", func() { body.str([]string{"r", "w", "rw", "s"}[g.n(4)]) })
	add("t_last", func() { g.int(&body) })
	add("db", func() { body.str(g.key()) })
	add("bookmark", func() { body.str(g.text()) })
	add("has_more", func() { body.boolean(false) })
	add("stats", func() {
		keys := []string{"nodes-created", "relationships-deleted", "properties-set", "contains-updates", "contains-system-updates", "system-updates", "future-counter"}
		n := g.n(4)
		body.dict(n)
		for range n {
			k := keys[g.n(len(keys))]
			body.str(k)
			if k == "contains-updates" || k == "contains-system-updates" {
				body.boolean(g.n(2) == 0)
			} else {
				g.int(&body)
			}
		}
	})
	plan := func() {
		body.dict(4).str("operatorType").str(g.key()).str("identifiers").strs(g.key()).str("args")
		g.dict(&body, 1)
		body.str("children").list(1)
		g.dict(&body, 1)
	}
	add("plan", plan)
	add("profile", func() {
		body.dict(5).str("operatorType").str(g.key()).str("dbHits")
		g.int(&body)
		body.str("rows")
		g.int(&body)
		body.str("pageCacheHitRatio")
		g.float(&body)
		body.str("children").list(1).dict(1).str("operatorType").str("x")
	})
	add("notifications", func() {
		n := g.n(3)
		body.list(n)
		for range n {
			body.dict(3).str("code").str(g.key()).str("title").str(g.text()).str("position").dict(2).str("line")
			g.int(&body)
			body.str("column")
			g.value(&body, 2)
		}
	})
	add("statuses", func() {
		n := g.n(3)
		body.list(n)
		for range n {
			if g.n(4) == 0 {
				g.value(&body, 2)
				continue
			}
			body.dict(3).str("gql_status").str(g.key()).str("status_description").str(g.text()).str("diagnostic_record")
			g.dict(&body, 2)
		}
	})
	add("rt", func() {
		body.dict(3).str("ttl")
		g.int(&body)
		body.str("db").str(g.key()).str("servers").list(1).dict(2).str("role").str("READ").str("addresses").strs(g.key())
	})
	add("patch_bolt", func() { body.strs(g.key()) })
	add(g.key()+"_future", func() { g.value(&body, 1) })
	p.st(1, msgSuccess).dict(entries)
	p.Write(body.Bytes())
	return p.Bytes()
}

// failure writes a FAILURE whose cause nests up to depth.
func (g *gen) failure(depth int) []byte {
	var body ps
	entries := 0
	add := func(key string, f func()) {
		if g.n(2) == 0 {
			return
		}
		entries++
		body.str(key)
		f()
	}
	add([]string{"code", "neo4j_code"}[g.n(2)], func() { body.str("Neo.ClientError.Statement." + g.key()) })
	add("message", func() { body.str(g.text()) })
	add("gql_status", func() { body.str(g.key()) })
	add("description", func() { body.str(g.text()) })
	add("diagnostic_record", func() { g.dict(&body, 1) })
	if depth > 0 {
		add("cause", func() { body.Write(g.failure(depth - 1)[2:]) })
	}
	add("future", func() { g.value(&body, 1) })
	var p ps
	p.st(1, msgFailure).dict(entries)
	p.Write(body.Bytes())
	return p.Bytes()
}

// scenario is one conversation of a fake server: its handshake, the answer
// to HELLO, to the RUN and to the PULL.
type scenario struct {
	major, minor byte
	handshake    []byte
	hello, run   []byte
	pull         [][]byte
	chunks       []int // the chunk size of each message, then of the next
}

func newScenario(r *rand.Rand) scenario {
	v := versions[r.IntN(len(versions))]
	s := scenario{major: v.major, minor: v.minor, handshake: legacy(v.major, v.minor)}
	if v.manifest {
		s.handshake = manifest([]byte{0}, [3]byte{v.major, v.minor, 0})
	}
	g := &gen{r: r, major: int(v.major), utc: v.major >= 5, uuid: v.major == 6 && v.minor >= 1}
	patch := v.major == 4 && v.minor >= 3 && r.IntN(2) == 0
	g.utc = g.utc || patch
	s.hello = meta(msgSuccess, 3, func(p *ps) {
		p.str("server").str("Neo4j/" + g.key()).str("connection_id").str("bolt-" + g.key())
		if patch {
			p.str("patch_bolt").strs("utc")
		} else {
			p.str("hints").dict(1).str("future.hint")
			g.value(p, 2)
		}
	})
	fields := make([]string, 1+r.IntN(3))
	for i := range fields {
		fields[i] = g.key()
	}
	s.run = meta(msgSuccess, 3, func(p *ps) {
		p.str("fields").strs(fields...).str("t_first").int(int64(r.IntN(1000))).str("qid")
		g.int(p)
	})
	for range r.IntN(4) {
		s.pull = append(s.pull, recordOf(build(func(p *ps) { g.value(p, 1) }), build(func(p *ps) { g.value(p, 0) })))
	}
	if r.IntN(5) == 0 {
		s.pull = append(s.pull, g.failure(r.IntN(3)))
	} else {
		s.pull = append(s.pull, g.summary())
	}
	for range 2 + len(s.pull) {
		s.chunks = append(s.chunks, []int{1, 2, 3, 7, 64, 1000, maxChunk}[r.IntN(7)])
	}
	return s
}

// database is the database a read names: none on Bolt 3, which has one.
func (s scenario) database() string {
	if s.major == 3 {
		return ""
	}
	return "demo"
}

// frame frames the scenario's messages in their chunk sizes, with keep-alives.
func (s scenario) frame() func([]byte) []byte {
	var i atomic.Int64
	return func(msg []byte) []byte {
		size := s.chunks[int(i.Add(1)-1)%len(s.chunks)]
		return append([]byte{0, 0}, chunk(msg, size)...)
	}
}

// checkBytes passes the scenario's stream through the guard and expects
// every message to reach the driver as the server sent it.
func checkBytes(t testing.TB, s scenario) {
	t.Helper()
	msgs := append([][]byte{s.hello, s.run}, s.pull...)
	stream := append([]byte(nil), s.handshake...)
	frame := s.frame()
	for _, m := range msgs {
		stream = append(stream, frame(m)...)
	}
	out, g, _ := run(stream)
	if g.refusal() != nil {
		t.Fatalf("Bolt %d.%d: refused %v\n%x", s.major, s.minor, g.refusal(), msgs)
	}
	if !bytes.HasPrefix(out, s.handshake) {
		t.Fatalf("handshake %x", out)
	}
	got, rest := messages(t, out[len(s.handshake):])
	if len(got) != len(msgs) || rest != nil {
		t.Fatalf("forwarded %d messages and %x, want %d", len(got), rest, len(msgs))
	}
	for i := range msgs {
		if !bytes.Equal(got[i], msgs[i]) {
			t.Fatalf("message %d changed:\n%x\n%x", i, got[i], msgs[i])
		}
	}
}

// outcome is what a read returned, without the server's address.
type outcome struct {
	Keys    []string
	Records [][]any
	Summary any
	Err     string
	Failure any
}

func outcomeOf(f fetched) outcome {
	o := outcome{Keys: f.keys, Records: f.records}
	if f.err != nil {
		o.Err = f.err.Error()
		var n4j *bolt.Neo4jError
		if errors.As(f.err, &n4j) {
			o.Failure = *n4j
		}
	}
	if s := f.summary; s != nil {
		c := s.Counters()
		db := ""
		if d := s.Database(); d != nil {
			db = d.Name()
		}
		o.Summary = []any{
			s.QueryType(), db, s.Plan(), s.Profile(), s.Notifications(), s.GqlStatusObjects(),
			s.ResultAvailableAfter(), s.ResultConsumedAfter(), s.Server().Agent(), s.Server().ProtocolVersion(),
			c.NodesCreated(), c.NodesDeleted(), c.RelationshipsCreated(), c.RelationshipsDeleted(), c.PropertiesSet(),
			c.LabelsAdded(), c.LabelsRemoved(), c.IndexesAdded(), c.IndexesRemoved(), c.ConstraintsAdded(),
			c.ConstraintsRemoved(), c.SystemUpdates(), c.ContainsUpdates(), c.ContainsSystemUpdates(),
		}
	}
	return o
}

// checkDriver reads the scenario with the driver, directly and through the
// guarded relay, and expects the same values, summary and error.
func checkDriver(t testing.TB, s scenario) {
	t.Helper()
	f := (&boltServer{
		handshake: s.handshake,
		hello:     s.hello,
		answer:    func(string) ([]byte, [][]byte) { return s.run, s.pull },
		frame:     s.frame(),
	}).start(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	direct := outcomeOf(read(ctx, f.direct(t), s.database(), "RETURN x"))
	c := f.guarded(t)
	failures := dialFailures.Load()
	guarded := outcomeOf(read(ctx, c.driver, s.database(), "RETURN x"))
	// A fuzzer opens connections faster than closed ones free their ports.
	if dialFailures.Load() != failures || strings.Contains(direct.Err+guarded.Err, "can't assign requested address") {
		t.Skip("out of local ports")
	}
	if err := c.guard.refusal(); err != nil {
		t.Fatalf("Bolt %d.%d: the guard refused %v", s.major, s.minor, err)
	}
	if direct.Err != "" && direct.Failure == nil {
		t.Fatalf("Bolt %d.%d: the driver failed without the guard: %s", s.major, s.minor, direct.Err)
	}
	if !reflect.DeepEqual(direct, guarded) {
		t.Fatalf("Bolt %d.%d: the driver read\n%#v\nwithout the guard and\n%#v\nwith it", s.major, s.minor, direct, guarded)
	}
}

// TestGuardDifferential generates valid conversations for every version the
// driver negotiates: each passes the guard byte for byte and the driver reads
// the same through the guard as without it.
func TestGuardDifferential(t *testing.T) {
	seen := map[[2]byte]int{}
	for seed := range uint64(600) {
		s := newScenario(rand.New(rand.NewPCG(seed, 7)))
		seen[[2]byte{s.major, s.minor}]++
		checkBytes(t, s)
		if seed%6 == 0 {
			checkDriver(t, s)
		}
	}
	if len(seen) != len(versions) {
		t.Fatalf("versions covered: %v", seen)
	}
}

// FuzzGuardDifferential is TestGuardDifferential with the fuzzer choosing.
// driverChecks spaces out the fuzzer's checks through the driver. Each opens
// five connections, and a closed connection holds its port for half a
// minute: a fuzzer that checked every input would run the machine out of
// ports.
var driverChecks struct {
	sync.Mutex
	last time.Time
}

// spaced reports whether to check this input through the driver: always in a
// test, ten times a second at most while fuzzing.
func spaced() bool {
	if f := flag.Lookup("test.fuzz"); f == nil || f.Value.String() == "" {
		return true
	}
	driverChecks.Lock()
	defer driverChecks.Unlock()
	if time.Since(driverChecks.last) < 100*time.Millisecond {
		return false
	}
	driverChecks.last = time.Now()
	return true
}

func FuzzGuardDifferential(f *testing.F) {
	for seed := range 16 {
		f.Add(binary.LittleEndian.AppendUint64(nil, uint64(seed)*0x9E3779B97F4A7C15))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		s := newScenario(rand.New(&entropy{b: data}))
		checkBytes(t, s)
		if spaced() {
			checkDriver(t, s)
		}
	})
}

// bounded walks a PackStream value knowing nothing of Bolt and reports
// whether every length it announces fits in the bytes that follow. It is
// independent of the guard, so that a fuzz input the guard wrongly accepts
// never reaches the driver with a count it would allocate.
func bounded(b []byte) bool {
	var walk func(depth int) bool
	take := func(n int) bool {
		if n < 0 || n > len(b) {
			return false
		}
		b = b[n:]
		return true
	}
	size := func(width int) int {
		if width > len(b) {
			return -1
		}
		n := 0
		for _, x := range b[:width] {
			n = n<<8 | int(x)
		}
		b = b[width:]
		return n
	}
	walk = func(depth int) bool {
		if len(b) == 0 || depth > 1000 {
			return false
		}
		m := b[0]
		b = b[1:]
		items := 0
		switch {
		case m < 0x80 || m >= 0xF0 || m == 0xC0 || m == 0xC2 || m == 0xC3:
			return true
		case m == 0xC1:
			return take(8)
		case m >= 0xC8 && m <= 0xCB:
			return take(1 << (m - 0xC8))
		case m == 0xE0:
			return take(16)
		case m >= 0x80 && m <= 0x8F:
			return take(int(m & 0x0F))
		case m >= 0xD0 && m <= 0xD2:
			return take(size(1 << (m - 0xD0)))
		case m >= 0xCC && m <= 0xCE:
			return take(size(1 << (m - 0xCC)))
		case m >= 0x90 && m <= 0x9F:
			items = int(m & 0x0F)
		case m >= 0xD4 && m <= 0xD6:
			items = size(1 << (m - 0xD4))
		case m >= 0xA0 && m <= 0xAF:
			items = 2 * int(m&0x0F)
		case m >= 0xD8 && m <= 0xDA:
			items = 2 * size(1<<(m-0xD8))
		case m >= 0xB0 && m <= 0xBF:
			items = int(m & 0x0F)
			if !take(1) {
				return false
			}
		default:
			return false
		}
		if items < 0 || items > len(b) {
			return false
		}
		for range items {
			if !walk(depth + 1) {
				return false
			}
		}
		return true
	}
	return walk(0) && len(b) == 0
}

// FuzzGuardMutations feeds arbitrary messages to the guard after a HELLO and
// a RUN. Whatever it accepts must be bounded, and a RECORD, SUCCESS or
// FAILURE it accepts must reach the driver's caller without a protocol error.
func FuzzGuardMutations(f *testing.F) {
	for _, msg := range valid() {
		f.Add(byte(4), msg)
	}
	for i := range uint64(12) {
		s := newScenario(rand.New(rand.NewPCG(i, 9)))
		for _, m := range s.pull {
			f.Add(byte(i), m)
		}
	}
	f.Add(byte(4), []byte{0xB1, 0x71, 0x91, 0xD6, 0x00, 0x0F, 0x42, 0x40})
	f.Fuzz(func(t *testing.T, version byte, msg []byte) {
		v := versions[int(version)%len(versions)]
		s := scenario{major: v.major, minor: v.minor, handshake: legacy(v.major, v.minor)}
		s.hello = meta(msgSuccess, 1, func(p *ps) { p.str("server").str("Neo4j/5") })
		s.run = meta(msgSuccess, 1, func(p *ps) { p.str("fields").strs("x") })
		stream := append(append([]byte(nil), s.handshake...), framed(1+int(version)%97, s.hello, s.run, msg)...)
		_, g, _ := run(stream)
		if g.refusal() != nil || len(msg) < 2 {
			return
		}
		if !bounded(msg) {
			t.Fatalf("accepted a message whose counts exceed its bytes: %x", msg)
		}
		if msg[1] == msgIgnored || !spaced() {
			return
		}
		s.pull = [][]byte{msg}
		if msg[1] == msgRecord {
			s.pull = append(s.pull, meta(msgSuccess, 0, nil))
		}
		f := (&boltServer{
			handshake: s.handshake, hello: s.hello,
			answer: func(string) ([]byte, [][]byte) { return s.run, s.pull },
		}).start(t)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		out := read(ctx, f.direct(t), s.database(), "RETURN x")
		if out.err != nil && strings.Contains(out.err.Error(), "can't assign requested address") {
			t.Skip("out of local ports")
		}
		var n4j *bolt.Neo4jError
		switch {
		case msg[1] == msgFailure && !errors.As(out.err, &n4j):
			t.Fatalf("FAILURE %x read as %v", msg, out.err)
		case msg[1] != msgFailure && out.err != nil:
			t.Fatalf("%x accepted by the guard, rejected by the driver: %v", msg, out.err)
		case msg[1] == msgRecord && len(out.records) != 1:
			t.Fatalf("%x read as %d records", msg, len(out.records))
		}
	})
}

func TestBounded(t *testing.T) {
	for _, msg := range valid() {
		if !bounded(msg) {
			t.Errorf("%x", msg)
		}
	}
	for _, msg := range [][]byte{{0xB1, 0x71, 0x91, 0xD6, 0x00, 0x0F, 0x42, 0x40}, {0xB1, 0x71, 0xD0}, {0x91}, {0xA1, 0x81, 'a'}, {0xB1, 0x71, 0x90, 0x01}} {
		if bounded(msg) {
			t.Errorf("%x", msg)
		}
	}
}
