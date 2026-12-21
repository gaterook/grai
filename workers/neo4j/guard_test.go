package neo4j

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

// node5 writes a Bolt 5 node.
func node5(p *ps, id int64, labels ...string) {
	p.st(4, 'N').int(id).strs(labels...).dict(1).str("name").str("Ada").str(fmt.Sprintf("4:x:%d", id))
}

// relNode5 writes a Bolt 5 relationship without its ends, as paths hold them.
func relNode5(p *ps, id int64) {
	p.st(4, 'r').int(id).str("KNOWS").dict(0).str(fmt.Sprintf("5:x:%d", id))
}

// valid holds messages the driver hydrates without error on Bolt 5.
func valid() map[string][]byte {
	return map[string][]byte{
		"hello": meta(msgSuccess, 4, func(p *ps) {
			p.str("server").str("Neo4j/5.26.0").str("connection_id").str("bolt-7")
			p.str("hints").dict(1).str("connection.recv_timeout_seconds").int(120)
			p.str("patch_bolt").strs("utc")
		}),
		"run": meta(msgSuccess, 3, func(p *ps) {
			p.str("fields").strs("a", "b").str("t_first").int(3).str("qid").int(-1)
		}),
		"summary": meta(msgSuccess, 9, func(p *ps) {
			p.str("type").str("rw").str("t_last").int(70000).str("db").str("demo").str("bookmark").str("FB:1")
			p.str("has_more").boolean(false)
			p.str("stats").dict(3).str("nodes-created").int(2).str("contains-updates").boolean(true).str("properties-set").int(300)
			p.str("plan").dict(3).str("operatorType").str("ProduceResults").str("identifiers").strs("n").str("children").list(1).dict(1).str("operatorType").str("AllNodesScan")
			p.str("statuses").list(1).dict(3).str("gql_status").str("00000").str("status_description").str("note: ok").
				str("diagnostic_record").dict(2).str("_severity").str("INFORMATION").str("_position").dict(2).str("line").int(1).str("column").int(1)
			p.str("notifications").list(1).dict(2).str("code").str("Neo.ClientNotification.x").str("title").str("t")
		}),
		"routing": meta(msgSuccess, 1, func(p *ps) {
			p.str("rt").dict(3).str("ttl").int(300).str("db").str("demo").str("servers").list(2)
			p.dict(2).str("role").str("ROUTE").str("addresses").strs("a:7687", "b:7687")
			p.dict(3).str("role").str("READ").str("addresses").strs("a:7687").str("future").list(1).int(1)
		}),
		"failure": meta(msgFailure, 5, func(p *ps) {
			p.str("neo4j_code").str("Neo.ClientError.Statement.SyntaxError").str("message").str("bad").str("gql_status").str("42001")
			p.str("diagnostic_record").dict(1).str("OPERATION").str("")
			p.str("cause").dict(2).str("message").str("deeper").str("cause").dict(1).str("code").str("x")
		}),
		"ignored": build(func(p *ps) { p.st(0, msgIgnored) }),
		"scalars": recordOf(
			[]byte{0xF0}, []byte{0x7F}, // tiny ints
			[]byte{0xC8, 0x80}, []byte{0xC9, 0x01, 0x00}, []byte{0xCA, 0, 1, 0, 0},
			[]byte{0xCB, 0x80, 0, 0, 0, 0, 0, 0, 0},
			[]byte{0xC8, 0x05}, // an int in a longer form than it needs
			build(func(p *ps) { p.float(2.5) }),
			build(func(p *ps) { p.str(strings.Repeat("s", 300)) }),
			build(func(p *ps) { p.bin([]byte{1, 2, 3}) }),
			[]byte{0xC0}, []byte{0xC3}, []byte{0xC2},
			build(func(p *ps) { p.list(2).dict(0).list(0) }),
		),
		"graph": recordOf(
			build(func(p *ps) { node5(p, 1, "Person") }),
			build(func(p *ps) {
				p.st(8, 'R').int(9).int(1).int(2).str("KNOWS").dict(1).str("since").int(2020).str("5:x:9").str("4:x:1").str("4:x:2")
			}),
			build(func(p *ps) {
				p.st(3, 'P').list(3)
				node5(p, 1)
				node5(p, 2)
				node5(p, 3)
				p.list(2)
				relNode5(p, 9)
				relNode5(p, 10)
				p.list(4).int(1).int(1).int(-2).int(2)
			}),
			build(func(p *ps) { p.st(3, 'P').list(1); node5(p, 1); p.list(0).list(0) }),
		),
		"spatial": recordOf(
			build(func(p *ps) { p.st(3, 'X').int(4326).float(1).float(2) }),
			build(func(p *ps) { p.st(4, 'Y').int(4979).float(1).float(2).float(3) }),
		),
		"temporal": recordOf(
			build(func(p *ps) { p.st(1, 'D').int(19000) }),
			build(func(p *ps) { p.st(2, 'T').int(3600e9).int(3600) }),
			build(func(p *ps) { p.st(1, 't').int(1) }),
			build(func(p *ps) { p.st(2, 'd').int(1e9).int(5) }),
			build(func(p *ps) { p.st(3, 'I').int(1e9).int(0).int(-3600) }),
			build(func(p *ps) { p.st(3, 'i').int(1e9).int(0).str("Europe/Paris") }),
			build(func(p *ps) { p.st(4, 'E').int(1).int(2).int(3).int(4) }),
		),
		"vector": recordOf(
			build(func(p *ps) { p.st(2, 'V').bin([]byte{0xC1}).bin(make([]byte, 16)) }),
			build(func(p *ps) { p.st(2, 'V').bin([]byte{0xC8}).bin([]byte{1, 2, 3}) }),
		),
		"unsupported": recordOf(build(func(p *ps) {
			p.st(4, '?').str("Something").int(9).int(9).dict(1).str("message").str("later")
		})),
	}
}

func TestGuardPassesMessages(t *testing.T) {
	msgs := valid()
	for name, msg := range msgs {
		t.Run(name, func(t *testing.T) {
			keepAlive := []byte{0, 0}
			out, g, err := run(legacy(5, 4), keepAlive, chunk(msg, 7), keepAlive)
			if !errors.Is(err, io.EOF) || g.refusal() != nil {
				t.Fatalf("pass ended with %v, refusal %v", err, g.refusal())
			}
			if !bytes.Equal(out[:4], legacy(5, 4)) {
				t.Fatalf("handshake %x", out[:4])
			}
			got, rest := messages(t, out[4:])
			if len(got) != 1 || !bytes.Equal(got[0], msg) || rest != nil {
				t.Fatalf("forwarded %x, rest %x, want %x", got, rest, msg)
			}
			if !bytes.HasPrefix(out[4:], keepAlive) || !bytes.HasSuffix(out, []byte{0, 0, 0, 0}) {
				t.Fatalf("keep-alives were not forwarded: %x", out)
			}
		})
	}
}

// TestGuardChunkOffsets splits messages at every offset, and into chunks of
// one byte, and expects the same decision and the same bytes each time.
func TestGuardChunkOffsets(t *testing.T) {
	cases := valid()
	cases["bad: string record"] = build(func(p *ps) { p.st(1, msgRecord).str("abc") })
	cases["bad: cut string"] = build(func(p *ps) { p.st(1, msgRecord).list(1).raw(0x85, 'a', 'b') })
	cases["bad: trailing"] = append(recordOf(build(func(p *ps) { p.int(1) })), 0x01)
	cases["bad: zone"] = recordOf(build(func(p *ps) { p.st(3, 'i').int(1).int(0).str("Nowhere/Zone_x") }))
	for name, msg := range cases {
		t.Run(name, func(t *testing.T) {
			want := refusal(5, 4, msg)
			if (want != nil) != strings.HasPrefix(name, "bad") {
				t.Fatalf("whole message: refusal %v", want)
			}
			frames := [][]byte{chunk(msg, 1)}
			for k := 1; k < len(msg); k++ {
				frames = append(frames, append(chunk(msg[:k], maxChunk)[:2+k], chunk(msg[k:], maxChunk)...))
			}
			for i, f := range frames {
				out, g, _ := run(legacy(5, 4), f)
				if got := g.refusal(); !errors.Is(got, want) && (got != nil || want != nil) {
					t.Fatalf("framing %d: refusal %v, want %v", i, got, want)
				}
				got, rest := messages(t, out[4:])
				switch {
				case want == nil && (len(got) != 1 || !bytes.Equal(got[0], msg) || rest != nil):
					t.Fatalf("framing %d forwarded %x %x", i, got, rest)
				case want != nil && len(got) != 0:
					t.Fatalf("framing %d ended a refused message: %x", i, got)
				}
			}
		})
	}
}

// TestGuardRechunks checks that a message split into small chunks reaches
// the driver in chunks as large as Bolt allows.
func TestGuardRechunks(t *testing.T) {
	// One long string, which the guard passes without looking at it, and
	// many small values, which it reads byte by byte.
	for _, msg := range [][]byte{
		recordOf(build(func(p *ps) { p.str(strings.Repeat("x", 200000)) })),
		build(func(p *ps) {
			p.st(1, msgRecord).list(200000)
			for range 200000 {
				p.raw(0x01)
			}
		}),
	} {
		out, g, _ := run(legacy(5, 4), chunk(msg, 100))
		if g.refusal() != nil {
			t.Fatal(g.refusal())
		}
		b := out[4:]
		var sizes []int
		for len(b) > 0 {
			n := int(binary.BigEndian.Uint16(b))
			sizes = append(sizes, n)
			b = b[2+n:]
		}
		want := []int{maxChunk, maxChunk, maxChunk, len(msg) - 3*maxChunk, 0}
		if fmt.Sprint(sizes) != fmt.Sprint(want) {
			t.Fatalf("chunks %v, want %v", sizes, want)
		}
	}
}

// TestGuardRefusesFieldCounts sends top-level messages whose structure size
// differs from the one field (none for IGNORED) that the hydrator asserts,
// with values that would fill the size the hydrator expects.
func TestGuardRefusesFieldCounts(t *testing.T) {
	for _, msg := range [][]byte{
		{0xB0, msgSuccess, 0xA0},
		{0xB1, msgIgnored},
		{0xB0, msgRecord, 0x90},
		{0xB0, msgFailure, 0xA0},
		{0xB2, msgSuccess, 0xA0, 0xA0},
		{0xB2, msgRecord, 0x90, 0x90},
	} {
		for _, v := range [][2]byte{{4, 4}, {5, 4}, {6, 1}} {
			if err := refusal(v[0], v[1], msg); !errors.Is(err, errBolt) {
				t.Errorf("Bolt %d.%d: %x: refusal %v", v[0], v[1], msg, err)
			}
		}
	}
}

// TestGuardRefusesFloatMarkers sends points whose coordinates carry another
// marker. The hydrator reads eight bytes as a float after any marker.
func TestGuardRefusesFloatMarkers(t *testing.T) {
	eight := make([]byte, 8)
	for _, marker := range []byte{0x01, 0xC0, 0xC8, 0xCB, 0xD0, 0xF0} {
		x := build(func(p *ps) { p.st(3, 'X').int(7203).raw(marker).raw(eight...).float(1) })
		y := build(func(p *ps) { p.st(4, 'Y').int(9157).float(1).float(2).raw(marker).raw(eight...) })
		for _, v := range [][]byte{x, y} {
			if err := refusal(5, 4, recordOf(v)); !errors.Is(err, errBolt) {
				t.Errorf("%x: refusal %v", v, err)
			}
		}
	}
}

// TestGuardDepthLimit passes values nested as deep as jsonbudget allows and
// refuses one level more.
func TestGuardDepthLimit(t *testing.T) {
	// The record's field list is at depth 1 and each list one deeper.
	nested := func(depth int) []byte {
		return append(append([]byte{0xB1, msgRecord}, bytes.Repeat([]byte{0x91}, depth-1)...), 0x90)
	}
	if err := refusal(5, 4, nested(jsonbudget.MaxDepth)); err != nil {
		t.Fatalf("depth %d: refusal %v", jsonbudget.MaxDepth, err)
	}
	if err := refusal(5, 4, nested(jsonbudget.MaxDepth+1)); !errors.Is(err, jsonbudget.ErrTooDeep) {
		t.Fatalf("depth %d: refusal %v", jsonbudget.MaxDepth+1, err)
	}
}

// TestRelayDropsAfterRefusal checks that once the guard refuses an answer,
// nothing more the driver sends reaches the server.
func TestRelayDropsAfterRefusal(t *testing.T) {
	g := newGuard()
	var server bytes.Buffer
	w := toServer{g, &server}
	w.Write([]byte("before"))
	g.refuse(errBolt)
	if n, err := w.Write([]byte("after")); n != 5 || err != nil {
		t.Fatalf("write after the refusal: %d %v", n, err)
	}
	if server.String() != "before" {
		t.Fatalf("the server got %q", server.String())
	}
}

// bypass is a message the critics found accepted by an earlier guard.
type bypass struct {
	name string
	msg  []byte
}

// bypasses announce a million values where the hydrator reads a type other
// than the one the bytes hold.
func bypasses() []bypass {
	const n = 1_000_000
	count := binary.BigEndian.AppendUint32(nil, n)
	return []bypass{
		{"record field is a string holding a list header", append([]byte{0xB1, 0x71, 0xD0, 0x05, 0xD6}, count...)},
		{"success field is a string holding a hints map", append([]byte{0xB1, 0x70, 0xD0, 0x0B, 0x85, 'h', 'i', 'n', 't', 's', 0xDA}, count...)},
		{"map key is a tiny int", append(append([]byte{0xB1, 0x71, 0x92, 0xA1, 0x01, 0xD0, 0x06, 0xD6}, count...), 0x00, 0xC0)},
		{"point field is a string", append(append(append([]byte{0xB1, 0x71, 0x92, 0xB3, 0x58, 0xD0, 0x17}, make([]byte, 18)...), 0xD6), append(count, 0x01, 0x01, 0xC0)...)},
		{"record field is an int", append([]byte{0xB1, 0x71, 0xCA}, count...)},
		{"hints is an int", append([]byte{0xB1, 0x70, 0xA1, 0x85, 'h', 'i', 'n', 't', 's', 0xCA}, count...)},
		{"patch_bolt is an int", append([]byte{0xB1, 0x70, 0xA1, 0x8A, 'p', 'a', 't', 'c', 'h', '_', 'b', 'o', 'l', 't', 0xCA}, count...)},
		{"uuid before Bolt 6.1", append(append([]byte{0xB1, 0x71, 0x92, 0xE0, 0xD6}, count...), append(make([]byte, 11), 0xC0)...)},
	}
}

// TestGuardRefusesBypasses replays the shapes that the design review found a
// structural check would accept and the hydrator would misread.
func TestGuardRefusesBypasses(t *testing.T) {
	for _, c := range bypasses() {
		t.Run(c.name, func(t *testing.T) {
			for _, v := range [][2]byte{{4, 4}, {5, 4}, {6, 0}} {
				if err := refusal(v[0], v[1], c.msg); !errors.Is(err, errBolt) {
					t.Fatalf("Bolt %d.%d: refusal %v", v[0], v[1], err)
				}
			}
			// Through the driver: the call fails with the refusal and the
			// driver never allocates what the message announces.
			f := &boltServer{answer: answering([]string{"x"}, c.msg)}
			if c.msg[1] == msgSuccess {
				f.hello = c.msg
			}
			g, used, err := lookupThrough(t, f.start(t))
			if !errors.Is(err, errBolt) || !errors.Is(g.refusal(), errBolt) {
				t.Fatalf("call failed with %v, refusal %v", err, g.refusal())
			}
			if used > 8<<20 {
				t.Fatalf("the call allocated %d bytes", used)
			}
		})
	}
}

// TestGuardRefusesHostileCounts sends counts and depths that would make the
// driver allocate or recurse without end. Each is refused while the guard
// allocates little.
func TestGuardRefusesHostileCounts(t *testing.T) {
	const n = 1_000_000
	count := func(marker byte) []byte { return append([]byte{marker}, binary.BigEndian.AppendUint32(nil, n)...) }
	nested := func(depth int, open, close []byte) []byte {
		return append(append([]byte{0xB1, 0x71}, bytes.Repeat(open, depth)...), close...)
	}
	cases := []struct {
		name  string
		major byte
		msgs  [][]byte
		want  error
	}{
		{"hints count", 5, [][]byte{append([]byte{0xB1, 0x70, 0xA1, 0x85, 'h', 'i', 'n', 't', 's'}, count(0xDA)...)}, errBolt},
		{"patch_bolt count", 4, [][]byte{append([]byte{0xB1, 0x70, 0xA1, 0x8A, 'p', 'a', 't', 'c', 'h', '_', 'b', 'o', 'l', 't'}, count(0xD6)...)}, errBolt},
		{"success map count", 5, [][]byte{append([]byte{0xB1, 0x70}, count(0xDA)...)}, errBolt},
		{"record count", 5, [][]byte{append([]byte{0xB1, 0x71}, count(0xD6)...)}, errBolt},
		{"string length", 5, [][]byte{append([]byte{0xB1, 0x71, 0x91}, count(0xD2)...)}, errBolt},
		{"path index count", 5, [][]byte{build(func(p *ps) {
			p.st(1, msgRecord).list(1).st(3, 'P').list(1)
			node5(p, 1)
			p.list(0).raw(count(0xD6)...)
		})}, errBolt},
		{"list nesting", 5, [][]byte{nested(100_000, []byte{0x91}, []byte{0x90})}, jsonbudget.ErrTooDeep},
		{"map nesting", 5, [][]byte{nested(100_000, []byte{0x91, 0xA1, 0x81, 'k'}, []byte{0x90})}, jsonbudget.ErrTooDeep},
		{"cause chain", 5, [][]byte{append(append([]byte{0xB1, 0x7F}, bytes.Repeat([]byte{0xA1, 0x85, 'c', 'a', 'u', 's', 'e'}, 100_000)...), 0xA0)}, jsonbudget.ErrTooDeep},
		{"million small maps", 5, [][]byte{build(func(p *ps) {
			p.st(1, msgRecord).list(n)
			for range n {
				p.raw(0xA1, 0x81, 'a', 0x01)
			}
		})}, jsonbudget.ErrTooLarge},
		{"million small maps in a summary", 5, [][]byte{build(func(p *ps) {
			p.st(1, msgSuccess).dict(1).str("x").list(n)
			for range n {
				p.raw(0xA1, 0x81, 'a', 0x01)
			}
		})}, jsonbudget.ErrTooLarge},
		{"million statuses", 5, [][]byte{build(func(p *ps) {
			p.st(1, msgSuccess).dict(1).str("statuses").list(n)
			for range n {
				p.raw(0xA0)
			}
		})}, jsonbudget.ErrTooLarge},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stream := append(legacy(c.major, 4), framed(maxChunk, c.msgs...)...)
			g := newGuard()
			out := bytes.NewBuffer(make([]byte, 0, len(stream)+1024))
			used := allocated(func() { g.pass(out, bytes.NewReader(stream)) })
			if !errors.Is(g.refusal(), c.want) {
				t.Fatalf("refusal %v, want %v", g.refusal(), c.want)
			}
			if got, _ := messages(t, out.Bytes()[4:]); len(got) != 0 {
				t.Fatalf("a refused message reached the driver whole")
			}
			if used > 1<<20 {
				t.Fatalf("the guard allocated %d bytes for a stream of %d", used, len(stream))
			}
		})
	}
}

// handshakeOf returns the version the guard reads from a handshake answer and
// what it forwards, or false when the answer selects no version.
func handshakeOf(answer []byte) (major, minor int, forwarded []byte, ok bool) {
	var out bytes.Buffer
	c := newGuard().newConn(&out, bytes.NewReader(answer))
	ok = c.handshake()
	c.flush()
	return c.major, c.minor, out.Bytes(), ok
}

// manifest writes a manifest handshake answer. Each offer is major, minor and
// the number of minors below it.
func manifest(capability []byte, offers ...[3]byte) []byte {
	b := []byte{0, 0, 0x01, 0xFF}
	b = binary.AppendUvarint(b, uint64(len(offers)))
	for _, o := range offers {
		b = append(b, 0, o[2], o[1], o[0]) // unused, range, minor, major
	}
	return append(b, capability...)
}

// TestGuardHandshake checks that the guard reads the version the driver
// chooses: from a legacy answer, or from a manifest as the driver selects
// it, compared with the confirmation the driver itself sends.
func TestGuardHandshake(t *testing.T) {
	legacies := []struct {
		answer       []byte
		major, minor int
	}{
		{legacy(3, 0), 3, 0}, {legacy(4, 2), 4, 2}, {legacy(4, 4), 4, 4}, {legacy(5, 0), 5, 0},
		{legacy(5, 8), 5, 8}, {legacy(6, 0), 6, 0}, {legacy(6, 1), 6, 1},
	}
	for _, c := range legacies {
		major, minor, out, ok := handshakeOf(c.answer)
		if !ok || major != c.major || minor != c.minor || !bytes.Equal(out, c.answer) {
			t.Errorf("%x: guard read %d.%d %v, forwarded %x", c.answer, major, minor, ok, out)
		}
	}
	answers := [][]byte{
		manifest([]byte{0}, [3]byte{6, 1, 1}, [3]byte{5, 8, 8}),
		manifest([]byte{0}, [3]byte{6, 0, 0}),
		manifest([]byte{0x81, 0x01}, [3]byte{5, 6, 2}, [3]byte{4, 4, 0}),
		manifest([]byte{0}, [3]byte{5, 2, 9}), // the range wraps below zero
		manifest([]byte{0}, [3]byte{4, 4, 4}, [3]byte{7, 0, 0}),
		manifest([]byte{0}, [3]byte{4, 1, 3}),
		manifest([]byte{0}, [3]byte{3, 0, 0}),
		manifest([]byte{0}, [3]byte{7, 0, 0}),
		manifest([]byte{0}, [3]byte{5, 9, 0}),
		manifest([]byte{0}),
	}
	random := rand.New(rand.NewPCG(1, 2))
	for range 150 {
		var offers [][3]byte
		for range random.IntN(4) + 1 {
			offers = append(offers, [3]byte{byte(3 + random.IntN(5)), byte(random.IntN(12)), byte(random.IntN(12))})
		}
		answers = append(answers, manifest([]byte{byte(random.IntN(128))}, offers...))
	}
	for _, answer := range answers {
		major, minor, out, ok := handshakeOf(answer)
		if !bytes.Equal(out, answer) {
			t.Fatalf("%x: forwarded %x", answer, out)
		}
		want := []byte{0, 0, 0, 0, 0} // the driver's answer when it has no version
		if ok {
			want = []byte{0, 0, byte(minor), byte(major), 0}
		}
		f := (&boltServer{handshake: answer, confirm: make(chan []byte, 1)}).start(t)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		go f.direct(t).VerifyConnectivity(ctx)
		select {
		case got := <-f.confirm:
			if !bytes.Equal(got, want) {
				t.Fatalf("%x: the driver confirmed %x, the guard read %x", answer, got, want)
			}
		case <-ctx.Done():
			t.Fatalf("%x: no confirmation", answer)
		}
		cancel()
	}
	t.Run("unusable answers end the stream", func(t *testing.T) {
		for _, answer := range [][]byte{legacy(0, 0), []byte("HTTP"), legacy(7, 0), legacy(2, 0), manifest([]byte{0}, [3]byte{7, 0, 0})} {
			out, g, err := run(answer, chunk(meta(msgSuccess, 0, nil), maxChunk))
			if !errors.Is(err, errNotBolt) || g.refusal() != nil || !bytes.Equal(out, answer) {
				t.Fatalf("%x: %v %v %x", answer, err, g.refusal(), out)
			}
		}
	})
	t.Run("hostile manifests are refused", func(t *testing.T) {
		for _, answer := range [][]byte{
			append([]byte{0, 0, 1, 0xFF}, binary.AppendUvarint(nil, 1_000_000)...),
			append([]byte{0, 0, 1, 0xFF}, binary.AppendUvarint(nil, maxOffers+1)...),
			append([]byte{0, 0, 1, 0xFF}, bytes.Repeat([]byte{0x80}, 10)...),
			append(append([]byte{0, 0, 1, 0xFF, 1, 0, 0, 1, 5}, bytes.Repeat([]byte{0xFF}, 9)...), 0x02),
		} {
			out, g, _ := run(answer)
			if !errors.Is(g.refusal(), errBolt) || len(out) != 0 {
				t.Fatalf("%x: refusal %v, forwarded %x", answer, g.refusal(), out)
			}
		}
	})
}

// TestGuardVersions checks what each version reads differently: element ids
// from Bolt 5, UTC date-times from Bolt 5 or with the utc patch on 4.3 and
// 4.4, UUIDs from Bolt 6.1.
func TestGuardVersions(t *testing.T) {
	node4 := recordOf(build(func(p *ps) { p.st(3, 'N').int(1).strs("A").dict(0) }))
	node5 := recordOf(build(func(p *ps) { node5(p, 1, "A") }))
	rel4 := recordOf(build(func(p *ps) { p.st(5, 'R').int(1).int(2).int(3).str("T").dict(0) }))
	rel5 := recordOf(build(func(p *ps) { p.st(8, 'R').int(1).int(2).int(3).str("T").dict(0).str("a").str("b").str("c") }))
	offset := recordOf(build(func(p *ps) { p.st(3, 'F').int(1).int(0).int(60) }))
	utcOffset := recordOf(build(func(p *ps) { p.st(3, 'I').int(1).int(0).int(60) }))
	named := recordOf(build(func(p *ps) { p.st(3, 'f').int(1).int(0).str("Europe/Paris") }))
	utcNamed := recordOf(build(func(p *ps) { p.st(3, 'i').int(1).int(0).str("Europe/Paris") }))
	uuid := recordOf(append([]byte{0xE0}, make([]byte, 16)...))
	hello := meta(msgSuccess, 1, func(p *ps) { p.str("server").str("Neo4j/4.4") })
	patched := meta(msgSuccess, 2, func(p *ps) { p.str("patch_bolt").strs("x").str("patch_bolt").strs("utc") })
	multiple := meta(msgSuccess, 1, func(p *ps) { p.str("patch_bolt").strs("utc", "abc", "x") })
	unpatched := meta(msgSuccess, 2, func(p *ps) { p.str("patch_bolt").strs("utc").str("patch_bolt").strs("x") })
	cases := []struct {
		major, minor byte
		first        []byte
		ok, bad      [][]byte
	}{
		{3, 0, hello, [][]byte{node4, rel4, offset, named}, [][]byte{node5, rel5, utcOffset, utcNamed, uuid}},
		{4, 2, patched, [][]byte{node4, rel4, offset, named}, [][]byte{node5, utcOffset, uuid}},
		{4, 4, hello, [][]byte{node4, offset, named}, [][]byte{node5, utcOffset, utcNamed, uuid}},
		{4, 4, patched, [][]byte{node4, rel4, utcOffset, utcNamed}, [][]byte{node5, rel5, offset, named, uuid}},
		{4, 4, multiple, [][]byte{utcOffset, utcNamed}, [][]byte{offset, named}},
		{4, 3, unpatched, [][]byte{offset, named}, [][]byte{utcOffset, utcNamed}},
		{5, 0, hello, [][]byte{node5, rel5, utcOffset, utcNamed}, [][]byte{node4, rel4, offset, named, uuid}},
		{5, 8, hello, [][]byte{node5, utcOffset}, [][]byte{node4, offset, uuid}},
		{6, 0, hello, [][]byte{node5, rel5, utcNamed}, [][]byte{node4, named, uuid}},
		{6, 1, hello, [][]byte{node5, utcNamed, uuid}, [][]byte{node4, rel4, offset}},
	}
	for _, c := range cases {
		for i, msg := range append(c.ok, c.bad...) {
			err := refusal(c.major, c.minor, c.first, msg)
			if (err == nil) != (i < len(c.ok)) {
				t.Errorf("Bolt %d.%d after %x, message %x: refusal %v", c.major, c.minor, c.first, msg, err)
			}
		}
	}
	// Only the answer to HELLO sets the utc patch.
	if err := refusal(4, 4, hello, patched, utcOffset); !errors.Is(err, errBolt) {
		t.Fatalf("a later SUCCESS changed the utc patch: %v", err)
	}
}

// TestGuardTypes checks the typed reads of the hydrator one position at a
// time: the expected type passes, anything else is refused.
func TestGuardTypes(t *testing.T) {
	type typed struct {
		name string
		ok   []byte
		bad  [][]byte
	}
	str, integer, list, dict := []byte{0x81, 'r'}, []byte{0x01}, []byte{0x90}, []byte{0xA0}
	f8 := append([]byte{0xC1}, make([]byte, 8)...)
	others := func(ok []byte) [][]byte {
		var out [][]byte
		for _, b := range [][]byte{str, integer, list, dict, f8, {0xC0}, {0xC3}, {0xCC, 0}, {0xB0, 'D'}} {
			if !bytes.Equal(b, ok) {
				out = append(out, b)
			}
		}
		return out
	}
	successKeys := []typed{
		{"fields", build(func(p *ps) { p.strs("a") }), append(others(list)[1:], []byte{0x91, 0x01})},
		{"t_first", integer, others(integer)},
		{"qid", []byte{0xCB, 0, 0, 0, 0, 0, 0, 0, 1}, others(integer)},
		{"t_last", []byte{0xF0}, others(integer)},
		{"bookmark", str, others(str)},
		{"connection_id", str, others(str)},
		{"server", str, others(str)},
		{"db", str, others(str)},
		{"has_more", []byte{0xC2}, others([]byte{0xC3})},
		{"type", []byte{0x82, 'r', 'w'}, append(others(str), []byte{0x81, 'x'}, []byte{0x83, 'r', 'w', 's'})},
		{"stats", build(func(p *ps) { p.dict(2).str("nodes-created").int(1).str("contains-updates").boolean(true) }), append(others(dict), build(func(p *ps) { p.dict(1).str("nodes-created").boolean(true) }), build(func(p *ps) { p.dict(1).str("contains-updates").int(1) }))},
		{"plan", dict, others(dict)},
		{"profile", dict, others(dict)},
		{"hints", dict, others(dict)},
		{"notifications", list, others(list)},
		{"statuses", list, others(list)},
		{"rt", build(func(p *ps) {
			p.dict(1).str("servers").list(1).dict(2).str("role").str("READ").str("addresses").strs("a")
		}), append(others(dict),
			build(func(p *ps) { p.dict(1).str("ttl").str("1") }),
			build(func(p *ps) { p.dict(1).str("db").int(1) }),
			build(func(p *ps) { p.dict(1).str("servers").dict(0) }),
			build(func(p *ps) { p.dict(1).str("servers").list(1).list(0) }),
			build(func(p *ps) { p.dict(1).str("servers").list(1).dict(1).str("role").int(1) }),
			build(func(p *ps) { p.dict(1).str("servers").list(1).dict(1).str("addresses").str("a") }),
			build(func(p *ps) { p.dict(1).str("servers").list(1).dict(1).str("addresses").list(1).int(1) }))},
		{"patch_bolt", build(func(p *ps) { p.strs("utc") }), append(others(list), []byte{0x91, 0x01})},
		{"anything", []byte{0xC0}, [][]byte{{0xC4}, {0xE0}, {0xB1, 'Z', 0x01}}},
	}
	for _, k := range successKeys {
		msg := func(v []byte) []byte { return meta(msgSuccess, 1, func(p *ps) { p.str(k.name).Write(v) }) }
		if err := refusal(5, 4, msg(k.ok)); err != nil {
			t.Errorf("SUCCESS %s %x: %v", k.name, k.ok, err)
		}
		for _, b := range k.bad {
			if err := refusal(5, 4, msg(b)); !errors.Is(err, errBolt) {
				t.Errorf("SUCCESS %s %x: refusal %v", k.name, b, err)
			}
		}
	}
	failureKeys := []typed{
		{"code", str, others(str)},
		{"neo4j_code", str, others(str)},
		{"message", str, others(str)},
		{"gql_status", str, others(str)},
		{"description", str, others(str)},
		{"diagnostic_record", dict, others(dict)},
		{"cause", build(func(p *ps) { p.dict(1).str("message").str("x") }), append(others(dict), build(func(p *ps) { p.dict(1).str("message").int(1) }))},
	}
	for _, k := range failureKeys {
		msg := func(v []byte) []byte { return meta(msgFailure, 1, func(p *ps) { p.str(k.name).Write(v) }) }
		if err := refusal(5, 4, msg(k.ok)); err != nil {
			t.Errorf("FAILURE %s %x: %v", k.name, k.ok, err)
		}
		for _, b := range k.bad {
			if err := refusal(5, 4, msg(b)); !errors.Is(err, errBolt) {
				t.Errorf("FAILURE %s %x: refusal %v", k.name, b, err)
			}
		}
	}
	// Each structure has its fields, with their types, and only them.
	structures := map[string][]byte{
		"N": build(func(p *ps) { node5(p, 1, "A") }),
		"R": build(func(p *ps) { p.st(8, 'R').int(1).int(2).int(3).str("T").dict(0).str("a").str("b").str("c") }),
		"X": build(func(p *ps) { p.st(3, 'X').int(1).float(1).float(2) }),
		"Y": build(func(p *ps) { p.st(4, 'Y').int(1).float(1).float(2).float(3) }),
		"D": build(func(p *ps) { p.st(1, 'D').int(1) }),
		"T": build(func(p *ps) { p.st(2, 'T').int(1).int(2) }),
		"t": build(func(p *ps) { p.st(1, 't').int(1) }),
		"d": build(func(p *ps) { p.st(2, 'd').int(1).int(2) }),
		"I": build(func(p *ps) { p.st(3, 'I').int(1).int(2).int(3) }),
		"i": build(func(p *ps) { p.st(3, 'i').int(1).int(2).str("UTC") }),
		"E": build(func(p *ps) { p.st(4, 'E').int(1).int(2).int(3).int(4) }),
		"?": build(func(p *ps) { p.st(4, '?').str("x").int(1).int(2).dict(0) }),
		"V": build(func(p *ps) { p.st(2, 'V').bin([]byte{0xC9}).bin([]byte{0, 1}) }),
	}
	for tag, ok := range structures {
		if err := refusal(5, 4, recordOf(ok)); err != nil {
			t.Errorf("%s %x: %v", tag, ok, err)
		}
		size := int(ok[0] & 0x0F)
		// One field fewer or more than the hydrator reads.
		fewer := append([]byte{ok[0] - 1}, ok[1:]...)
		more := append([]byte{ok[0] + 1}, append(ok[1:], 0x01)...)
		for _, b := range [][]byte{fewer, more} {
			if err := refusal(5, 4, recordOf(b)); !errors.Is(err, errBolt) {
				t.Errorf("%s with %d fields %x: refusal %v", tag, size, b, err)
			}
		}
		// Each field with another type.
		pos := 2
		for f := 0; f < size; f++ {
			end := pos + valueSize(ok[pos:])
			for _, other := range others(ok[pos:end]) {
				if kind(other[0]) == kind(ok[pos]) {
					continue
				}
				b := append(append(append([]byte(nil), ok[:pos]...), other...), ok[end:]...)
				if err := refusal(5, 4, recordOf(b)); err == nil {
					t.Errorf("%s field %d as %x: accepted", tag, f, other)
				}
			}
			pos = end
		}
	}
	vectors := [][]byte{
		build(func(p *ps) { p.st(2, 'V').bin([]byte{0xC1}).bin(make([]byte, 12)) }),
		build(func(p *ps) { p.st(2, 'V').bin([]byte{0xC6}).bin(make([]byte, 6)) }),
		build(func(p *ps) { p.st(2, 'V').bin([]byte{0xC9}).bin(make([]byte, 3)) }),
		build(func(p *ps) { p.st(2, 'V').bin([]byte{0xCA}).bin(make([]byte, 2)) }),
		build(func(p *ps) { p.st(2, 'V').bin([]byte{0xCB}).bin(make([]byte, 4)) }),
		build(func(p *ps) { p.st(2, 'V').bin([]byte{0xC7}).bin(make([]byte, 8)) }),
		build(func(p *ps) { p.st(2, 'V').bin([]byte{0xC1, 0xC1}).bin(make([]byte, 8)) }),
		build(func(p *ps) { p.st(2, 'V').str("x").bin(make([]byte, 8)) }),
	}
	for _, v := range vectors {
		if err := refusal(5, 4, recordOf(v)); !errors.Is(err, errBolt) {
			t.Errorf("vector %x: refusal %v", v, err)
		}
	}
	paths := []func(p *ps){
		func(p *ps) { p.list(1).int(1).list(0).list(0) },                                            // a node that is not one
		func(p *ps) { p.list(1); node5(p, 1); p.list(1).dict(0).list(0) },                           // a relationship that is not one
		func(p *ps) { p.list(1); node5(p, 1); p.list(1); node5(p, 2); p.list(0) },                   // a node among relationships
		func(p *ps) { p.list(0).list(0).list(2).int(1).int(0) },                                     // indexes without nodes
		func(p *ps) { p.list(1); node5(p, 1); p.list(0).list(1).int(1) },                            // an odd number of indexes
		func(p *ps) { p.list(1); node5(p, 1); p.list(1); relNode5(p, 1); p.list(2).int(0).int(0) },  // relationship index 0
		func(p *ps) { p.list(1); node5(p, 1); p.list(1); relNode5(p, 1); p.list(2).int(2).int(0) },  // beyond the relationships
		func(p *ps) { p.list(1); node5(p, 1); p.list(1); relNode5(p, 1); p.list(2).int(-2).int(0) }, // beyond, backwards
		func(p *ps) {
			p.list(1)
			node5(p, 1)
			p.list(1)
			relNode5(p, 1)
			p.list(2).raw(0xCB, 0x80, 0, 0, 0, 0, 0, 0, 0).int(0)
		},
		func(p *ps) { p.list(1); node5(p, 1); p.list(1); relNode5(p, 1); p.list(2).int(1).int(1) },  // beyond the nodes
		func(p *ps) { p.list(1); node5(p, 1); p.list(1); relNode5(p, 1); p.list(2).int(1).int(-1) }, // a negative node
		func(p *ps) { p.list(1); node5(p, 1); p.list(1); relNode5(p, 1); p.list(2).int(1).str("0") },
	}
	for i, body := range paths {
		msg := recordOf(build(func(p *ps) { p.st(3, 'P'); body(p) }))
		if err := refusal(5, 4, msg); !errors.Is(err, errBolt) {
			t.Errorf("path %d %x: refusal %v", i, msg, err)
		}
	}
	tops := [][]byte{
		{0x91, 0x71, 0x90},                 // not a structure
		{0xB1, 0x72, 0x90},                 // an unknown message
		{0xB2, 0x71, 0x90, 0x90},           // a RECORD of two fields
		{0xB0, 0x71},                       // a RECORD of none
		{0xB1, 0x7E, 0xA0},                 // an IGNORED with a field
		{0xB0, 0x70},                       // a SUCCESS without its map
		{0xB1, 0x7F, 0x90},                 // a FAILURE of a list
		{0xB1, 0x70, 0xA1, 0xC0, 0xC0},     // a null key
		{0xB1, 0x71, 0x91, 0xC4},           // an undefined marker
		{0xB1, 0x71, 0x91, 0xDF},           // another
		{0xB1, 0x71, 0x91, 0xB1, 'Z', 0x1}, // an unknown structure
	}
	for _, msg := range tops {
		if err := refusal(5, 4, msg); !errors.Is(err, errBolt) {
			t.Errorf("%x: refusal %v", msg, err)
		}
	}
}

// kind names the type of the value a marker starts.
func kind(m byte) string {
	switch {
	case m < 0x80 || m >= 0xF0 || m >= 0xC8 && m <= 0xCB:
		return "int"
	case m < 0x90 || m >= 0xD0 && m <= 0xD2:
		return "string"
	case m < 0xA0 || m >= 0xD4 && m <= 0xD6:
		return "list"
	case m < 0xB0 || m >= 0xD8 && m <= 0xDA:
		return "map"
	case m < 0xC0:
		return "structure"
	case m == 0xC2 || m == 0xC3:
		return "bool"
	case m >= 0xCC && m <= 0xCE:
		return "bytes"
	}
	return fmt.Sprintf("%x", m)
}

// valueSize returns the encoded size of the scalar, string, byte array or
// empty container at the start of b, enough for TestGuardTypes.
func valueSize(b []byte) int {
	m := b[0]
	switch {
	case m < 0x80 || m >= 0xF0 || m == 0xC0 || m == 0xC2 || m == 0xC3 || m == 0x90 || m == 0xA0:
		return 1
	case m >= 0x80 && m <= 0x8F:
		return 1 + int(m&0x0F)
	case m == 0xC1:
		return 9
	case m >= 0xC8 && m <= 0xCB:
		return 1 + 1<<(m-0xC8)
	case m == 0xCC || m == 0xD0:
		return 2 + int(b[1])
	case m == 0x91 && b[1] == 0x81: // a list of one short string
		return 2 + int(b[1]&0x0F)
	case m == 0xA1: // the node's single property
		return 1 + valueSize(b[1:]) + valueSize(b[1+valueSize(b[1:]):])
	}
	panic(fmt.Sprintf("valueSize %x", b))
}

func TestGuardRefusesFraming(t *testing.T) {
	msg := recordOf([]byte{0x01})
	cases := map[string][]byte{
		"ends inside a value":  append(chunk(msg[:len(msg)-1], maxChunk), chunk(msg[len(msg)-1:], maxChunk)...),
		"bytes after a value":  chunk(append(append([]byte(nil), msg...), 0x01), maxChunk),
		"two values in one":    chunk(append(append([]byte(nil), msg...), msg...), maxChunk),
		"ends inside a header": append(chunk(msg, maxChunk), 0x00),
	}
	for name, stream := range cases {
		out, g, err := run(legacy(5, 4), stream)
		got, _ := messages(t, out[4:])
		switch name {
		case "ends inside a header":
			if g.refusal() != nil || len(got) != 1 || err == nil {
				t.Errorf("%s: %v %v %x", name, g.refusal(), err, got)
			}
		default:
			if !errors.Is(g.refusal(), errBolt) || len(got) != 0 {
				t.Errorf("%s: refusal %v, forwarded %x", name, g.refusal(), got)
			}
		}
	}
}

// TestGuardRecovers checks that a panic while reading the server becomes the
// call's refusal and ends the stream instead of the worker.
func TestGuardRecovers(t *testing.T) {
	g := newGuard()
	var out bytes.Buffer
	err := g.pass(&out, io.MultiReader(bytes.NewReader(legacy(5, 4)), panicReader{}))
	if !errors.Is(err, errRelay) || !errors.Is(g.refusal(), errRelay) {
		t.Fatalf("pass ended with %v, refusal %v", err, g.refusal())
	}
	// A later connection of the call reads nothing.
	if err := g.pass(&out, bytes.NewReader(legacy(5, 4))); !errors.Is(err, errRelay) || out.Len() != 4 {
		t.Fatalf("pass after a refusal: %v, %d bytes", err, out.Len())
	}
}

type panicReader struct{}

func (panicReader) Read([]byte) (int, error) { panic("broken reader") }
