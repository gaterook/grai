package platform

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
)

func tcpAddr(t *testing.T, s string) *net.TCPAddr {
	t.Helper()
	a, err := net.ResolveTCPAddr("tcp", s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func requireLittleEndian(t *testing.T) {
	t.Helper()
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("the fixtures are written for a little-endian host")
	}
}

// A /proc/net/tcp fixture with GRAI listening on 127.0.0.1:8080. GRAI's own
// accepted socket (uid 1000) mirrors the client socket (uid 4242), so a lookup
// that confuses the two sides answers 1000.
const procNetTCPFixture = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 101 1 0000000000000000 100 0 0 10 0
   1: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 102 1 0000000000000000 20 4 30 10 -1
   2: 0100007F:C350 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  4242        0 103 1 0000000000000000 20 4 30 10 -1
   3: 0200007F:C351 0100007F:1F90 01 00000000:00000000 00:00000000 00000000   777        0 104 1 0000000000000000 20 4 30 10 -1
   4: 0100007F:C352 0100007F:1F90 06 00000000:00000000 03:00000F86 00000000     0        0 0 3 0000000000000000
   5: 0100007F:C353 0100007F:1F91 01 00000000:00000000 00:00000000 00000000   555        0 105 1 0000000000000000 20 4 30 10 -1
`

const procNetTCP6Fixture = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0000000000000000FFFF00000100007F:C354 0000000000000000FFFF00000100007F:1F90 01 00000000:00000000 00:00000000 00000000    31        0 201 1 0000000000000000 20 4 30 10 -1
   1: 00000000000000000000000001000000:C355 00000000000000000000000001000000:1F90 01 00000000:00000000 00:00000000 00000000    32        0 202 1 0000000000000000 20 4 30 10 -1
`

func TestFindInProcNet(t *testing.T) {
	requireLittleEndian(t)
	for _, tc := range []struct {
		name, table, server, client string
		uid                         uint32
		found                       bool
	}{
		{"client socket, not GRAI's side", procNetTCPFixture, "127.0.0.1:8080", "127.0.0.1:50000", 4242, true},
		{"127.0.0.2 source", procNetTCPFixture, "127.0.0.1:8080", "127.0.0.2:50001", 777, true},
		{"same port from another 127/8 address", procNetTCPFixture, "127.0.0.1:8080", "127.0.0.1:50001", 0, false},
		{"TIME_WAIT", procNetTCPFixture, "127.0.0.1:8080", "127.0.0.1:50002", 0, false},
		{"another server port", procNetTCPFixture, "127.0.0.1:8080", "127.0.0.1:50003", 0, false},
		{"another server address", procNetTCPFixture, "127.0.0.2:8080", "127.0.0.1:50000", 0, false},
		{"unknown client", procNetTCPFixture, "127.0.0.1:8080", "127.0.0.1:50009", 0, false},
		{"IPv4-mapped dual-stack socket", procNetTCP6Fixture, "127.0.0.1:8080", "127.0.0.1:50004", 31, true},
		{"IPv6 loopback", procNetTCP6Fixture, "[::1]:8080", "[::1]:50005", 32, true},
	} {
		uid, found, err := findInProcNet(strings.NewReader(tc.table), tcpAddr(t, tc.server), tcpAddr(t, tc.client))
		if err != nil || uid != tc.uid || found != tc.found {
			t.Errorf("%s: uid=%d found=%v err=%v, want uid=%d found=%v", tc.name, uid, found, err, tc.uid, tc.found)
		}
	}
	bad := strings.Replace(procNetTCPFixture, " 4242 ", " -42 ", 1)
	if _, _, err := findInProcNet(strings.NewReader(bad), tcpAddr(t, "127.0.0.1:8080"), tcpAddr(t, "127.0.0.1:50000")); err == nil {
		t.Error("an unreadable uid was accepted")
	}
}

// pcbConn describes one connection for the pcblist_n fixture.
type pcbConn struct {
	local, foreign *net.TCPAddr
	uid, lastPID   uint32
}

// buildPcblist encodes connections the way sysctl net.inet.tcp.pcblist_n
// does: an xinpgen header, then per connection an xinpcb_n, an xsocket_n, two
// xsockbuf_n, an xsockstat_n and an xtcpcb_n, then a closing xinpgen whose
// count field equals XSO_INPCB.
func buildPcblist(conns []pcbConn) []byte {
	ne := binary.NativeEndian
	record := func(size int, kind uint32) []byte {
		rec := make([]byte, roundUp8(size))
		ne.PutUint32(rec, uint32(size))
		ne.PutUint32(rec[4:], kind)
		return rec
	}
	header := make([]byte, xinpgenSize)
	ne.PutUint32(header, xinpgenSize)
	ne.PutUint32(header[4:], uint32(len(conns)))
	out := header
	for _, c := range conns {
		inp := record(104, xsoInpcb)
		binary.BigEndian.PutUint16(inp[inpcbFPort:], uint16(c.foreign.Port))
		binary.BigEndian.PutUint16(inp[inpcbLPort:], uint16(c.local.Port))
		if c.local.IP.To4() != nil {
			inp[inpcbVFlag] = inpIPv4
			copy(inp[inpcbFAddr4:], c.foreign.IP.To4())
			copy(inp[inpcbLAddr4:], c.local.IP.To4())
		} else {
			inp[inpcbVFlag] = inpIPv6
			copy(inp[inpcbFAddr6:], c.foreign.IP.To16())
			copy(inp[inpcbLAddr6:], c.local.IP.To16())
		}
		sock := record(120, xsoSocket)
		ne.PutUint32(sock[socketUID:], c.uid)
		ne.PutUint32(sock[socketUID+4:], c.lastPID)
		out = append(out, inp...)
		out = append(out, sock...)
		out = append(out, record(36, 0x002)...)
		out = append(out, record(36, 0x004)...)
		out = append(out, record(408, 0x008)...)
		out = append(out, record(232, 0x020)...)
	}
	trailer := make([]byte, xinpgenSize)
	ne.PutUint32(trailer, xinpgenSize)
	ne.PutUint32(trailer[4:], xsoInpcb)
	return append(out, trailer...)
}

func TestFindInPcblist(t *testing.T) {
	requireLittleEndian(t)
	server := tcpAddr(t, "127.0.0.1:8080")
	raw := buildPcblist([]pcbConn{
		{local: server, foreign: tcpAddr(t, "127.0.0.1:50000"), uid: 501, lastPID: 900},
		{local: tcpAddr(t, "127.0.0.1:50000"), foreign: server, uid: 4242, lastPID: 4243},
		{local: tcpAddr(t, "127.0.0.2:50001"), foreign: server, uid: 777, lastPID: 778},
		{local: tcpAddr(t, "[::1]:50005"), foreign: tcpAddr(t, "[::1]:8080"), uid: 32, lastPID: 33},
		{local: tcpAddr(t, "127.0.0.1:50003"), foreign: tcpAddr(t, "127.0.0.1:8081"), uid: 555, lastPID: 556},
	})
	for _, tc := range []struct {
		name, server, client string
		uid                  uint32
		found                bool
	}{
		{"client socket, not GRAI's side", "127.0.0.1:8080", "127.0.0.1:50000", 4242, true},
		{"127.0.0.2 source", "127.0.0.1:8080", "127.0.0.2:50001", 777, true},
		{"same port from another 127/8 address", "127.0.0.1:8080", "127.0.0.1:50001", 0, false},
		{"another server port", "127.0.0.1:8080", "127.0.0.1:50003", 0, false},
		{"another server address", "127.0.0.2:8080", "127.0.0.1:50000", 0, false},
		{"IPv6 loopback", "[::1]:8080", "[::1]:50005", 32, true},
		{"unknown client", "127.0.0.1:8080", "127.0.0.1:50009", 0, false},
	} {
		uid, found, err := findInPcblist(raw, tcpAddr(t, tc.server), tcpAddr(t, tc.client))
		if err != nil || uid != tc.uid || found != tc.found {
			t.Errorf("%s: uid=%d found=%v err=%v, want uid=%d found=%v", tc.name, uid, found, err, tc.uid, tc.found)
		}
	}

	client := tcpAddr(t, "127.0.0.1:50000")
	for name, broken := range map[string][]byte{
		"truncated":      raw[:200],
		"short":          raw[:10],
		"no socket":      buildPcblist(nil)[:xinpgenSize],
		"bad header len": append([]byte{0xff, 0xff, 0, 0}, raw[4:]...),
	} {
		if uid, found, err := findInPcblist(broken, server, client); found || (err == nil && name != "no socket") {
			t.Errorf("%s: uid=%d found=%v err=%v, want an error or not found", name, uid, found, err)
		}
	}
	// A matched connection record without its socket record is an error, not
	// a guess.
	lone := buildPcblist([]pcbConn{{local: client, foreign: server, uid: 4242}})
	inpEnd := xinpgenSize + roundUp8(104)
	lone = append(append([]byte{}, lone[:inpEnd]...), lone[inpEnd+roundUp8(120):]...)
	if _, found, err := findInPcblist(lone, server, client); found || err == nil {
		t.Errorf("a connection record without a socket record: found=%v err=%v", found, err)
	}
}

func TestLoopbackPeerUIDRefusesOtherAddresses(t *testing.T) {
	for _, tc := range [][2]*net.TCPAddr{
		{nil, tcpAddr(t, "127.0.0.1:1")},
		{tcpAddr(t, "127.0.0.1:1"), nil},
		{tcpAddr(t, "10.0.0.1:80"), tcpAddr(t, "127.0.0.1:5000")},
		{tcpAddr(t, "127.0.0.1:80"), tcpAddr(t, "192.168.1.2:5000")},
		{tcpAddr(t, "127.0.0.1:0"), tcpAddr(t, "127.0.0.1:5000")},
	} {
		if _, found, err := LoopbackPeerUID(tc[0], tc[1]); err == nil || found {
			t.Errorf("LoopbackPeerUID(%v, %v) accepted", tc[0], tc[1])
		}
	}
}

func TestLoopbackPeerSelfTest(t *testing.T) {
	err := LoopbackPeerSelfTest(nil)
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		if !errors.Is(err, ErrLoopbackPeerUnsupported) {
			t.Fatalf("err = %v, want ErrLoopbackPeerUnsupported", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("self-test: %v", err)
	}
	for name, fake := range map[string]func(*net.TCPAddr, *net.TCPAddr) (uint32, bool, error){
		"another uid": func(*net.TCPAddr, *net.TCPAddr) (uint32, bool, error) { return uint32(os.Geteuid()) + 1, true, nil },
		"not found":   func(*net.TCPAddr, *net.TCPAddr) (uint32, bool, error) { return uint32(os.Geteuid()), false, nil },
		"error":       func(*net.TCPAddr, *net.TCPAddr) (uint32, bool, error) { return 0, false, errors.New("broken") },
	} {
		lookupLoopbackPeer = fake
		if err := LoopbackPeerSelfTest(nil); err == nil {
			t.Errorf("%s: the self-test passed", name)
		}
	}
	lookupLoopbackPeer = LoopbackPeerUID
}
