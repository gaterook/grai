package platform

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// ErrLoopbackPeerUnsupported is returned where GRAI cannot look up the owner
// of a loopback TCP connection (systems other than Linux and macOS).
var ErrLoopbackPeerUnsupported = errors.New("platform: the owner of a loopback connection cannot be looked up on this system")

// LoopbackPeerUID returns the user that owns the client socket of a loopback
// TCP connection to GRAI: server is GRAI's listening address as seen on the
// connection (its local address), client the connection's remote address.
// The match is exact: client address and port on one side, server address
// and port on the other, so another 127/8 address or another port never
// counts (G-11).
//
// found is false when no live socket matches, for example because the client
// has closed (Linux shows TIME_WAIT entries as owned by root; they count as
// not found). The user is the one the kernel reports to this process: a socket
// whose owner does not map into this user namespace shows the overflow uid
// 65534. Other systems return ErrLoopbackPeerUnsupported.
func LoopbackPeerUID(server, client *net.TCPAddr) (uid uint32, found bool, err error) {
	if server == nil || client == nil || !server.IP.IsLoopback() || !client.IP.IsLoopback() {
		return 0, false, errors.New("platform: the connection is not a loopback TCP connection")
	}
	if server.Port <= 0 || server.Port > 65535 || client.Port <= 0 || client.Port > 65535 {
		return 0, false, errors.New("platform: the connection has no valid ports")
	}
	return loopbackPeerUID(server, client)
}

// LoopbackPeerSelfTest checks that LoopbackPeerUID works in this process: it
// connects to server (or, when server is nil, to a listener of its own on
// 127.0.0.1) and expects its own connection to be found and owned by this
// process's user. The person design runs it when GRAI's page starts; on an
// error the peer check is off for that run and doctor says why.
func LoopbackPeerSelfTest(server *net.TCPAddr) error {
	if server == nil {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return fmt.Errorf("platform: peer self-test: %w", err)
		}
		defer ln.Close()
		go func() {
			if conn, err := ln.Accept(); err == nil {
				_ = conn.Close()
			}
		}()
		server = ln.Addr().(*net.TCPAddr)
	}
	conn, err := net.DialTimeout("tcp", server.String(), 2*time.Second)
	if err != nil {
		return fmt.Errorf("platform: peer self-test: %w", err)
	}
	defer conn.Close()
	client, ok := conn.LocalAddr().(*net.TCPAddr)
	remote, ok2 := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || !ok2 {
		return errors.New("platform: peer self-test: not a TCP connection")
	}
	uid, found, err := lookupLoopbackPeer(remote, client)
	switch {
	case err != nil:
		return fmt.Errorf("platform: peer self-test: %w", err)
	case !found:
		return errors.New("platform: peer self-test: the test connection was not found")
	case int64(uid) != int64(os.Geteuid()):
		return fmt.Errorf("platform: peer self-test: the test connection is owned by uid %d, not %d", uid, os.Geteuid())
	}
	return nil
}

// lookupLoopbackPeer is the lookup that LoopbackPeerSelfTest checks; tests
// replace it to see the self-test fail.
var lookupLoopbackPeer = LoopbackPeerUID

// procNetTimeWait is the TIME_WAIT state in /proc/net/tcp.
const procNetTimeWait = "06"

// findInProcNet looks for the client socket of a connection in the text of
// /proc/net/tcp or /proc/net/tcp6: local address = client, remote address =
// server, both exact. Addresses are in the kernel's host byte order, which is
// the byte order of this process.
func findInProcNet(r io.Reader, server, client *net.TCPAddr) (uint32, bool, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 64*1024)
	header := true
	for sc.Scan() {
		if header {
			header = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 {
			continue
		}
		local, err := parseProcNetAddr(fields[1])
		if err != nil || !sameTCPAddr(local, client) {
			continue
		}
		remote, err := parseProcNetAddr(fields[2])
		if err != nil || !sameTCPAddr(remote, server) {
			continue
		}
		if fields[3] == procNetTimeWait {
			continue
		}
		uid, err := strconv.ParseUint(fields[7], 10, 32)
		if err != nil {
			return 0, false, fmt.Errorf("platform: unreadable uid %q in the socket table", fields[7])
		}
		return uint32(uid), true, nil
	}
	if err := sc.Err(); err != nil {
		return 0, false, fmt.Errorf("platform: read the socket table: %w", err)
	}
	return 0, false, nil
}

// parseProcNetAddr parses "0100007F:1F90" (IPv4) or the 32-digit IPv6 form.
func parseProcNetAddr(s string) (*net.TCPAddr, error) {
	host, port, ok := strings.Cut(s, ":")
	if !ok || len(port) != 4 || (len(host) != 8 && len(host) != 32) {
		return nil, errors.New("bad address")
	}
	p, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return nil, err
	}
	raw, err := hex.DecodeString(host)
	if err != nil {
		return nil, err
	}
	// The kernel prints each 32-bit word of the address as a host-order number.
	ip := make(net.IP, len(raw))
	for i := 0; i < len(raw); i += 4 {
		binary.NativeEndian.PutUint32(ip[i:], binary.BigEndian.Uint32(raw[i:]))
	}
	return &net.TCPAddr{IP: ip, Port: int(p)}, nil
}

// sameTCPAddr compares address and port; an IPv4 address equals its
// IPv4-mapped IPv6 form.
func sameTCPAddr(a, b *net.TCPAddr) bool {
	return a.Port == b.Port && a.IP.Equal(b.IP)
}

// pcblist_n record kinds and layout (xnu bsd/netinet/in_pcb.h and
// bsd/sys/socketvar.h, #pragma pack(4)).
const (
	xsoSocket      = 0x001
	xsoInpcb       = 0x010
	xinpgenSize    = 24
	inpcbMinSize   = 80
	socketMinSize  = 72
	inpcbFPort     = 16
	inpcbLPort     = 18
	inpcbVFlag     = 44
	inpcbFAddr6    = 48
	inpcbFAddr4    = 60
	inpcbLAddr6    = 64
	inpcbLAddr4    = 76
	socketUID      = 64
	inpIPv4        = 0x1
	inpIPv6        = 0x2
	pcblistMaxSize = 256 << 20
)

// findInPcblist looks for the client socket of a connection in the output of
// sysctl net.inet.tcp.pcblist_n: the xinpcb_n whose local address and port are
// the client's and whose foreign address and port are the server's, then the
// so_uid of the xsocket_n that follows it.
func findInPcblist(raw []byte, server, client *net.TCPAddr) (uint32, bool, error) {
	if len(raw) < xinpgenSize || len(raw) > pcblistMaxSize {
		return 0, false, errors.New("platform: unexpected TCP socket list size")
	}
	first := int(binary.NativeEndian.Uint32(raw))
	if first < xinpgenSize || first > len(raw) {
		return 0, false, errors.New("platform: unexpected TCP socket list header")
	}
	matched := false
	for off := roundUp8(first); off+8 <= len(raw); {
		size := int(binary.NativeEndian.Uint32(raw[off:]))
		if size <= xinpgenSize {
			break // the closing xinpgen
		}
		if off+size > len(raw) {
			return 0, false, errors.New("platform: truncated TCP socket list")
		}
		rec := raw[off : off+size]
		switch binary.NativeEndian.Uint32(rec[4:]) {
		case xsoInpcb:
			if matched {
				return 0, false, errors.New("platform: TCP socket list without a socket record")
			}
			if size < inpcbMinSize {
				return 0, false, errors.New("platform: short TCP connection record")
			}
			matched = inpcbMatches(rec, server, client)
		case xsoSocket:
			if matched {
				if size < socketMinSize {
					return 0, false, errors.New("platform: short socket record")
				}
				return binary.NativeEndian.Uint32(rec[socketUID:]), true, nil
			}
		}
		off += roundUp8(size)
	}
	if matched {
		return 0, false, errors.New("platform: TCP socket list without a socket record")
	}
	return 0, false, nil
}

func inpcbMatches(rec []byte, server, client *net.TCPAddr) bool {
	if int(binary.BigEndian.Uint16(rec[inpcbLPort:])) != client.Port ||
		int(binary.BigEndian.Uint16(rec[inpcbFPort:])) != server.Port {
		return false
	}
	var local, foreign net.IP
	switch flag := rec[inpcbVFlag]; {
	case flag&inpIPv4 != 0:
		local = net.IP(rec[inpcbLAddr4 : inpcbLAddr4+4])
		foreign = net.IP(rec[inpcbFAddr4 : inpcbFAddr4+4])
	case flag&inpIPv6 != 0:
		local = net.IP(rec[inpcbLAddr6 : inpcbLAddr6+16])
		foreign = net.IP(rec[inpcbFAddr6 : inpcbFAddr6+16])
	default:
		return false
	}
	return local.Equal(client.IP) && foreign.Equal(server.IP)
}

func roundUp8(n int) int { return (n + 7) &^ 7 }
