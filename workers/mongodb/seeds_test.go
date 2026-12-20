package mongodb

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// fakeDNS answers every SRV query with the given targets on port 27017, and
// every TXT query with txt when it is set, for ApplyURI's lookups of a
// mongodb+srv URI.
func fakeDNS(t *testing.T, targets []string, txt string) {
	old := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		c, peer := net.Pipe()
		go answerDNS(peer, targets, txt, 0)
		return c, nil
	}}
	t.Cleanup(func() { net.DefaultResolver = old })
}

// answerDNS speaks DNS over a stream: each message has a 2-byte length. Every
// response carries rcode, 0 for success.
func answerDNS(conn net.Conn, targets []string, txt string, rcode byte) {
	defer conn.Close()
	for {
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return
		}
		query := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, query); err != nil || len(query) < 17 {
			return
		}
		// The question follows the 12-byte header: a name, a type, a class.
		end := 12
		for end < len(query) && query[end] != 0 {
			end += int(query[end]) + 1
		}
		end += 5
		if end > len(query) {
			return
		}
		kind := binary.BigEndian.Uint16(query[end-4:])
		var answers [][]byte
		switch kind {
		case 33: // SRV: priority, weight, port, target
			for _, target := range targets {
				answers = append(answers, append([]byte{0, 0, 0, 0, 0x69, 0x89}, dnsName(target)...))
			}
		case 16: // TXT
			if txt != "" {
				answers = append(answers, append([]byte{byte(len(txt))}, txt...))
			}
		}
		// A response, authoritative, recursion available, the question echoed.
		msg := append(append([]byte{}, query[:2]...), 0x84|query[2]&1, 0x80|rcode, 0, 1)
		msg = binary.BigEndian.AppendUint16(msg, uint16(len(answers)))
		msg = append(append(msg, 0, 0, 0, 0), query[12:end]...)
		for _, data := range answers {
			msg = binary.BigEndian.AppendUint16(append(msg, 0xC0, 12), kind)
			msg = binary.BigEndian.AppendUint16(append(msg, 0, 1, 0, 0, 0, 60), uint16(len(data)))
			msg = append(msg, data...)
		}
		if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...)); err != nil {
			return
		}
	}
}

func dnsName(host string) []byte {
	var b []byte
	for label := range strings.SplitSeq(host, ".") {
		b = append(append(b, byte(len(label))), label...)
	}
	return append(b, 0)
}

func members(n int) []string {
	hosts := make([]string, n)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("m%d.example.test", i)
	}
	return hosts
}

func uriSettings(t *testing.T, uri string) settings {
	t.Helper()
	s, err := parseConfig(gpp.ConnectionConfig{Config: raw(object{"connection": object{"uri": uri}})})
	if err != nil {
		t.Fatalf("%s: %v", uri, err)
	}
	return s
}

func TestSRVSeeds(t *testing.T) {
	for _, tt := range []struct {
		name, query, txt string
		targets, seeds   int
		max              any // the srvMaxHosts option the driver gets, nil when unset
	}{
		{"sharded", "", "", 100, 64, 64},
		{"just over", "", "", 65, 64, 64},
		{"small", "", "", 3, 3, 64},
		{"user limit above", "?srvMaxHosts=500", "", 100, 64, 64},
		{"user limit below", "?srvMaxHosts=5", "", 100, 5, 5},
		{"user limit zero", "?srvMaxHosts=0", "", 100, 64, 64},
		{"replica set", "", "replicaSet=rs0", 3, 3, nil},
		{"replica set in URI", "?replicaSet=rs0", "", 64, 64, nil},
		{"load balancer", "", "loadBalanced=true", 1, 1, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeDNS(t, members(tt.targets), tt.txt)
			s := uriSettings(t, "mongodb+srv://cluster.example.test/"+tt.query)
			opts, err := s.options(worker.Session{}, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if len(opts.Hosts) != tt.seeds || len(slices.Compact(slices.Sorted(slices.Values(opts.Hosts)))) != tt.seeds {
				t.Fatalf("%d seeds: %v", len(opts.Hosts), opts.Hosts)
			}
			for _, host := range opts.Hosts {
				if !strings.HasSuffix(host, ".example.test:27017") {
					t.Fatal(host)
				}
			}
			var max any
			if opts.SRVMaxHosts != nil {
				max = *opts.SRVMaxHosts
			}
			if max != tt.max || opts.DisableOCSPEndpointCheck == nil || !*opts.DisableOCSPEndpointCheck {
				t.Fatalf("srvMaxHosts %v, OCSP endpoint check disabled %v", max, opts.DisableOCSPEndpointCheck)
			}
			if opts.Validate() != nil {
				t.Fatal(opts.Validate())
			}
		})
	}
	// A replica set or a load balancer never polls, so its list is refused
	// instead of sampled.
	for _, tt := range []struct{ query, txt string }{{"", "replicaSet=rs0"}, {"?replicaSet=rs0", ""}} {
		fakeDNS(t, members(65), tt.txt)
		s := uriSettings(t, "mongodb+srv://cluster.example.test/"+tt.query)
		if _, err := s.options(worker.Session{}, time.Second); err != errSeeds {
			t.Fatalf("%q %q: %v", tt.query, tt.txt, err)
		}
	}
	// ApplyURI leaves a zero srvMaxHosts unset, but the driver reads a zero
	// set any other way as no limit too, so GRAI's limit applies.
	opts := options.Client().SetHosts(members(100)).SetSRVMaxHosts(0)
	if err := limitSeeds(opts, true); err != nil || len(opts.Hosts) != maxSeeds || *opts.SRVMaxHosts != maxSeeds {
		t.Fatalf("%v: %d seeds, srvMaxHosts %d", err, len(opts.Hosts), *opts.SRVMaxHosts)
	}
}

func TestSeedListLimit(t *testing.T) {
	uri := func(n int) string {
		hosts := members(n)
		for i := range hosts {
			hosts[i] += ":27017"
		}
		return "mongodb://" + strings.Join(hosts, ",") + "/"
	}
	s := uriSettings(t, uri(64))
	opts, err := s.options(worker.Session{}, time.Second)
	if err != nil || len(opts.Hosts) != 64 || opts.SRVMaxHosts != nil {
		t.Fatalf("%v %d", err, len(opts.Hosts))
	}
	s = uriSettings(t, uri(65))
	if _, err := s.options(worker.Session{}, time.Second); err != errSeeds {
		t.Fatal(err)
	}
	// The test and the health check report the refusal and dial nothing.
	cfg := config
	cfg.Config = raw(object{"connection": object{"uri": uri(65)}})
	w := worker.Session{Dial: func(context.Context, string) (net.Conn, error) {
		t.Error("dialed a refused seed list")
		return nil, errDial
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if res := probe(ctx, w, gpp.TestParams{Connection: cfg}); res.Error == nil || res.Error.Message != errSeeds.Error() {
		t.Fatalf("%+v", res.Error)
	}
	if res := health(ctx, w, gpp.TestParams{Connection: cfg}); res.State != "UNREACHABLE" || res.Message != errSeeds.Error() {
		t.Fatalf("%+v", res)
	}
}

// A DNS server that cannot be reached or that fails says nothing about the
// configuration, so the test and the health check do not blame it. A name
// that does not exist is a configuration error.
func TestSRVLookupFailures(t *testing.T) {
	answer := func(rcode byte) func(context.Context, string, string) (net.Conn, error) {
		return func(context.Context, string, string) (net.Conn, error) {
			c, peer := net.Pipe()
			go answerDNS(peer, nil, "", rcode)
			return c, nil
		}
	}
	cfg := config
	cfg.Config = raw(object{"connection": object{"uri": "mongodb+srv://cluster.example.test/"}})
	w := worker.Session{Dial: func(context.Context, string) (net.Conn, error) {
		t.Error("dialed a server without a seed list")
		return nil, errDial
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	old := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = old })
	for _, tt := range []struct {
		name string
		dial func(context.Context, string, string) (net.Conn, error)
		want error
	}{
		{"unreachable", func(context.Context, string, string) (net.Conn, error) { return nil, syscall.ENETUNREACH }, errResolve},
		{"server failure", answer(2), errResolve},
		{"refused", answer(5), errResolve},
		{"no such name", answer(3), errConfig},
		{"no records", answer(0), errConfig},
	} {
		net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: tt.dial}
		s := uriSettings(t, "mongodb+srv://cluster.example.test/")
		if _, err := s.options(worker.Session{}, time.Second); err != tt.want {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if res := health(ctx, w, gpp.TestParams{Connection: cfg}); res.State != "UNREACHABLE" || res.Message != tt.want.Error() {
			t.Fatalf("%s: %+v", tt.name, res)
		}
		if res := probe(ctx, w, gpp.TestParams{Connection: cfg}); res.Error == nil || res.Error.Message != tt.want.Error() {
			t.Fatalf("%s: %+v", tt.name, res.Error)
		}
	}
}
