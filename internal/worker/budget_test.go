package worker

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
)

// pipe returns the client end of a connection whose server end writes data
// and then closes.
func pipe(t *testing.T, data []byte) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	go func() {
		server.Write(data)
		server.Close()
	}()
	t.Cleanup(func() { client.Close() })
	return client
}

func TestReadBudgetRefusesBytesPastLimit(t *testing.T) {
	b := NewReadBudget(9000)
	c := b.Conn(pipe(t, bytes.Repeat([]byte{1}, 20000)))
	buf := make([]byte, 4096)
	total := 0
	var err error
	for err == nil {
		var n int
		n, err = c.Read(buf)
		total += n
	}
	if total != 9000 || !errors.Is(err, ErrReadBudget) || !b.Exceeded() {
		t.Fatalf("read %d bytes, error %v, exceeded %v", total, err, b.Exceeded())
	}
}

func TestReadBudgetAllowsExactlyItsSize(t *testing.T) {
	b := NewReadBudget(3000)
	data, err := io.ReadAll(io.LimitReader(b.Conn(pipe(t, bytes.Repeat([]byte{1}, 3000))), 3000))
	if err != nil || len(data) != 3000 || b.Exceeded() {
		t.Fatalf("read %d bytes, error %v, exceeded %v", len(data), err, b.Exceeded())
	}
}

func TestReadBudgetReturnsUnusedReservation(t *testing.T) {
	b := NewReadBudget(100)
	client, server := net.Pipe()
	defer client.Close()
	c := b.Conn(client)
	go func() {
		server.Write(make([]byte, 10))
		server.Write(make([]byte, 90))
		server.Close()
	}()
	buf := make([]byte, 4096)
	for _, want := range []int{10, 90} {
		if n, err := c.Read(buf); n != want || err != nil {
			t.Fatalf("read %d bytes, want %d: %v", n, want, err)
		}
	}
	if b.Exceeded() {
		t.Fatal("budget exceeded within its size")
	}
}

func TestReadBudgetIsSharedAndRenewed(t *testing.T) {
	b := NewReadBudget(1000)
	first := b.Conn(pipe(t, make([]byte, 600)))
	second := b.Conn(pipe(t, make([]byte, 2000)))
	if n, err := io.ReadFull(first, make([]byte, 600)); n != 600 || err != nil {
		t.Fatalf("first connection read %d bytes: %v", n, err)
	}
	n, err := io.ReadFull(second, make([]byte, 600))
	if n != 400 || !errors.Is(err, ErrReadBudget) {
		t.Fatalf("second connection read %d bytes: %v", n, err)
	}
	b.Renew()
	if n, err := io.ReadFull(second, make([]byte, 1000)); n != 1000 || err != nil {
		t.Fatalf("renewed budget read %d bytes: %v", n, err)
	}
	if !b.Exceeded() {
		t.Fatal("a refused read must stay reported after Renew")
	}
}

func TestReadBudgetPassesEmptyReads(t *testing.T) {
	// An empty read reserves nothing, so it must neither fail nor count.
	b := NewReadBudget(10)
	c := b.Conn(pipe(t, make([]byte, 10)))
	if n, err := c.Read(nil); n != 0 || err != nil {
		t.Fatalf("empty read: %d bytes, error %v", n, err)
	}
	if n, err := io.ReadFull(c, make([]byte, 10)); n != 10 || err != nil || b.Exceeded() {
		t.Fatalf("read %d bytes after an empty read: %v, exceeded %v", n, err, b.Exceeded())
	}
}

func TestNilReadBudgetKeepsConnection(t *testing.T) {
	var b *ReadBudget
	c := pipe(t, nil)
	if b.Conn(c) != c || b.Exceeded() {
		t.Fatal("a nil budget must not wrap or report")
	}
	b.Renew()
}
