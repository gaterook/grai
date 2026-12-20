package worker

import (
	"net"
	"sync/atomic"
)

// ErrReadBudget reports that a server sent more bytes than a worker reads.
// Some drivers replace it with their own "invalid connection" error, so ask
// the budget with Exceeded rather than matching the error.
const ErrReadBudget = PublicError("The server sent more data than GRAI reads.")

// ReadBudget caps the bytes that the connections of one call read from a
// server. A driver that grows a packet, row or list for as long as the server
// keeps sending then stops at the budget, whatever lengths the server
// announces. Wrap the connection below TLS: the driver may run TLS itself.
type ReadBudget struct {
	size     int64
	left     atomic.Int64
	exceeded atomic.Bool
}

// NewReadBudget returns a budget of n bytes.
func NewReadBudget(n int64) *ReadBudget {
	b := &ReadBudget{size: n}
	b.left.Store(n)
	return b
}

// Conn returns c with its reads counted against b. A nil budget returns c.
func (b *ReadBudget) Conn(c net.Conn) net.Conn {
	if b == nil || c == nil {
		return c
	}
	return &budgetConn{Conn: c, budget: b}
}

// Renew restores the whole budget. Call it once the bytes read so far are no
// longer held, for example after each row the caller has converted.
func (b *ReadBudget) Renew() {
	if b != nil {
		b.left.Store(b.size)
	}
}

// Exceeded reports whether a read was refused because the budget ran out. It
// stays set after Renew.
func (b *ReadBudget) Exceeded() bool { return b != nil && b.exceeded.Load() }

// take reserves up to n bytes and returns how many it reserved.
func (b *ReadBudget) take(n int64) int64 {
	for {
		left := b.left.Load()
		if left <= 0 {
			b.exceeded.Store(true)
			return 0
		}
		got := min(n, left)
		if b.left.CompareAndSwap(left, left-got) {
			return got
		}
	}
}

type budgetConn struct {
	net.Conn
	budget *ReadBudget
}

func (c *budgetConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return c.Conn.Read(p)
	}
	allowed := c.budget.take(int64(len(p)))
	if allowed == 0 {
		return 0, ErrReadBudget
	}
	n, err := c.Conn.Read(p[:allowed])
	// Return what the read did not use: drivers read into large buffers.
	if unused := allowed - int64(max(n, 0)); unused > 0 {
		c.budget.left.Add(unused)
	}
	return n, err
}
