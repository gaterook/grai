package main

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// graces sets the grace of a connection whose call has ended, and the
// longer one of a connection that is committing, until the test ends.
func graces(t *testing.T, linger, commit time.Duration) {
	t.Helper()
	savedLinger, savedCommit := lingerGrace, commitGrace
	t.Cleanup(func() { lingerGrace, commitGrace = savedLinger, savedCommit })
	lingerGrace, commitGrace = linger, commit
}

// closing is a connection that counts its closes. If blocked is set, its
// first close waits for the second, as closing an SSH channel waits behind a
// stuck write until something closes the socket under it.
type closing struct {
	net.Conn
	closes  atomic.Int32
	blocked chan struct{}
}

func (c *closing) Close() error {
	switch n := c.closes.Add(1); {
	case n == 1 && c.blocked != nil:
		<-c.blocked
	case n == 2 && c.blocked != nil:
		close(c.blocked)
	}
	return nil
}

// closedWithin5s waits up to 5 s for c to be closed.
func (c *closing) closedWithin5s(t *testing.T) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); c.closes.Load() == 0; {
		if time.Now().After(deadline) {
			t.Fatal("the connection was not closed within 5 s of its call")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestBlockedCloseKeepsTheForceClose(t *testing.T) {
	// The driver's close blocks, as one through an SSH tunnel whose bastion
	// stopped reading did. It used to disarm the force close before it
	// blocked, so nothing ended the call.
	graces(t, 50*time.Millisecond, time.Hour)
	call, end := context.WithCancel(context.Background())
	c := &closing{blocked: make(chan struct{})}
	l := closeAfter(call, c)
	end()
	done := make(chan struct{})
	go func() {
		l.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a close that blocked kept the connection open")
	}
	if n := c.closes.Load(); n != 2 {
		t.Fatalf("closed %d times, want the driver's close and the force close", n)
	}
}

func TestForceCloseWaitsLongerForACommit(t *testing.T) {
	graces(t, 50*time.Millisecond, time.Hour)
	call := func(committing bool) (context.Context, context.CancelFunc) {
		mark := &commitMark{}
		mark.on.Store(committing)
		return context.WithCancel(context.WithValue(context.Background(), commitKey{}, mark))
	}
	idleCall, endIdle := call(false)
	idle := &closing{}
	closeAfter(idleCall, idle)
	commitCall, endCommit := call(true)
	committing := &closing{}
	l := closeAfter(commitCall, committing)
	endIdle()
	endCommit()
	idle.closedWithin5s(t)
	// Timers never fire early: a connection closed by now was closed at
	// the end of the short grace.
	time.Sleep(4 * lingerGrace)
	if n := committing.closes.Load(); n != 0 {
		t.Fatal("cut a COMMIT in flight when the grace of its call ran out")
	}
	// The driver closes the connection once the COMMIT has answered, and
	// the force close then stays away.
	l.Close()
	time.Sleep(4 * lingerGrace)
	if n := committing.closes.Load(); n != 1 {
		t.Fatalf("closed %d times, want 1", n)
	}
}
