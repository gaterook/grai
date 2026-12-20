package main

import (
	"fmt"
	"log"
	"sync"
	"sync/atomic"
)

// maxQueuedLogs entries wait for the worker's log at most.
const maxQueuedLogs = 64

// workerLog writes the worker's own log entries, such as the stack of a
// driver panic or what a driver logs, without making the caller wait. The log
// is standard error, a pipe that the core reads: a write to it waits while the
// pipe is full, and a call that waited would keep its request slot. One
// goroutine writes the entries in order. An entry that finds maxQueuedLogs
// entries waiting is dropped, and the next entry written says how many were.
var workerLog = &logQueue{writes: make(chan func(), maxQueuedLogs)}

type logQueue struct {
	writes  chan func()
	dropped atomic.Int64
	start   sync.Once
}

func (q *logQueue) print(entry string) {
	q.start.Do(func() { go q.run() })
	select {
	case q.writes <- func() { log.Print(entry) }:
	default:
		q.dropped.Add(1)
	}
}

func (q *logQueue) printf(format string, args ...any) { q.print(fmt.Sprintf(format, args...)) }

func (q *logQueue) run() {
	for write := range q.writes {
		if n := q.dropped.Swap(0); n > 0 {
			log.Printf("sql: %d log entries were dropped while the log was full", n)
		}
		write()
	}
}
