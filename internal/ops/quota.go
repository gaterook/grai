package ops

import (
	"crypto/sha256"
	"sync"
	"time"
)

// Keys identify the remote quota (e.g. project and API), so two workers
// accessing the same service share the same sliding minute. Never persist
// the service identifier or account name in the process table.
type serviceQuotas struct {
	mu        sync.Mutex
	calls     map[[32]byte][]time.Time
	nextSweep time.Time
}

func (q *serviceQuotas) acquire(key string, limit int) bool {
	return q.take(key, limit, time.Now)
}

func (q *serviceQuotas) take(key string, limit int, now func() time.Time) bool {
	if key == "" || len(key) > 4096 || limit <= 0 {
		return false
	}
	id := sha256.Sum256([]byte(key))
	q.mu.Lock()
	defer q.mu.Unlock()
	at := now()
	cutoff := at.Add(-time.Minute)
	if q.calls == nil {
		q.calls = make(map[[32]byte][]time.Time)
	}
	if !at.Before(q.nextSweep) {
		for k, events := range q.calls {
			if !events[len(events)-1].After(cutoff) {
				delete(q.calls, k)
			}
		}
		q.nextSweep = at.Add(time.Minute)
	}
	events := q.calls[id]
	for len(events) > 0 && !events[0].After(cutoff) {
		events = events[1:]
	}
	if len(events) >= limit {
		return false
	}
	q.calls[id] = append(events, at)
	return true
}
