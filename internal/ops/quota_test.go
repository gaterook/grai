package ops

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSharedServiceQuota(t *testing.T) {
	var q serviceQuotas
	at := time.Now()
	now := func() time.Time { return at }
	var count atomic.Int32
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			if q.take("gcp:project:asset", 10, now) {
				count.Add(1)
			}
		})
	}
	wg.Wait()
	if count.Load() != 10 || !q.take("gcp:other:asset", 10, now) || q.take("no", 0, now) {
		t.Fatal(count.Load())
	}
	at = at.Add(time.Minute - time.Nanosecond)
	if q.take("gcp:project:asset", 10, now) {
		t.Fatal("reset too soon")
	}
	at = at.Add(time.Nanosecond)
	if !q.take("gcp:project:asset", 10, now) || len(q.calls) != 1 {
		t.Fatal("expired quota not discarded")
	}
}
