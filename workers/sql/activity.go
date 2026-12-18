package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"github.com/gaterook/grai/internal/gpp"
	"sort"
	"time"
)

type owner struct {
	client, database, connection string
	version                      int64
}
type active struct {
	owner     owner
	callID    string
	started   time.Time
	cancel    context.CancelFunc
	requested bool
}
type sample struct {
	owner   owner
	callID  string
	elapsed int64
	ended   time.Time
}

func (w *worker) scope(ctx context.Context, p gpp.ExecuteParams, q query) owner {
	var reply struct{ Scope string }
	raw, err := w.peer.Call(ctx, gpp.MethodCallerScope, object{"callToken": p.CallToken})
	if err != nil || json.Unmarshal(raw, &reply) != nil || p.Connection.ID == "" {
		return owner{}
	}
	return owner{reply.Scope, q.database, p.Connection.ID, p.Connection.Version}
}

// The connection version and verified caller scope are both necessary. No
// SQL, bound values or session identifiers are ever stored in history.
func (w *worker) track(o owner, callID string, cancel context.CancelFunc) func() {
	if o.client == "" {
		return func() {}
	}
	handle := rand.Text()
	a := &active{owner: o, callID: callID, started: time.Now(), cancel: cancel}
	w.mu.Lock()
	if w.reads == nil {
		w.reads = map[string]*active{}
	}
	w.reads[handle] = a
	w.mu.Unlock()
	return func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		delete(w.reads, handle)
		now := time.Now()
		w.history = append(w.history, sample{o, callID, now.Sub(a.started).Milliseconds(), now})
		if len(w.history) > 1024 {
			w.history = w.history[len(w.history)-1024:]
		}
	}
}
func (w *worker) activity(q query, limits gpp.Limits) (gpp.ToolResult, error) {
	if q.owner.client == "" {
		return gpp.ToolResult{}, errScope
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	rows := []object{}
	now := time.Now()
	switch q.tool {
	case "sql_cancel_query":
		a := w.reads[q.args.QueryHandle]
		if a == nil || a.owner != q.owner || a.requested {
			return gpp.ToolResult{}, errScope
		}
		a.requested = true
		a.cancel()
		return structured(object{"cancellationRequested": true}, false)
	case "sql_activity":
		for handle, a := range w.reads {
			if a.owner == q.owner {
				rows = append(rows, object{"queryHandle": handle, "callId": a.callID, "elapsedMs": now.Sub(a.started).Milliseconds(), "cancellationRequested": a.requested})
			}
		}
	case "sql_top_queries":
		for _, s := range w.history {
			if s.owner == q.owner && now.Sub(s.ended) < 15*time.Minute {
				rows = append(rows, object{"callId": s.callID, "elapsedMs": s.elapsed})
			}
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i]["elapsedMs"].(int64) > rows[j]["elapsedMs"].(int64) })
	limit := min(100, max(1, limits.MaxRows))
	cut := len(rows) > limit
	return structured(object{"queries": rows[:min(len(rows), limit)], "truncated": cut}, cut)
}
