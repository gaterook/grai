package clickhouse

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/google/uuid"
)

type owner struct {
	id      string
	version int64
	client  string
}
type entry struct {
	owner
	handle, serverID, db string
	start                time.Time
	done                 chan struct{}
}
type activity struct {
	sync.Mutex
	entries []*entry
}

func Drivers() map[string]worker.Driver {
	a := new(activity)
	return map[string]worker.Driver{"clickhouse": {
		Tools: tools, Classify: classify, Preview: preview, Prepare: a.prepare, Execute: a.run,
		Test: test, DiscoverDatabases: discover, Suggest: suggest,
	}}
}
func caller(ctx context.Context, session worker.Session, conn gpp.ConnectionConfig) (owner, error) {
	if session.CallerScope == nil {
		return owner{}, bad
	}
	scope, err := session.CallerScope(ctx)
	if err != nil || scope == "" {
		return owner{}, worker.PublicError("Missing verified client.")
	}
	return owner{conn.ID, conn.Version, scope}, nil
}
func (a *activity) begin(o owner, db string) (*entry, error) {
	a.Lock()
	defer a.Unlock()
	n := 0
	for _, q := range a.entries {
		if q.id == o.id {
			n++
		}
	}
	if n >= 3 {
		return nil, worker.PublicError("Three reads are already running on this connection.")
	}
	q := &entry{o, uuid.NewString(), "gaterook-" + uuid.NewString(), db, time.Now(), make(chan struct{})}
	a.entries = append(a.entries, q)
	return q, nil
}
func (a *activity) finish(q *entry) {
	a.Lock()
	defer a.Unlock()
	a.entries = slices.DeleteFunc(a.entries, func(e *entry) bool { return e == q })
	close(q.done)
}
func (a *activity) find(o owner, h string) (*entry, error) {
	a.Lock()
	defer a.Unlock()
	for _, q := range a.entries {
		if q.owner == o && q.handle == h {
			return q, nil
		}
	}
	return nil, worker.PublicError("Query is no longer active for this connection and client.")
}
func (a *activity) list(o owner, limit int) gpp.ToolResult {
	a.Lock()
	defer a.Unlock()
	var rows [][]any
	for _, q := range a.entries {
		if q.owner == o && len(rows) < limit {
			rows = append(rows, []any{q.handle, q.db, time.Since(q.start).Milliseconds()})
		}
	}
	return table([]gpp.Column{{Name: "handle", Type: "String"}, {Name: "database", Type: "String"}, {Name: "elapsedMs", Type: "Int64"}}, rows, limit, nil)
}
func (a *activity) prepare(ctx context.Context, session worker.Session, p gpp.PrepareParams) (gpp.PreparedAction, error) {
	s, err := build(p.Connection, p.Call.Tool, p.Call.Arguments, p.Limits.MaxRows)
	if err == nil && s.tool == cancel {
		var o owner
		o, err = caller(ctx, session, p.Connection)
		if err == nil {
			_, err = a.find(o, text(s.args["handle"]))
		}
	}
	if err != nil {
		return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: err.Error()}, nil
	}
	v := preview(gpp.DescribeActionParams{Connection: p.Connection, Call: p.Call})
	return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &v, PreparedState: v.Payload}, nil
}
func (a *activity) run(ctx context.Context, session worker.Session, p gpp.ExecuteParams) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	s, err := build(p.Connection, p.Tool, p.Arguments, p.Limits.MaxRows)
	if err != nil {
		return empty, err
	}
	if p.Template != nil {
		return empty, bad
	}
	if s.tool == execute || s.tool == cancel {
		payload := p.ApprovedPayload
		if len(payload) == 0 {
			payload = p.PreparedState
		}
		var approved obj
		if !p.Approved || p.ApprovalID == "" || decode(payload, &approved) != nil || !reflect.DeepEqual(approved, s.payload(p.Connection)) {
			return empty, worker.PublicError("A matching approved ClickHouse action is required.")
		}
	}
	id := ""
	switch s.tool {
	case query, running, cancel:
		o, err := caller(ctx, session, p.Connection)
		if err != nil {
			return empty, err
		}
		if s.tool == running {
			return a.list(o, s.limit), nil
		}
		if s.tool == cancel {
			q, err := a.find(o, text(s.args["handle"]))
			if err != nil {
				return empty, err
			}
			return stop(ctx, session, s, p, q)
		}
		q, err := a.begin(o, s.Database)
		if err != nil {
			return empty, err
		}
		defer a.finish(q)
		id = q.serverID
	case describe:
		return s.description(ctx, session, p)
	}
	r, err := s.send(ctx, session, p, id, false)
	if err != nil {
		return empty, err
	}
	if s.tool == execute {
		return reply(obj{"accepted": true}, "ClickHouse accepted the row change."), nil
	}
	return s.result(r), nil
}

func stop(ctx context.Context, session worker.Session, s statement, p gpp.ExecuteParams, q *entry) (gpp.ToolResult, error) {
	ctx, cancelCall := context.WithTimeout(ctx, 5*time.Second)
	defer cancelCall()
	s.Database = q.db
	s.sql = "SELECT 1"
	for {
		if _, err := s.send(ctx, session, p, q.serverID, true); err != nil {
			return gpp.ToolResult{}, err
		}
		select {
		case <-q.done:
			return reply(obj{"accepted": true}, "The query has stopped."), nil
		case <-ctx.Done():
			return gpp.ToolResult{}, worker.PublicError("ClickHouse did not confirm cancellation.")
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func test(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.TestResult {
	return probe(ctx, s, p, false)
}
func discover(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.TestResult {
	return probe(ctx, s, p, true)
}
func probe(ctx context.Context, s worker.Session, p gpp.TestParams, discovery bool) gpp.TestResult {
	start := time.Now()
	out := gpp.TestResult{}
	fail := func(err error) gpp.TestResult {
		out.Error = &gpp.TestError{Code: "clickhouse", Message: err.Error()}
		return out
	}
	if discovery {
		var m obj
		if decode(p.Connection.Config, &m) != nil {
			return fail(bad)
		}
		delete(m, "databases")
		delete(m, "database")
		p.Connection.Config = raw(m)
	}
	q, err := build(p.Connection, listDB, raw(obj{}), 1000)
	if err != nil {
		return fail(err)
	}
	x := gpp.ExecuteParams{Connection: p.Connection, Limits: p.Limits}
	q.sql = "SELECT version(), currentUser(), currentDatabase()"
	q.params = nil
	q.limit = 1
	if discovery {
		q.sql = "SHOW DATABASES"
		q.Database = ""
		q.limit = 1000
	}
	r, err := q.send(ctx, s, x, "", false)
	if err != nil {
		return fail(err)
	}
	out.Identity = q.User
	if discovery {
		names := []string{}
		for _, row := range r.Data {
			if len(names) < 1000 && len(row) > 0 && text(row[0]) != "" {
				names = append(names, text(row[0]))
			}
		}
		out.Details = raw(obj{"databases": names, "discoveryComplete": len(r.Data) <= 1000})
	} else {
		if len(r.Data) != 1 || len(r.Data[0]) < 3 {
			return fail(bad)
		}
		out.ServerVersion = text(r.Data[0][0])
		out.Identity = text(r.Data[0][1])
		out.Checks = append(out.Checks, gpp.TestCheck{Name: "Query", OK: true})
		for _, db := range q.Databases {
			if db == q.Database {
				continue
			}
			q.Database = db
			q.sql = "SELECT currentDatabase()"
			if _, err := q.send(ctx, s, x, "", false); err != nil {
				return fail(err)
			}
			out.Checks = append(out.Checks, gpp.TestCheck{Name: "Database " + db, OK: true})
		}
	}
	out.OK = true
	out.LatencyMs = time.Since(start).Milliseconds()
	return out
}
func suggest(ctx context.Context, s worker.Session, p gpp.SuggestParams) gpp.Suggestions {
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{"/port": {Options: []gpp.SuggestedOption{{Value: "8443", Label: "HTTPS"}, {Value: "8123", Label: "HTTP"}}}}}
	if p.Scope != gpp.SuggestScopeService {
		return out
	}
	result := discover(ctx, s, gpp.TestParams{Connection: p.Connection, Limits: p.Limits})
	if !result.OK {
		out.Notes = []string{result.Error.Message}
		return out
	}
	var details struct {
		Databases         []string
		DiscoveryComplete bool
	}
	if json.Unmarshal(result.Details, &details) == nil {
		f := gpp.SuggestedField{Complete: details.DiscoveryComplete, Source: "ClickHouse"}
		for _, name := range details.Databases {
			f.Options = append(f.Options, gpp.SuggestedOption{Value: name})
		}
		out.Fields["/databases"] = f
	}
	return out
}
