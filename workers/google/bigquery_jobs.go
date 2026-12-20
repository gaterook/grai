package google

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/google/uuid"
)

// bqUnconfirmed reports an approved change BigQuery may have applied or begun
// although its answer does not confirm it.
const bqUnconfirmed = worker.PublicError("BigQuery did not confirm this change. Check the job before retrying.")

type bqJob struct {
	id, location, handle, owner, connection, op string
	version                                     int64
	submitted, checked                          time.Time
	snapshot                                    obj
}
type bqJobs struct {
	sync.Mutex
	items []bqJob
}

func (h *bqJobs) prune() {
	cutoff := time.Now().Add(-24 * time.Hour)
	h.items = slices.DeleteFunc(h.items, func(j bqJob) bool { return j.submitted.Before(cutoff) })
}
func (h *bqJobs) add(r *request, id, location string, p obj) {
	owner := r.owner()
	if owner == "" || location == "" || id == "" {
		return
	}
	h.Lock()
	defer h.Unlock()
	h.prune()
	if len(h.items) >= 2048 {
		h.items = slices.Delete(h.items, 0, 1)
	}
	op := "query"
	if r.write {
		op = "change"
	}
	j := bqJob{id: id, location: location, owner: owner, handle: uuid.NewString(), connection: r.conn.ID, version: r.conn.Version, op: op, submitted: time.Now().UTC()}
	if p["jobComplete"] == true && p["errors"] == nil {
		j.snapshot = obj{"state": "SUCCEEDED"}
		j.checked = j.submitted
		if v := p["totalBytesBilled"]; v != nil {
			j.snapshot["bytesBilled"] = integer(v)
		}
	}
	h.items = append(h.items, j)
}
func (h *bqJobs) lookup(r *request, handle string) []bqJob {
	owner := r.owner()
	if owner == "" {
		return nil
	}
	h.Lock()
	defer h.Unlock()
	h.prune()
	var jobs []bqJob
	for i := len(h.items) - 1; i >= 0; i-- {
		j := h.items[i]
		if j.connection == r.conn.ID && j.version == r.conn.Version && j.owner == owner && (handle == "" || handle == j.handle) {
			jobs = append(jobs, j)
		}
	}
	return jobs
}
func (h *bqJobs) observe(j bqJob, began time.Time, status obj) {
	h.Lock()
	defer h.Unlock()
	for i := range h.items {
		job := &h.items[i]
		if job.handle != j.handle || job.checked.After(began) {
			continue
		}
		switch str(job.snapshot["state"]) {
		case "SUCCEEDED", "CANCELLED", "FAILED":
			return
		}
		job.snapshot = status
		job.checked = began
	}
}
func (b *bigquery) status(r *request, j bqJob) (obj, error) {
	v := url.Values{"location": {j.location}, "fields": {"jobReference,status(state,errorResult(reason)),statistics(query(totalBytesBilled))"}}
	p, e := r.api("GET", b.base+"/jobs/"+j.id+"?"+v.Encode(), nil)
	if e != nil {
		return nil, e
	}
	ref := object(p["jobReference"])
	if str(ref["jobId"]) != j.id || str(ref["projectId"]) != b.project || !strings.EqualFold(str(ref["location"]), j.location) {
		return nil, denied
	}
	state := "UNKNOWN"
	summary := obj{}
	code := text(p, "status", "errorResult", "reason")
	switch text(p, "status", "state") {
	case "PENDING":
		state = "QUEUED"
	case "RUNNING":
		state = "RUNNING"
	case "DONE":
		state = "SUCCEEDED"
		if at(p, "status", "errorResult") != nil {
			state = "FAILED"
		}
		if code == "stopped" {
			state = "CANCELLED"
		}
	}
	if code != "" {
		switch code {
		case "accessDenied", "backendError", "billingNotEnabled", "invalid", "invalidQuery", "notFound", "quotaExceeded", "rateLimitExceeded", "resourcesExceeded", "stopped", "timeout":
		default:
			code = "other"
		}
		summary["errorCode"] = code
	}
	if n := num(at(p, "statistics", "query", "totalBytesBilled"), -1); n >= 0 {
		summary["bytesBilled"] = n
	}
	summary["state"] = state
	return summary, nil
}
func (b *bigquery) job(r *request, prepare bool) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	if r.owner() == "" {
		return empty, denied
	}
	handle := str(r.args["handle"])
	jobs := b.jobs.lookup(r, handle)
	if r.op == "job_history" {
		rows := []obj{}
		for _, j := range jobs[:min(len(jobs), r.limit(25, 100))] {
			item := obj{"jobId": j.id, "handle": j.handle, "submittedAt": j.submitted, "operation": j.op}
			if j.snapshot != nil {
				item["checkedAt"] = j.checked
				for k, v := range j.snapshot {
					item[k] = v
				}
			}
			rows = append(rows, item)
		}
		return result(obj{"jobs": rows}, fmt.Sprintf("%d recent jobs.", len(rows))), nil
	}
	if len(jobs) != 1 {
		return empty, worker.PublicError("No such job for this client and connection.")
	}
	j := jobs[0]
	began := time.Now().UTC()
	snapshot, e := b.status(r, j)
	if e != nil {
		return empty, e
	}
	if r.op == "job_status" {
		b.jobs.observe(j, began, snapshot)
		out := obj{"handle": handle}
		for k, v := range snapshot {
			out[k] = v
		}
		return result(out, str(snapshot["state"])), nil
	}
	if snapshot["state"] != "QUEUED" && snapshot["state"] != "RUNNING" || len(b.jobs.lookup(r, handle)) != 1 {
		return empty, denied
	}
	if prepare {
		r.preview.Text = "Cancel BigQuery job " + j.id
		r.preview.Fields = append(r.preview.Fields, gpp.ActionField{Label: "Submitted", Value: j.submitted.Format(time.RFC3339)})
		return empty, nil
	}
	if r.approvalID == "" {
		return empty, denied
	}
	if _, status, e := r.call("POST", b.base+"/jobs/"+j.id+"/cancel?location="+url.QueryEscape(j.location), obj{}); e != nil {
		if mayHaveApplied(status, e) {
			return empty, bqUnconfirmed
		}
		return empty, e
	}
	return result(obj{"handle": handle, "cancellationRequested": true}, "Cancellation requested."), nil
}
func (b *bigquery) query(r *request) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	pos, e := r.open()
	if e != nil {
		return empty, e
	}
	sql := str(r.args["sql"])
	limit := r.limit(100, 100000)
	waitMs := int64(10000)
	if d, ok := r.ctx.Deadline(); ok {
		waitMs = min(waitMs, max(1, time.Until(d).Milliseconds()-1000))
	}
	id, location, index := str(pos["job"]), str(pos["location"]), num(pos["index"], 0)
	var p obj
	if pos == nil {
		if _, e = b.dry(r, sql); e != nil {
			return empty, e
		}
		body := b.queryConfig(sql)
		body["timeoutMs"] = waitMs
		body["maximumBytesBilled"] = strconv.FormatInt(b.maxBytes, 10)
		if b.location != "" {
			body["location"] = b.location
		}
		if r.write {
			body["labels"] = obj{"gaterook": "change"}
			token := r.approvalID
			if token == "" {
				token = r.callID
			}
			if token == "" {
				token = uuid.NewString()
			}
			body["requestId"] = uuid.NewMD5(uuid.NameSpaceURL, []byte("gaterook-bigquery|"+token)).String()
		} else {
			body["labels"] = obj{"gaterook": "read"}
			body["useQueryCache"] = true
			body["maxResults"] = limit
			body["formatOptions"] = obj{"useInt64Timestamp": true}
		}
		p, e = r.api("POST", b.base+"/queries", body)
		if e != nil {
			if r.write {
				return empty, bqUnconfirmed
			}
			return empty, e
		}
		ref := object(p["jobReference"])
		id = str(ref["jobId"])
		location = str(ref["location"])
		if str(ref["projectId"]) != "" && str(ref["projectId"]) != b.project || location != "" && b.location != "" && !strings.EqualFold(location, b.location) {
			return empty, denied
		}
		if location == "" {
			location = b.location
		}
		if location != "" && !bqLocation.MatchString(location) || id != "" && (!bqJobID.MatchString(id) || len(id) > 1024) {
			return empty, malformed
		}
		if str(ref["projectId"]) == b.project {
			b.jobs.add(r, id, location, p)
		}
	}
	if p["jobComplete"] != true {
		if !bqJobID.MatchString(id) || len(id) > 1024 || location != "" && !bqLocation.MatchString(location) {
			return empty, badCursor
		}
		v := url.Values{"maxResults": {strconv.Itoa(limit)}, "startIndex": {strconv.FormatInt(index, 10)}, "timeoutMs": {strconv.FormatInt(waitMs, 10)}, "formatOptions.useInt64Timestamp": {"true"}}
		if location != "" {
			v.Set("location", location)
		}
		for {
			p, e = r.api("GET", b.base+"/queries/"+id+"?"+v.Encode(), nil)
			if e != nil || p["jobComplete"] == true {
				break
			}
			if e = wait(r.ctx, 150*time.Millisecond); e != nil {
				break
			}
		}
		if e != nil {
			if r.write {
				return empty, bqUnconfirmed
			}
			if r.ctx.Err() != nil {
				cleanup := *r
				ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), 2*time.Second)
				defer cancel()
				cleanup.ctx = ctx
				_, _ = cleanup.api("POST", b.base+"/jobs/"+id+"/cancel?location="+url.QueryEscape(location), obj{})
			}
			return empty, e
		}
	}
	if r.write {
		out := obj{"job": id, "committed": true, "statement": b.kind}
		if n := p["numDmlAffectedRows"]; n != nil {
			out["rowsAffected"] = integer(n)
		}
		return result(out, b.kind+" done."), nil
	}
	table, cut, e := bqPage(r, p, array(at(p, "schema", "fields")), 0, limit)
	if e != nil {
		return empty, e
	}
	total := num(p["totalRows"], 0)
	facts := obj{"job": id, "totalRows": total}
	if v := p["totalBytesProcessed"]; v != nil {
		facts["bytesProcessed"] = integer(v)
	}
	if v := p["cacheHit"]; v != nil {
		facts["cacheHit"] = v
	}
	if shown := index + int64(len(table.Rows)); shown < total && id != "" {
		table.NextCursor, e = r.seal(obj{"job": id, "location": location, "index": shown})
		if e != nil {
			return empty, e
		}
	}
	out := gpp.ToolResult{Table: table, StructuredContent: raw(facts)}
	if cut {
		out.Truncated = true
		out.TruncatedReason = "size_limit"
	}
	return out, nil
}
