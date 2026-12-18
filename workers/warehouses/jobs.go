package warehouses

import (
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/google/uuid"
)

type job struct {
	handle, caller, connection, id, operation string
	version                                   int64
	submitted, checked                        time.Time
	snapshot                                  obj
}
type history struct {
	sync.Mutex
	entries []job
}

func (h *history) prune() {
	cutoff := time.Now().Add(-24 * time.Hour)
	h.entries = slices.DeleteFunc(h.entries, func(j job) bool { return j.submitted.Before(cutoff) })
}
func (r *request) scope() string {
	if r.owner == "" && r.session.CallerScope != nil {
		if s, e := r.session.CallerScope(r.ctx); e == nil {
			r.owner = s
		}
	}
	return r.owner
}
func (r *request) submitted(id string) {
	if r.jobs == nil || id == "" || r.scope() == "" {
		return
	}
	op := "query"
	if r.op == "execute" {
		op = "change"
	} else if r.op == "explain" {
		op = r.op
	}
	j := job{handle: uuid.NewString(), caller: r.owner, connection: r.cfg.ID, version: r.cfg.Version, id: id, operation: op, submitted: time.Now().UTC()}
	h := r.jobs
	h.Lock()
	defer h.Unlock()
	h.prune()
	if len(h.entries) >= 2048 {
		h.entries = slices.Delete(h.entries, 0, 1)
	}
	h.entries = append(h.entries, j)
}
func (r *request) owned(handle string, limit int) []job {
	if r.scope() == "" {
		return nil
	}
	h := r.jobs
	h.Lock()
	defer h.Unlock()
	h.prune()
	var out []job
	for i := len(h.entries) - 1; i >= 0 && len(out) < limit; i-- {
		j := h.entries[i]
		if j.caller == r.owner && j.connection == r.cfg.ID && j.version == r.cfg.Version && (handle == "" || j.handle == handle) {
			out = append(out, j)
		}
	}
	return out
}
func (r *request) observed(handle string, checked time.Time, status obj) {
	h := r.jobs
	h.Lock()
	defer h.Unlock()
	for i := range h.entries {
		j := &h.entries[i]
		if j.handle != handle || j.checked.After(checked) {
			continue
		}
		switch str(j.snapshot["state"]) {
		case "SUCCEEDED", "FAILED", "CANCELLED":
			return
		}
		j.snapshot = status
		j.checked = checked
	}
}
func (r *request) job(b backend, preview *gpp.ActionPreview) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	if r.scope() == "" {
		return empty, worker.PublicError("A verified caller is required.")
	}
	if r.op == "job_history" {
		rows := []obj{}
		for _, j := range r.owned("", r.limit(25, 100)) {
			row := obj{"handle": j.handle, "jobId": j.id, "operation": j.operation, "submittedAt": j.submitted}
			if j.snapshot != nil {
				row["checkedAt"] = j.checked
				for k, v := range j.snapshot {
					row[k] = v
				}
			}
			rows = append(rows, row)
		}
		return result(obj{"jobs": rows}, fmt.Sprintf("%d recent jobs.", len(rows))), nil
	}
	handle := get(r.args, "handle")
	js := r.owned(handle, 1)
	if len(js) != 1 {
		return empty, worker.PublicError("No such job for this connection and client.")
	}
	j := js[0]
	began := time.Now().UTC()
	status, err := b.status(r, j.id)
	if err != nil {
		return empty, err
	}
	state := str(status["state"])
	if r.op == "job_status" {
		out := obj{"handle": handle}
		for k, v := range status {
			out[k] = v
		}
		r.observed(handle, began, status)
		return result(out, state), nil
	}
	if (state != "QUEUED" && state != "RUNNING") || len(r.owned(handle, 1)) != 1 {
		return empty, worker.PublicError("Only a running or queued job may be cancelled.")
	}
	if preview != nil {
		preview.Text = "Cancel job " + j.id
		preview.Fields = append(preview.Fields, gpp.ActionField{Label: "Submitted", Value: j.submitted.Format(time.RFC3339)})
		return empty, nil
	}
	if err = b.cancel(r, j.id); err != nil {
		return empty, err
	}
	return result(obj{"handle": handle, "cancellationRequested": true}, "Cancellation requested. Check job status for the outcome."), nil
}
