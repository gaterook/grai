package web

import (
	"context"
	"net/http"
	"sync"

	"github.com/gaterook/grai/internal/catalog"
	"github.com/gaterook/grai/internal/ops"
)

type packageSource interface {
	ConnectorPackage(kind string) (ops.PackageStatus, error)
	PrefetchConnector(ctx context.Context, kind string) error
}

// A form only asks for a known connector's release archives. A download
// outlives the short loopback request, but never starts a host or uses secrets.
type packageDownloads struct {
	source packageSource
	ctx    context.Context
	cancel context.CancelFunc
	slots  chan struct{}
	mu     sync.Mutex
	jobs   map[string]string
}

func newPackageDownloads(source packageSource) *packageDownloads {
	ctx, cancel := context.WithCancel(context.Background())
	return &packageDownloads{
		source: source, ctx: ctx, cancel: cancel,
		slots: make(chan struct{}, 2),
		jobs:  make(map[string]string),
	}
}

func (d *packageDownloads) handle(w http.ResponseWriter, r *http.Request) {
	ct, ok := catalog.FindConnectorType(r.PathValue("type"))
	if !ok {
		writeJSONError(w, http.StatusNotFound, "Unknown connector type.")
		return
	}
	d.mu.Lock()
	status, err := d.source.ConnectorPackage(ct.Type)
	if err != nil {
		d.mu.Unlock()
		writeOpsError(w, err)
		return
	}
	state := d.jobs[ct.Type]
	code := http.StatusOK
	if status.State != "builtin" && status.State != "local" && status.State != "active" {
		if r.Method == http.MethodPost && (state == "" || state == "failed") {
			state = "pending"
			d.jobs[ct.Type] = state
			go d.run(ct.Type)
		}
		if state != "" {
			status.State = state
			if state != "failed" {
				code = http.StatusAccepted
			}
		}
	}
	d.mu.Unlock()
	writeJSON(w, code, status)
}

func (d *packageDownloads) busy() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, state := range d.jobs {
		if state != "failed" {
			return true
		}
	}
	return false
}

func (d *packageDownloads) run(kind string) {
	select {
	case <-d.ctx.Done():
		return
	case d.slots <- struct{}{}:
		defer func() { <-d.slots }()
	}
	d.mu.Lock()
	d.jobs[kind] = "downloading"
	d.mu.Unlock()

	err := d.source.PrefetchConnector(d.ctx, kind)
	d.mu.Lock()
	defer d.mu.Unlock()
	if err != nil {
		// Do not echo mirror URLs or filesystem details into the form.
		d.jobs[kind] = "failed"
	} else {
		delete(d.jobs, kind)
	}
}
