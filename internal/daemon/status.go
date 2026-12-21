package daemon

import (
	"time"

	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/web"
)

// PageStatus describes the running daemon's browser checks. Do not start
// the page just to inspect it or put a sign-in link in a diagnostic.
type PageStatus struct {
	PeerCheck          web.PeerCheckState `json:"peerCheck"`
	LastTerminalSignIn time.Time          `json:"lastTerminalSignIn,omitzero"`
	BrowserOpener      string             `json:"browserOpener,omitempty"`
	LinkInArgv         bool               `json:"linkInArgv"`
	OpenerProblem      string             `json:"openerProblem,omitempty"`
}

func (d *Daemon) pageStatus() PageStatus {
	o := platform.OpenerKind()
	s := PageStatus{BrowserOpener: o.Kind, LinkInArgv: o.LinkInArgv}
	if o.Err != nil {
		s.OpenerProblem = o.Err.Error()
	}
	if d.webSrv != nil {
		s.PeerCheck = d.webSrv.PeerCheckState()
		s.LastTerminalSignIn = d.webSrv.LastTerminalSignIn()
	}
	return s
}

type Status struct {
	ops.StatusReport
	Instance string `json:"instance,omitempty"`
	PageStatus
}

type Doctor struct {
	ops.DoctorReport
	PageStatus
}
