package ops

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strconv"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/store"
)

// EndpointSettings is the browser view of GRAI's single local endpoint.
type EndpointSettings struct {
	Slug     string `json:"slug"`
	Name     string `json:"name"`
	Enabled  bool   `json:"enabled"`
	ReadOnly bool   `json:"readOnly"`
	Revision string `json:"revision"`
}

func endpointSettings(ep store.Endpoint) EndpointSettings {
	// Keep the row MAC in the daemon. The timestamp distinguishes successive
	// changes back to the same signed settings.
	revision := sha256.Sum256([]byte(ep.RowMAC + ":" + strconv.FormatInt(ep.UpdatedAt, 10)))
	return EndpointSettings{
		Slug: ep.Slug, Name: ep.Name, Enabled: ep.Enabled, ReadOnly: ep.ReadOnly,
		Revision: fmt.Sprintf("%x", revision),
	}
}

func (e *Engine) defaultEndpoint(ctx context.Context) (store.Endpoint, error) {
	ep, err := e.store.GetEndpointBySlug(ctx, store.DefaultEndpointSlug)
	if err != nil {
		return store.Endpoint{}, err
	}
	if !store.VerifyEndpoint(e.vault, ep) {
		return store.Endpoint{}, store.ErrRowChanged
	}
	return ep, nil
}

func (e *Engine) EndpointSettings(ctx context.Context) (EndpointSettings, error) {
	ep, err := e.defaultEndpoint(ctx)
	if err != nil {
		return EndpointSettings{}, err
	}
	return endpointSettings(ep), nil
}

// EndpointChange names exactly one switch on the signed-in page. Access and
// read-only are independent, including while the endpoint is paused.
type EndpointChange struct {
	Revision string `json:"revision"`
	Enabled  *bool  `json:"enabled"`
	ReadOnly *bool  `json:"readOnly"`
}

// ChangeEndpoint is for the person's local browser only. Do not expose this
// operation through MCP. It can restore access to all services and apps.
func (e *Engine) ChangeEndpoint(ctx context.Context, req EndpointChange) (EndpointSettings, error) {
	if req.Revision == "" || (req.Enabled == nil) == (req.ReadOnly == nil) {
		return EndpointSettings{}, ErrInvalidInput
	}
	ep, err := e.defaultEndpoint(ctx)
	if err != nil {
		return EndpointSettings{}, err
	}
	if req.Revision != endpointSettings(ep).Revision {
		return EndpointSettings{}, store.ErrConflict
	}
	what, current, next := "endpoint-access", &ep.Enabled, req.Enabled
	if req.ReadOnly != nil {
		what, current, next = "endpoint-read-only", &ep.ReadOnly, req.ReadOnly
	}
	if *current == *next {
		return endpointSettings(ep), nil
	}
	change := audit.SetupChangeRow{
		What: what, Subject: ep.Slug, EndpointSlug: ep.Slug, Env: ep.Env,
		ChangeFrom: strconv.FormatBool(*current), ChangeTo: strconv.FormatBool(*next),
		Reason: "changed via loopback console", ByActor: "loopback-user",
	}
	*current = *next
	err = e.store.UpdateEndpointWithAudit(ctx, &ep, &change)
	if writeFailure(err) != nil {
		return EndpointSettings{}, err
	}
	e.emitToolsChanged()
	return endpointSettings(ep), err
}
