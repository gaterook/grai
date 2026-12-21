package ops

import (
	"context"
	"encoding/json"
	"io"
	"strings"

	"github.com/gaterook/grai/internal/extmcp"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/mask"
	"github.com/gaterook/grai/internal/store"
)

// A server can echo a credential in a description or schema. Check decoded
// values and keys without editing the reviewed declaration or changing its hash.
func safeToolReview(snap extmcp.ReviewedToolSnapshot) (string, bool) {
	raw, err := extmcp.MarshalReviewedSnapshot(snap)
	if err != nil {
		return "", false
	}
	fp := mask.ProcessFingerprints()
	if fp.IsEmpty() {
		return raw, true
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	for {
		token, err := dec.Token()
		if err == io.EOF {
			return raw, true
		}
		if err != nil {
			return "", false
		}
		value, _ := token.(string)
		if n, ok := token.(json.Number); ok {
			value = n.String()
		}
		if fp.Mask(value, "", nil) != value {
			return "", false
		}
	}
}

// A normal probe already fetches the upstream tool list. Use that response to
// fill old reviews without contacting servers during catalog discovery.
func (e *Engine) testSavedMCP(ctx context.Context, cl *extmcp.Client, id string, version int64) gpp.TestResult {
	conn, err := e.store.GetConnection(ctx, id)
	if err != nil || conn.ConfigVersion != version || !store.VerifyConnection(e.vault, conn) {
		return gpp.TestResult{Error: &gpp.TestError{Code: "INTEGRITY", Message: "The saved connection changed. Review it in GRAI before testing it again."}}
	}
	pairs, err := e.store.LegacyToolPairs(ctx, id)
	if err != nil || len(pairs) == 0 || !conn.Enabled {
		return cl.TestConnection(ctx)
	}

	result, live := cl.TestConnectionWithSnapshots(ctx)
	if !result.OK {
		return result
	}
	byName := make(map[string]extmcp.ReviewedToolSnapshot, len(live))
	for _, snap := range live {
		byName[snap.ToolName] = snap
	}
	changed := false
	for _, pair := range pairs {
		snap, ok := byName[pair.ToolName]
		if !ok || snap.Definition == nil || !store.VerifyToolPair(e.vault, pair) {
			continue
		}
		old, ok := reviewedTool(pair)
		if !ok || old.Definition != nil || !extmcp.VerifyToolSnapshot(snap, pair).Allowed {
			continue
		}
		old.Definition = snap.Definition
		reviewed, ok := safeToolReview(*old)
		if !ok {
			continue
		}
		if updated, err := e.store.BackfillReviewedDefinition(ctx, pair, conn, reviewed); writeFailure(err) == nil && updated {
			changed = true
		}
	}
	if changed {
		e.emitToolsChanged()
	}
	return result
}
