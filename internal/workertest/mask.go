package workertest

import (
	"context"
	"encoding/json"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/mask"
)

// Mask answers a connector's mask/preview as the daemon does for a connection of env
// whose policy also names fields to hide.
func Mask(env gpp.Env, fields ...string) func(context.Context, json.RawMessage) (json.RawMessage, error) {
	policy := mask.DefaultPolicy(env)
	policy.Fields = fields
	return func(_ context.Context, tree json.RawMessage) (json.RawMessage, error) {
		masked, _, err := mask.Standard().TreeJSON(tree, nil, policy)
		return masked, err
	}
}
