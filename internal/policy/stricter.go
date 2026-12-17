// Package policy implements GateRook's PolicyEngine 7-step truth table,
// StricterMerge ("only stricter wins"), LimitsOf, and tool-pair mode derivation.
package policy

import (
	"encoding/json"
	"math/big"
	"strconv"
	"strings"

	"github.com/gaterook/grai/internal/canonical"
)

const (
	// NothingSentinel is placed in an intersected list when two non-empty lists
	// have no common elements, preventing an empty list from reading as "all".
	NothingSentinel = "\u0000none"

	// WithinDefaultSentinel marks a list narrowed from an empty "connector-default"
	// list so the connector still intersects it with its own built-in default set.
	WithinDefaultSentinel = "\u0000within-default"
)

// EmptyMeaning specifies what an empty array means for an "intersect" policy key (x-empty).
type EmptyMeaning string

const (
	// EmptyAll ("all", default): an empty list restricts nothing.
	EmptyAll EmptyMeaning = "all"
	// EmptyNone ("none"): an empty list allows nothing.
	EmptyNone EmptyMeaning = "none"
	// EmptyConnectorDefault ("connector-default"): an empty list allows the connector's default set.
	EmptyConnectorDefault EmptyMeaning = "connector-default"
)

// ParseEmptyMeaning interprets an x-empty schema attribute, defaulting to EmptyAll.
func ParseEmptyMeaning(s string) EmptyMeaning {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "none":
		return EmptyNone
	case "connector-default":
		return EmptyConnectorDefault
	default:
		return EmptyAll
	}
}

// Merge narrows current with candidate according to x-stricter op and x-empty.
// Supported ops: "min", "max", "min-positive", "and", "or", "union", "intersect".
// An empty/unknown op cannot be narrowed and returns current unchanged.
func Merge(op string, empty EmptyMeaning, current, candidate any) any {
	if candidate == nil {
		return current
	}
	if empty == "" {
		empty = EmptyAll
	}
	if op == "intersect" && empty != EmptyAll && current == nil {
		if candArr, ok := toAnySlice(candidate); ok {
			return intersectLists(empty, []any{}, candArr)
		}
	}
	if current == nil {
		switch op {
		case "min", "max", "intersect", "union", "or":
			return deepCopyValue(candidate)
		case "min-positive":
			if r, ok := toRat(candidate); ok && r.Sign() >= 0 {
				return deepCopyValue(candidate)
			}
			return nil
		default:
			return nil
		}
	}

	switch op {
	case "min":
		ca, okA := toRat(current)
		cb, okB := toRat(candidate)
		if okA && okB && cb.Cmp(ca) < 0 {
			return deepCopyValue(candidate)
		}
		return current

	case "max":
		ca, okA := toRat(current)
		cb, okB := toRat(candidate)
		if okA && okB && cb.Cmp(ca) > 0 {
			return deepCopyValue(candidate)
		}
		return current

	case "min-positive":
		ca, okA := toRat(current)
		cb, okB := toRat(candidate)
		if !okA || !okB || cb.Sign() <= 0 {
			return current
		}
		if ca.Sign() == 0 || cb.Cmp(ca) < 0 {
			return deepCopyValue(candidate)
		}
		return current

	case "and":
		ba, okA := current.(bool)
		bb, okB := candidate.(bool)
		if okA && okB {
			return ba && bb
		}
		return current

	case "or":
		ba, okA := current.(bool)
		bb, okB := candidate.(bool)
		if okA && okB {
			return ba || bb
		}
		return current

	case "intersect":
		curArr, okA := toAnySlice(current)
		candArr, okB := toAnySlice(candidate)
		if okA && okB {
			return intersectLists(empty, curArr, candArr)
		}
		return current

	case "union":
		curArr, okA := toAnySlice(current)
		candArr, okB := toAnySlice(candidate)
		if okA && okB {
			return unionLists(curArr, candArr)
		}
		return current

	default:
		return current
	}
}

// AtLeastAsStrict reports whether candidate is at least as strict as current under op.
func AtLeastAsStrict(op string, empty EmptyMeaning, current, candidate any) bool {
	merged := Merge(op, empty, current, candidate)
	if merged == nil || candidate == nil {
		return false
	}
	ma, errA := canonical.MarshalString(merged)
	mb, errB := canonical.MarshalString(candidate)
	return errA == nil && errB == nil && ma == mb
}

func intersectLists(empty EmptyMeaning, current, candidate []any) []any {
	bounded := empty == EmptyConnectorDefault
	curNames := listNames(current, bounded)
	candNames := listNames(candidate, bounded)

	if empty == EmptyNone && (len(curNames) == 0 || len(candNames) == 0) {
		return []any{}
	}
	if empty == EmptyAll {
		if len(curNames) == 0 {
			return deepCopySlice(candidate)
		}
		if len(candNames) == 0 {
			return deepCopySlice(current)
		}
	}

	within := bounded && (len(curNames) == 0 || len(candNames) == 0 ||
		hasWithinDefault(current) || hasWithinDefault(candidate))

	var kept []any
	switch {
	case len(curNames) == 0:
		kept = candNames
	case len(candNames) == 0:
		kept = curNames
	default:
		allowed := make(map[string]struct{}, len(candNames))
		for _, v := range candNames {
			allowed[canonKey(v)] = struct{}{}
		}
		for _, v := range curNames {
			if _, ok := allowed[canonKey(v)]; ok {
				kept = append(kept, v)
			}
		}
		if len(kept) == 0 {
			return []any{NothingSentinel}
		}
	}

	out := make([]any, 0, len(kept)+1)
	for _, v := range kept {
		out = append(out, deepCopyValue(v))
	}
	if within && len(kept) > 0 {
		out = append(out, WithinDefaultSentinel)
	}
	return out
}

func unionLists(current, candidate []any) []any {
	seen := make(map[string]struct{}, len(current)+len(candidate))
	out := make([]any, 0, len(current)+len(candidate))
	for _, item := range current {
		k := canonKey(item)
		if _, ok := seen[k]; !ok {
			seen[k] = struct{}{}
			out = append(out, deepCopyValue(item))
		}
	}
	for _, item := range candidate {
		k := canonKey(item)
		if _, ok := seen[k]; !ok {
			seen[k] = struct{}{}
			out = append(out, deepCopyValue(item))
		}
	}
	return out
}

func listNames(list []any, bounded bool) []any {
	seen := make(map[string]struct{}, len(list))
	var out []any
	for _, v := range list {
		if bounded {
			if s, ok := v.(string); ok && s == WithinDefaultSentinel {
				continue
			}
		}
		k := canonKey(v)
		if _, dup := seen[k]; !dup {
			seen[k] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}

func hasWithinDefault(list []any) bool {
	for _, v := range list {
		if s, ok := v.(string); ok && s == WithinDefaultSentinel {
			return true
		}
	}
	return false
}

func canonKey(v any) string {
	s, err := canonical.MarshalString(v)
	if err != nil {
		return ""
	}
	return s
}

func toAnySlice(v any) ([]any, bool) {
	switch s := v.(type) {
	case []any:
		return s, true
	case []string:
		out := make([]any, len(s))
		for i, x := range s {
			out[i] = x
		}
		return out, true
	default:
		return nil, false
	}
}

func toRat(v any) (*big.Rat, bool) {
	switch n := v.(type) {
	case int:
		return big.NewRat(int64(n), 1), true
	case int64:
		return big.NewRat(n, 1), true
	case int32:
		return big.NewRat(int64(n), 1), true
	case float64:
		r := new(big.Rat)
		if _, ok := r.SetString(strconv.FormatFloat(n, 'g', -1, 64)); ok {
			return r, true
		}
		return nil, false
	case json.Number:
		r := new(big.Rat)
		if _, ok := r.SetString(string(n)); ok {
			return r, true
		}
		return nil, false
	default:
		return nil, false
	}
}

func deepCopyValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = deepCopyValue(val)
		}
		return out
	case []any:
		return deepCopySlice(x)
	case []string:
		out := make([]any, len(x))
		for i, s := range x {
			out[i] = s
		}
		return out
	default:
		return v
	}
}

func deepCopySlice(s []any) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = deepCopyValue(v)
	}
	return out
}
