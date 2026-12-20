// Package jsonbudget bounds the memory a worker spends decoding a backend's
// JSON answer into generic Go values. A backend chooses the shape of what it
// sends, and small values such as {} or 0 decode to 17 to 47 bytes of live
// heap per byte of input: a body within the worker's byte cap could still need
// gigabytes. Check prices a document in one pass before any value is built.
//
// The budget bounds the decoded tree, not what a caller builds from it: a loop
// that turns every element of an admitted array into a map must stop at its own
// cap, or skip elements that are not objects, before it allocates.
package jsonbudget

import (
	"errors"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/worker"
)

const (
	// MaxCost is the modeled heap, in bytes, of one decoded document. It admits
	// each worker's byte cap filled with the densest answers measured from real
	// services (32 MiB of GCP log entries model to about 239 MiB, Kubernetes pods
	// model to about 9 times their size). The densest crafted shape, arrays of
	// single-member object chains, models to about 80 times its size, so any
	// document of up to about 3.1 MiB passes whatever its shape. A crafted answer
	// stops near 256 MiB of live heap instead of 1.5 GiB.
	MaxCost = 256 << 20
	// MaxDepth bounds nesting. Real answers nest a few dozen levels at most.
	MaxDepth = 512
)

// Modeled heap of each decoded value, calibrated on Go 1.27 with numbers as
// json.Number: an object costs objectCost, plus memberCost for the first group
// of its map once it has members; an array arrayCost; a string, number or
// literal, keys included, valueCost plus its raw length. A string holding
// invalid UTF-8 is charged three times its raw length, because the decoder
// replaces each invalid byte with U+FFFD, which takes three bytes.
const (
	objectCost = 64
	memberCost = 288
	arrayCost  = 48
	valueCost  = 48
)

// The refusals name no data, so callers may return them as they are.
const (
	ErrTooLarge = worker.PublicError("The answer holds too many values to read at once. Narrow the query or ask for fewer fields.")
	ErrTooDeep  = worker.PublicError("The answer nests too deeply to read.")
)

// Check refuses a document whose decoded form would exceed MaxCost or nest
// deeper than MaxDepth. It allocates nothing and leaves syntax to the decoder:
// a body that is not JSON is priced word by word and is refused only when it
// is very large.
func Check(data []byte) error {
	_, err := cost(data, MaxCost)
	return err
}

// Budget prices documents that a caller decodes one at a time and keeps
// together, such as the rows of one answer, against one MaxCost. Each document
// alone is within MaxCost only if it fits what the budget has left. The zero
// value is ready to use.
type Budget struct{ spent int64 }

// Spend prices data like Check and charges it to the budget. It refuses data,
// and charges nothing, when the documents kept together would exceed MaxCost
// or data nests deeper than MaxDepth.
func (b *Budget) Spend(data []byte) error {
	n, err := cost(data, MaxCost-b.spent)
	if err != nil {
		return err
	}
	b.spent += n
	return nil
}

// Refused reports whether err is Check refusing a document.
func Refused(err error) bool {
	return errors.Is(err, ErrTooLarge) || errors.Is(err, ErrTooDeep)
}

func cost(data []byte, limit int64) (int64, error) {
	var total int64
	depth := 0
	for i := 0; i < len(data); i++ {
		switch c := data[i]; c {
		case ' ', '\t', '\r', '\n', ',', ':':
			continue
		case '}', ']':
			depth = max(depth-1, 0)
			continue
		case '{', '[':
			if depth++; depth > MaxDepth {
				return total, ErrTooDeep
			}
			if c == '[' {
				total += arrayCost
				break
			}
			total += objectCost
			j := i + 1
			for j < len(data) && space(data[j]) {
				j++
			}
			if j < len(data) && data[j] == '"' {
				total += memberCost
			}
		case '"':
			start, wide := i, false
			for i++; i < len(data) && data[i] != '"'; i++ {
				switch {
				case data[i] == '\\':
					i++
				case data[i] >= utf8.RuneSelf:
					wide = true
				}
			}
			end := min(i, len(data))
			n := int64(end - start + 1)
			if wide && !utf8.Valid(data[start+1:end]) {
				n *= 3
			}
			total += valueCost + n
		default:
			start := i
			for i+1 < len(data) && !space(data[i+1]) && !structural(data[i+1]) {
				i++
			}
			total += valueCost + int64(i-start+1)
		}
		if total > limit {
			return total, ErrTooLarge
		}
	}
	return total, nil
}

func space(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

func structural(c byte) bool {
	switch c {
	case '{', '}', '[', ']', ',', ':', '"':
		return true
	}
	return false
}
