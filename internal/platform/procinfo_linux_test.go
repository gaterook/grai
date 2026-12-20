//go:build linux

package platform

import (
	"slices"
	"testing"
)

func TestParseProcStatState(t *testing.T) {
	for _, tc := range []struct {
		raw   string
		state byte
		ok    bool
	}{
		{"123 (grai) S 1 123 123 0 -1", 'S', true},
		{"123 (grai) Z 1 123 123 0 -1", 'Z', true},
		{"123 (a) R (b) Z 1 2 3", 'Z', true},
		{"123 (x) Z) S 1 2 3", 'S', true},
		{"123 (two words) R 1", 'R', true},
		{"123 (grai)", 0, false},
		{"123 (grai)Z", 0, false},
		{"garbage", 0, false},
	} {
		state, ok := parseProcStatState([]byte(tc.raw))
		if state != tc.state || ok != tc.ok {
			t.Errorf("parseProcStatState(%q) = %q %v, want %q %v", tc.raw, state, ok, tc.state, tc.ok)
		}
	}
}

func TestSplitCmdline(t *testing.T) {
	for raw, want := range map[string][]string{
		"grai\x00daemon\x00":     {"grai", "daemon"},
		"grai\x00\x00x y\x00":    {"grai", "", "x y"},
		"setproctitle style":     {"setproctitle style"},
		"":                       nil,
		"\x00":                   nil,
		"grai\x00daemon\x00\x00": {"grai", "daemon", ""},
	} {
		if got := splitCmdline([]byte(raw)); !slices.Equal(got, want) {
			t.Errorf("splitCmdline(%q) = %q, want %q", raw, got, want)
		}
	}
}
