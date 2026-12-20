//go:build darwin

package platform

import (
	"encoding/binary"
	"slices"
	"testing"
)

func procArgs2(argc uint32, body string) []byte {
	raw := binary.NativeEndian.AppendUint32(nil, argc)
	return append(raw, body...)
}

// Only argc arguments are read: the environment after them never comes back.
func TestParseProcArgs2(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  []byte
		exe  string
		args []string
		ok   bool
	}{
		{"padded", procArgs2(3, "/usr/local/bin/grai\x00\x00\x00\x00grai\x00daemon\x00\x00HOME=/Users/me\x00TOKEN=secret\x00"),
			"/usr/local/bin/grai", []string{"grai", "daemon", ""}, true},
		{"no padding", procArgs2(2, "/bin/grai\x00grai\x00mcp\x00SECRET=x\x00"), "/bin/grai", []string{"grai", "mcp"}, true},
		{"argc beyond the data", procArgs2(5, "/bin/grai\x00grai\x00mcp\x00"), "", nil, false},
		{"zero argc", procArgs2(0, "/bin/grai\x00grai\x00"), "", nil, false},
		{"huge argc", procArgs2(1<<31, "/bin/grai\x00grai\x00"), "", nil, false},
		{"no executable", procArgs2(1, "\x00grai\x00"), "", nil, false},
		{"unterminated", procArgs2(1, "/bin/grai"), "", nil, false},
		{"short", []byte{1, 0}, "", nil, false},
	} {
		exe, args, ok := parseProcArgs2(tc.raw)
		if ok != tc.ok || exe != tc.exe || !slices.Equal(args, tc.args) {
			t.Errorf("%s: got %q %q %v, want %q %q %v", tc.name, exe, args, ok, tc.exe, tc.args, tc.ok)
		}
	}
}
