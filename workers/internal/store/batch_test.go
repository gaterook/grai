package store

import (
	"strings"
	"testing"
)

func TestBatchError(t *testing.T) {
	if msg := BatchError("bad\nid\x00", "", "error"); msg != "bad id" {
		t.Fatalf("message %q", msg)
	}
	prefix := strings.Repeat("é", 295)
	if msg := BatchError(prefix+"private-key", "private-key", "error"); msg != prefix+"[red…" {
		t.Fatalf("truncated message %q", msg)
	}
	if msg := BatchError("", "", "failed"); msg != "failed" {
		t.Fatalf("fallback %q", msg)
	}
}
