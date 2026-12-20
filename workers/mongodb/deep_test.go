package mongodb

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"go.mongodb.org/mongo-driver/v2/bson"
)

const deepChild = "GRAI_MONGO_DEEP_CHILD"

// The decoder recurses once per nesting level, and a stack overflow is fatal
// to the whole worker. These replies therefore run in a child process with an
// 8 MiB stack, where a regression ends the child instead of the test run.
func TestDeepReplies(t *testing.T) {
	if os.Getenv(deepChild) != "" {
		t.Skip("runs in the parent process")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestDeepRepliesChild$", "-test.count=1")
	cmd.Env = append(os.Environ(), deepChild+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte("deep replies refused")) {
		t.Fatalf("child process: %v\n%s", err, out)
	}
}

func TestDeepRepliesChild(t *testing.T) {
	if os.Getenv(deepChild) == "" {
		t.Skip("runs in the child process of TestDeepReplies")
	}
	debug.SetMaxStack(8 << 20)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	for _, depth := range []int{10000, 262144} {
		// Nesting hidden in an old binary value whose inner length is 0: the
		// decoder would read it as fields after the value.
		hidden := element(0x05, "b", oldBinary(0, element(0x03, "x", nested(depth, false))))
		for _, tt := range []struct {
			deep []byte
			want error
		}{
			{nested(depth, false), errNested}, {nested(depth, true), errNested}, {scopes(depth), errNested},
			{document(hidden), errMalformed},
		} {
			var before, after runtime.MemStats
			var doc bson.D
			runtime.ReadMemStats(&before)
			err := unmarshal(tt.deep, &doc)
			runtime.ReadMemStats(&after)
			if err != tt.want {
				t.Fatalf("%d levels: %v", depth, err)
			}
			if grown := int64(after.StackInuse) - int64(before.StackInuse); grown > 1<<20 {
				t.Fatalf("%d levels grew the stacks by %d bytes", depth, grown)
			}
		}
		// Through the driver: a test reads buildInfo, find reads documents.
		for _, tt := range []struct {
			raw  map[string][]byte
			want error
		}{
			{map[string][]byte{"buildinfo": document(element(0x03, "x", nested(depth, false)), okElement), "find": cursorReply(nested(depth, true))}, errNested},
			{map[string][]byte{"buildinfo": document(hidden, okElement), "find": cursorReply(document(hidden))}, errMalformed},
		} {
			s := &server{t: t, raw: tt.raw}
			if res := probe(ctx, s.session(), gpp.TestParams{Connection: config}); res.Error == nil || res.Error.Message != tt.want.Error() {
				t.Fatalf("%d levels: test %+v", depth, res)
			}
			find := gpp.ExecuteParams{Connection: config, Tool: "mongo_find", Arguments: json.RawMessage(`{"collection":"items"}`), Limits: limits}
			if _, err := execute(ctx, s.session(), find); err != tt.want {
				t.Fatalf("%d levels: find %v", depth, err)
			}
		}
	}
	fmt.Println("deep replies refused")
}
