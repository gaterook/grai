package azure

import (
	"context"
	"errors"
	"math/rand"
	"net/http"
	"runtime"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/workertest"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

// dense returns a JSON array of about size bytes whose small objects cost the
// decoder about 57 times their size.
func dense(size int) string {
	n := size / len(`{"a":0},`)
	return "[" + strings.Repeat(`{"a":0},`, n-1) + `{"a":0}]`
}

func TestDecodeBudget(t *testing.T) {
	big, small := dense(5<<20), dense(1<<20)
	if decode([]byte(big)) != nil {
		t.Fatal("decoded a document over the budget")
	}
	if _, e := (response{status: 200, body: []byte(`{"value":` + big + `}`)}).json(); !errors.Is(e, jsonbudget.ErrTooLarge) {
		t.Fatal(e)
	}
	if decode([]byte(small)) == nil {
		t.Fatal("refused a document within the budget")
	}
	if o, e := (response{status: 200, body: []byte(`{"value":` + small + `}`)}).json(); e != nil || len(list(o["value"])) != (1<<20)/8 {
		t.Fatal(e)
	}
}

// Only JSON is priced. Text that opens like JSON builds no values and is not
// JSON, however its brackets nest, unless it starts as JSON nested deeper than
// encoding/json reads. Valid JSON nested deeper than the budget allows is
// refused.
func TestDecodeText(t *testing.T) {
	deep := strings.Repeat("[", jsonDepth)
	for _, tc := range []struct {
		name, body string
		want       error
	}{
		{"lines of JSON", strings.Repeat(`{"a":0}`+"\n", (5<<20)/8), errNotJSON},
		{"deep second line", `{"a":0}` + "\n" + deep + strings.Repeat("]", jsonDepth), errNotJSON},
		{"brackets in a string", `["` + deep, errNotJSON},
		{"closer first", "]" + deep, errNotJSON},
		{"mismatched closer", "[}" + deep, errNotJSON},
		{"shallower start", deep[1:] + "x", errNotJSON},
		{"deep start", deep + "x", jsonbudget.ErrTooDeep},
		{"deep start in an object", `{"a":[{"b":"\"]}",` + `"c":` + deep + "x", jsonbudget.ErrTooDeep},
		{"valid and too deep", deep[:600] + strings.Repeat("]", 600), jsonbudget.ErrTooDeep},
	} {
		if _, e := decodeJSON([]byte(tc.body)); !errors.Is(e, tc.want) {
			t.Errorf("%s: %v", tc.name, e)
		}
	}
}

// An ARM read reports the refusal rather than the raw text, which would carry
// the secret in the first item. A change that was sent reports an unknown
// outcome.
func TestARMAnswerOverBudget(t *testing.T) {
	body := `{"value":[{"name":"c1","properties":{"sharedKey":"` + weak + `"}},` + dense(5 << 20)[1:] + `}`
	if _, e := runARM(t, "GET", root+"Microsoft.Network/connections", body); !errors.Is(e, jsonbudget.ErrTooLarge) {
		t.Fatal(e)
	}
	if _, e := runARM(t, "PUT", root+"Microsoft.Network/connections/c1", body); !errors.Is(e, errUnknown) {
		t.Fatal(e)
	}
}

// encoding/json calls nesting deeper than 10000 levels invalid. Such an
// answer is refused as too deep, like one past the budget's depth, rather
// than shown as text with the secret it holds. Leading space and a byte order
// mark do not hide it.
func TestARMAnswerTooDeep(t *testing.T) {
	nest := strings.Repeat("[", 10001) + strings.Repeat("]", 10001)
	path := root + "Microsoft.Web/sites/app/extensions/api/vfs/site/wwwroot/app.json"
	for _, body := range []string{
		`{"sharedKey":"` + weak + `","a":` + nest + `}`,
		"\ufeff \r\n\t" + `[{"sharedKey":"` + weak + `"},` + nest + `]`,
	} {
		if _, e := runARM(t, "GET", path, body); !errors.Is(e, jsonbudget.ErrTooDeep) {
			t.Fatal(e)
		}
		if _, e := runARM(t, "PUT", path, body); !errors.Is(e, errUnknown) {
			t.Fatal(e)
		}
	}
}

func TestCosmosAnswerOverBudget(t *testing.T) {
	d := workertest.Track(Drivers())["cosmosdb"]
	c := cosmosCfg(nil)
	big := dense(5 << 20)
	f := &cosmosFixture{t: t, do: func(r *http.Request, _ obj) *http.Response {
		if r.Method == "GET" {
			return answer(200, big)
		}
		return answer(201, big)
	}}
	w := f.session()
	ctx := context.Background()
	read := gpp.ExecuteParams{Connection: c, Tool: cItem, Arguments: raw(cosmosArgs(obj{"partitionKey": "T", "id": "one"})), Limits: limits}
	if _, e := d.Execute(ctx, w, read); !errors.Is(e, jsonbudget.ErrTooLarge) {
		t.Fatal(e)
	}
	args := raw(cosmosArgs(obj{"partitionKey": "T", "operation": "create", "item": obj{"id": "one", "tenant": "T"}}))
	write := gpp.ExecuteParams{Connection: c, Tool: cChange, Arguments: args, Approved: true, ApprovalID: "a", Limits: limits}
	write.ApprovedPayload = d.Preview(gpp.DescribeActionParams{Connection: c, Call: gpp.ToolCall{Tool: cChange, Arguments: args}}).Payload
	if _, e := d.Execute(ctx, w, write); !errors.Is(e, cosmosUnknown) || len(f.requests) != 2 {
		t.Fatal(e, len(f.requests))
	}
}

// clip cuts a string as converting it to runes would, invalid bytes
// included, and reads no further than the runes it keeps.
func TestClip(t *testing.T) {
	runes := func(s string, n int) string {
		if v := []rune(s); len(v) > n {
			return string(v[:n]) + "…"
		}
		return s
	}
	r := rand.New(rand.NewSource(1))
	pieces := []string{"a", " ", "é", "€", "𝄞", "\xff", "\x80", "\xe2\x82", "\xf0\x9d\x84", "\xed\xa0\x80", "\xc0\xaf"}
	for range 20000 {
		var b strings.Builder
		for range r.Intn(12) {
			b.WriteString(pieces[r.Intn(len(pieces))])
		}
		s, n := b.String(), r.Intn(10)
		if got, want := clip(s, n), runes(s, n); got != want {
			t.Fatalf("clip(%q, %d) = %q, want %q", s, n, got, want)
		}
	}
	big := strings.Repeat("€", 4<<20)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got := clip(big, 1024)
	runtime.ReadMemStats(&after)
	if got != strings.Repeat("€", 1024)+"…" || after.TotalAlloc-before.TotalAlloc > 64<<10 {
		t.Fatalf("allocated %d bytes", after.TotalAlloc-before.TotalAlloc)
	}
}
