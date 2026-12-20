package cloudflare

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

// denseJSON is a JSON object of about n bytes, starting with head, whose
// decoded form exceeds the decode budget: each {"a":0} models to 56 times its
// size.
func denseJSON(head string, n int) []byte {
	return []byte(head + `"x":[` + strings.Repeat(`{"a":0},`, n/8) + `{"a":0}]}`)
}

func TestDecodeBudget(t *testing.T) {
	var v any
	if e := decode(denseJSON("{", 5<<20), &v); !errors.Is(e, jsonbudget.ErrTooLarge) || v != nil {
		t.Fatal("dense document:", e)
	}
	deep := strings.Repeat("[", jsonbudget.MaxDepth+1) + strings.Repeat("]", jsonbudget.MaxDepth+1)
	if e := decode([]byte(deep), &v); !errors.Is(e, jsonbudget.ErrTooDeep) {
		t.Fatal("deep document:", e)
	}
	if e := decode([]byte(`{"a":`), &v); e != malformed {
		t.Fatal("invalid document:", e)
	}
	if e := decode(denseJSON("{", 1<<20), &v); e != nil || len(array(object(v)["x"])) != 1<<17+1 {
		t.Fatal("small document:", e)
	}
	// A read returns the refusal as it is.
	f := setup(t, func(path string, r *http.Request) *http.Response {
		if r.Method != "GET" || path != kvRoot {
			t.Fatal(r.Method, path)
		}
		return reply(200, denseJSON(`{"success":true,`, 5<<20))
	})
	if _, e := f.d.Execute(t.Context(), f.s, f.params("kv", nil)); !errors.Is(e, jsonbudget.ErrTooLarge) {
		t.Fatal("dense answer:", e)
	}
	// A value too large to redact is not shown at all.
	value := denseJSON(`{"token":"private-value",`, 5<<20)
	if got := excerpt(value, 1000); got != "Value too large to show" {
		t.Fatal("dense KV value:", got)
	}
}

// Cloudflare accepted each change whose answer was refused, so the change may
// have been applied.
func TestUnconfirmedChanges(t *testing.T) {
	const values = kvRoot + "/" + ns + "/values/key"
	writes := 0
	f := setup(t, func(path string, r *http.Request) *http.Response {
		switch r.Method + " " + path {
		case "GET " + zonePath + "/dns_records":
			return success([]obj{})
		case "GET " + kvRoot + "/" + ns:
			return success(obj{"id": ns, "title": "store", "supports_url_encoding": true})
		case "GET " + kvRoot + "/" + ns + "/keys":
			return success([]obj{})
		case "GET " + values:
			return reply(404, obj{"success": false})
		case "POST " + zonePath + "/dns_records", "PUT " + values:
			writes++
			return reply(200, denseJSON(`{"success":true,`, 5<<20))
		}
		t.Fatal(r.Method, path)
		return nil
	})
	for op, args := range map[string]obj{
		"dns_change": {"zone": zone, "action": "create", "type": "A", "name": "www", "content": "192.0.2.5"},
		"kv_change":  {"namespace": ns, "key": "key", "action": "put", "value": "abc"},
	} {
		if _, e := f.d.Execute(t.Context(), f.s, f.approval(f.params(op, args))); e != unconfirmed {
			t.Fatal(op, e)
		}
	}
	if writes != 2 {
		t.Fatal("writes:", writes)
	}
}
