package amazon

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/awsauth"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

// denseJSON is a JSON object of about n bytes, starting with head, whose
// decoded form exceeds the decode budget: each {"a":0} models to 56 times its
// size.
func denseJSON(head string, n int) string {
	return head + `"x":[` + strings.Repeat(`{"a":0},`, n/8) + `{"a":0}]}`
}

func TestDecodeBudget(t *testing.T) {
	var v any
	if e := decode([]byte(denseJSON("{", 5<<20)), &v); !errors.Is(e, jsonbudget.ErrTooLarge) || v != nil {
		t.Fatal("dense document:", e)
	}
	deep := strings.Repeat("[", jsonbudget.MaxDepth+1) + strings.Repeat("]", jsonbudget.MaxDepth+1)
	if e := decode([]byte(deep), &v); !errors.Is(e, jsonbudget.ErrTooDeep) {
		t.Fatal("deep document:", e)
	}
	if e := decode([]byte(`{"a":`), &v); e != invalid {
		t.Fatal("invalid document:", e)
	}
	if e := decode([]byte(denseJSON("{", 1<<20)), &v); e != nil || len(array(object(v)["x"])) != 1<<17+1 {
		t.Fatal("small document:", e)
	}
	// A refused answer to a change leaves its outcome unknown, as a server
	// error does.
	m, e := service("ecs")
	if e != nil {
		t.Fatal(e)
	}
	dense := []byte(denseJSON("{", 5<<20))
	if _, e := m.response(m.Operations["DescribeServices"], &answer{data: dense, headers: http.Header{}}); !errors.Is(e, jsonbudget.ErrTooLarge) {
		t.Fatal("dense read answer:", e)
	}
	if _, e := m.response(m.Operations["UpdateService"], &answer{data: dense, headers: http.Header{}, change: true}); e != awsauth.Unknown {
		t.Fatal("dense change answer:", e)
	}
}

// A dense answer to a read is refused, to a change leaves the outcome unknown,
// and a Lambda payload too large to mask is withheld, never shown as raw text.
func TestDenseAnswers(t *testing.T) {
	f := fixtureFor(t)
	dense := denseJSON(`{"token":"do-not-show",`, 5<<20)
	changes, invokes := 0, 0
	f.s.Do = func(q *http.Request) (*http.Response, error) {
		target := q.Header.Get("X-Amz-Target")
		switch {
		case strings.HasSuffix(target, ".DescribeServices"):
			return reply(dense), nil
		case strings.HasSuffix(target, ".UpdateService"):
			changes++
			return reply(dense), nil
		case strings.HasSuffix(q.URL.Path, "/configuration"):
			return reply(`{"FunctionArn":"arn:aws:lambda:eu-west-1:123456789012:function:demo:7","State":"Active","LastUpdateStatus":"Successful","Version":"7","CodeSha256":"qwerty=="}`), nil
		case strings.HasSuffix(q.URL.Path, "/invocations"):
			invokes++
			return reply(dense), nil
		}
		t.Fatal("unexpected request", q.URL, target)
		return nil, nil
	}
	read := f.check("api_read", obj{"service": "ecs", "operation": "describe-services", "parameters": obj{"cluster": "test", "services": []string{"demo"}}}, obj{}, gpp.ClassificationRead)
	if _, e := f.d.Execute(t.Context(), f.s, read); !errors.Is(e, jsonbudget.ErrTooLarge) {
		t.Fatal("dense read answer:", e)
	}
	change := f.approve(f.check("api_change", obj{"service": "ecs", "operation": "UpdateService", "parameters": obj{"service": "demo", "desiredCount": 2}}, obj{}, gpp.ClassificationMutation))
	if _, e := f.d.Execute(t.Context(), f.s, change); e != awsauth.Unknown || changes != 1 {
		t.Fatal("dense change answer:", e, changes)
	}
	out := f.run(f.approve(f.check("lambda_invoke", obj{"function": "demo:live", "payload": obj{"a": 1}}, obj{}, gpp.ClassificationMutation)))
	if out["payloadType"] != "json" || out["payload"] != nil || out["truncated"] != true || out["payloadNote"] == nil || invokes != 1 {
		t.Fatal(out, invokes)
	}
	// The exchange marks the answer to a change, whatever its caller maps.
	r, e := open(t.Context(), f.s, f.c)
	if e != nil {
		t.Fatal(e)
	}
	m, e := service("ecs")
	if e != nil {
		t.Fatal(e)
	}
	for _, change := range []bool{false, true} {
		if a, e := r.exchange(m, m.Operations["DescribeServices"], obj{"cluster": "test"}, "", change, "ecs"); e != nil || a.change != change {
			t.Fatal("exchange:", e, change)
		}
	}
}
