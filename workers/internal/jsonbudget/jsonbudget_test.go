package jsonbudget

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestCost(t *testing.T) {
	for _, tc := range []struct {
		doc  string
		want int64
	}{
		{`0`, valueCost + 1},
		{`"ab"`, valueCost + 4},
		{`"a\"b"`, valueCost + 6},
		{`[]`, arrayCost},
		{`{}`, objectCost},
		{`{ }`, objectCost},
		{"{ \n\"a\":true}", objectCost + memberCost + valueCost + 3 + valueCost + 4},
		{`[null,-1.5e3]`, arrayCost + valueCost + 4 + valueCost + 6},
		{`{"a":[{}]}`, objectCost + memberCost + valueCost + 3 + arrayCost + objectCost},
		// Valid UTF-8 costs its raw length; invalid bytes become three-byte U+FFFD.
		{"\"é\"", valueCost + 4},
		{"\"\xff\xfe\"", valueCost + 3*4},
		// An unterminated string or escape at the end is priced, not a panic.
		{`"ab`, valueCost + 4},
		{`"a\`, valueCost + 4},
	} {
		got, err := cost([]byte(tc.doc), MaxCost)
		if err != nil || got != tc.want {
			t.Errorf("cost(%q) = %d, %v; want %d", tc.doc, got, err, tc.want)
		}
	}
}

// repeat builds prefix + item + "," + item ... + suffix of about size bytes.
func repeat(prefix, item, suffix string, size int) []byte {
	var b bytes.Buffer
	b.Grow(size + len(item) + len(suffix))
	b.WriteString(prefix)
	for first := true; b.Len() < size; first = false {
		if !first {
			b.WriteByte(',')
		}
		b.WriteString(item)
	}
	b.WriteString(suffix)
	return b.Bytes()
}

func TestCheckRefusesDenseAnswers(t *testing.T) {
	for name, doc := range map[string][]byte{
		"the audit's empty objects": repeat(`{"data":[`, `{}`, `]}`, 32<<20),
		"one-member objects":        repeat(`[`, `{"a":0}`, `]`, 5<<20),
		"zeros":                     repeat(`[`, `0`, `]`, 12<<20),
	} {
		if err := Check(doc); !errors.Is(err, ErrTooLarge) || !Refused(err) {
			t.Errorf("%s (%d MiB): %v", name, len(doc)>>20, err)
		}
	}
}

// chain is n nested single-member objects: the densest shape the model prices.
func chain(n int) string {
	return strings.Repeat(`{"":`, n) + "0" + strings.Repeat("}", n)
}

func TestCheckAdmitsRealAnswers(t *testing.T) {
	pod := `{"metadata":{"name":"checkout-7f9c6b5d4-x2v8q","generateName":"checkout-7f9c6b5d4-","namespace":"shop","uid":"0b6f3c1e-4c1a-4d0e-9a57-2f1c7d9e8b61","resourceVersion":"918273645","creationTimestamp":"2026-12-18T09:12:44Z","labels":{"app":"checkout","pod-template-hash":"7f9c6b5d4","tier":"web"},"annotations":{"kubectl.kubernetes.io/restartedAt":"2026-12-17T22:01:03Z"},"ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"checkout-7f9c6b5d4","uid":"7e2d1c0b-9a8f-4e6d-b5c4-a3b2c1d0e9f8","controller":true,"blockOwnerDeletion":true}],"managedFields":[{"manager":"kube-controller-manager","operation":"Update","apiVersion":"v1","time":"2026-12-18T09:12:44Z","fieldsType":"FieldsV1","fieldsV1":{"f:metadata":{"f:generateName":{},"f:labels":{".":{},"f:app":{},"f:pod-template-hash":{},"f:tier":{}},"f:ownerReferences":{".":{},"k:{\"uid\":\"7e2d1c0b\"}":{}}},"f:spec":{"f:containers":{"k:{\"name\":\"app\"}":{".":{},"f:image":{},"f:imagePullPolicy":{},"f:name":{},"f:ports":{".":{},"k:{\"containerPort\":8080,\"protocol\":\"TCP\"}":{".":{},"f:containerPort":{},"f:protocol":{}}},"f:resources":{".":{},"f:limits":{".":{},"f:memory":{}},"f:requests":{".":{},"f:cpu":{},"f:memory":{}}}}}}}}]},"spec":{"containers":[{"name":"app","image":"registry.example.com/shop/checkout:2026.12.3","ports":[{"containerPort":8080,"protocol":"TCP"}],"resources":{"limits":{"memory":"512Mi"},"requests":{"cpu":"250m","memory":"256Mi"}},"imagePullPolicy":"IfNotPresent"}],"restartPolicy":"Always","nodeName":"node-pool-a-3","serviceAccountName":"checkout"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True","lastTransitionTime":"2026-12-18T09:13:02Z"},{"type":"ContainersReady","status":"True","lastTransitionTime":"2026-12-18T09:13:02Z"}],"podIP":"10.12.4.17","startTime":"2026-12-18T09:12:44Z","containerStatuses":[{"name":"app","ready":true,"restartCount":0,"image":"registry.example.com/shop/checkout:2026.12.3","started":true,"state":{"running":{"startedAt":"2026-12-18T09:12:58Z"}}}]}}`
	hit := `{"_index":"logs-2026.12.18","_id":"Yk3n2ZMBq9xS1vT0aB7c","_score":null,"_source":{"@timestamp":"2026-12-18T10:00:00.123Z","level":"error","service":"checkout","message":"payment provider timed out after 30s","trace.id":"4bf92f3577b34da6a3ce929d0e0e4736","span.id":"00f067aa0ba902b7","http":{"method":"POST","status_code":504,"url":"/api/v1/orders/18234/pay"},"host":{"name":"node-pool-a-3"}},"sort":[1766052000123,"Yk3n2ZMBq9xS1vT0aB7c"]}`
	row := `["18234","2026-12-18 10:00:00.123","checkout","paid",182,"EUR",49.99,null,true]`
	for name, doc := range map[string][]byte{
		"8 MiB of pods":              repeat(`{"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":"918273645"},"items":[`, pod, `]}`, 8<<20),
		"32 MiB of OpenSearch hits":  repeat(`{"took":42,"timed_out":false,"hits":{"total":{"value":10000,"relation":"gte"},"hits":[`, hit, `]}}`, 32<<20),
		"32 MiB of warehouse rows":   repeat(`{"columns":[{"name":"id"}],"data":[`, row, `],"next":"20261218_100000_00042_abcde"}`, 32<<20),
		"3 MiB of the densest shape": repeat(`[`, chain(500), `]`, 3<<20),
	} {
		if got, err := cost(doc, MaxCost); err != nil {
			t.Errorf("%s: %v (modeled %d MiB)", name, err, got>>20)
		}
	}
	// The floor in MaxCost's comment: chains model to about 80 times their size.
	if err := Check(repeat(`[`, chain(500), `]`, 3300<<10)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("3.2 MiB of chains: %v", err)
	}
}

func TestDepth(t *testing.T) {
	nest := func(n int) []byte { return []byte(strings.Repeat("[", n) + strings.Repeat("]", n)) }
	if err := Check(nest(MaxDepth)); err != nil {
		t.Errorf("depth %d: %v", MaxDepth, err)
	}
	if err := Check(nest(MaxDepth + 1)); !errors.Is(err, ErrTooDeep) || !Refused(err) {
		t.Errorf("depth %d: %v", MaxDepth+1, err)
	}
	// Closing brackets cannot pay in advance for deeper nesting.
	if err := Check(append([]byte(strings.Repeat("]", 1000)), nest(MaxDepth+1)...)); !errors.Is(err, ErrTooDeep) {
		t.Errorf("leading closers: %v", err)
	}
}

func TestStringsCostTheirLength(t *testing.T) {
	doc := []byte(`{"s":` + fmt.Sprintf("%q", strings.Repeat(`{}"`, 8<<20)) + `}`)
	got, err := cost(doc, MaxCost)
	if err != nil || got > int64(len(doc))+objectCost+memberCost+2*valueCost {
		t.Errorf("a long string with braces and quotes inside: %d for %d bytes, %v", got, len(doc), err)
	}
	// Invalid UTF-8 decodes to three bytes per byte: a long run is priced so.
	bad := []byte("\"" + strings.Repeat("\xff", 1<<20) + "\"")
	if got, err := cost(bad, MaxCost); err != nil || got < 3<<20 {
		t.Errorf("1 MiB of invalid UTF-8: %d, %v", got, err)
	}
	if Refused(errors.New("invalid character")) {
		t.Error("a syntax error is not a refusal")
	}
}

func FuzzCheck(f *testing.F) {
	for _, s := range []string{`{"a":[1,2,{"b":"c"}]}`, `"\`, `[`, "\"\xff", `]]]{`, `{"":{"":0}}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		total, err := cost(data, MaxCost)
		if err == nil && total > MaxCost {
			t.Fatalf("admitted %d over the budget", total)
		}
	})
}

func TestBudgetSpendsAcrossDocuments(t *testing.T) {
	// Each row alone is far within MaxCost; together they are not.
	row := []byte(`[` + strings.Repeat(`{"a":0},`, 1<<14) + `{"a":0}]`)
	one, err := cost(row, MaxCost)
	if err != nil || one <= 0 || one > MaxCost/8 {
		t.Fatalf("row cost %d, %v", one, err)
	}
	var b Budget
	kept := 0
	for range 64 {
		if err := b.Spend(row); err != nil {
			if err != ErrTooLarge {
				t.Fatalf("refusal %v", err)
			}
			break
		}
		kept++
	}
	if want := int(MaxCost / one); kept != want {
		t.Fatalf("kept %d rows, want %d", kept, want)
	}
	// A refused document charges nothing: a smaller one that fits is still admitted.
	spent := b.spent
	if err := b.Spend([]byte(`{}`)); err != nil || b.spent != spent+objectCost {
		t.Fatalf("small document after a refusal: %v, spent %d -> %d", err, spent, b.spent)
	}
	// Depth is judged per document, whatever the budget holds.
	var fresh Budget
	if err := fresh.Spend([]byte(strings.Repeat("[", MaxDepth+1))); err != ErrTooDeep || fresh.spent != 0 {
		t.Fatalf("deep document: %v, spent %d", err, fresh.spent)
	}
}
