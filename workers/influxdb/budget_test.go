package influxdb

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

// dense builds prefix + item + "," + item ... + suffix of about size bytes.
func dense(prefix, item, suffix string, size int) []byte {
	var b strings.Builder
	b.Grow(size + len(item) + len(suffix))
	b.WriteString(prefix)
	for first := true; b.Len() < size; first = false {
		if !first {
			b.WriteByte(',')
		}
		b.WriteString(item)
	}
	b.WriteString(suffix)
	return []byte(b.String())
}

func TestDecodeBudget(t *testing.T) {
	var v any
	if e := decode(dense(`[`, `{"a":0}`, `]`, 5<<20), &v); e != jsonbudget.ErrTooLarge {
		t.Fatal(e)
	}
	if e := decode([]byte(`[`), &v); e != invalid {
		t.Fatal(e)
	}
	if e := decode(dense(`[`, `{"a":0}`, `]`, 1<<20), &v); e != nil {
		t.Fatal(e)
	}
}

// Answers that would decode into more values than the budget allows are
// refused with the budget's message: a version 1 chunk, a version 3 row and
// the version 3 list of databases.
func TestAnswerBudget(t *testing.T) {
	deep := strings.Repeat("[", 600) + strings.Repeat("]", 600)
	for _, tc := range []struct {
		version, tool string
		answer        []byte
		want          error
	}{
		{"1", describeMeasurement, dense(`{"results":[{"statement_id":0,"series":[{"name":"cpu","columns":["fieldKey"],"values":[`, `[{"a":0}]`, `]}]}]}`, 8<<20), jsonbudget.ErrTooLarge},
		{"3", describeMeasurement, dense(`{"fieldKey":[`, `{"a":0}`, `]}`, 8<<20), jsonbudget.ErrTooLarge},
		{"3", listDB, []byte(deep), jsonbudget.ErrTooDeep},
	} {
		t.Run(tc.version+" "+tc.tool, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Write(tc.answer)
			}))
			defer srv.Close()
			c := fixture(tc.version, srv.URL)
			p := gpp.ExecuteParams{Tool: tc.tool, Connection: c, Arguments: raw(obj{"database": "test", "measurement": "cpu"})}
			if tc.tool == listDB {
				p.Arguments = raw(obj{})
			}
			if _, e := workertest.Track(Drivers())[c.Type].Execute(t.Context(), worker.Session{Do: srv.Client().Do}, p); e != tc.want {
				t.Fatal(e)
			}
		})
	}
}
