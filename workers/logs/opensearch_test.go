package logs

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
)

func TestOpenSearch(t *testing.T) {
	verifySearch(t, "opensearch", "/_plugins/_ppl", "source = products | fields price | head 5")
}

func TestOpenSearchSigV4(t *testing.T) {
	d := workertest.Track(Drivers())["opensearch"]
	x := fixture("opensearch", "https://example.eu-west-1.aoss.amazonaws.com", "field_values", "{"+window+`,"field":"product"}`)
	m := object(decode(x.Connection.Config))
	m["indices"] = []string{"logs-*", "archive"}
	m["timestampField"] = "time"
	m["scopeQuery"] = "hidden:false"
	m["auth"] = obj{"mode": "awsSigV4", "awsService": "aoss", "awsRegion": "eu-west-1", "awsCredentials": obj{"accessKeyId": "AKIA1234567890123456"}}
	x.Connection.Config = raw(m)
	count := 0
	s := worker.Session{Mask: (&handles{}).session(nil).Mask, Taint: func(string) error { return nil }, Secret: func(ctx context.Context, p string) (string, error) {
		if p != "/auth/awsCredentials/secretAccessKey" {
			t.Fatal(p)
		}
		return "example", nil
	}, Do: func(r *http.Request) (*http.Response, error) {
		count++
		if !strings.Contains(r.Header.Get("Authorization"), "/eu-west-1/aoss/aws4_request") || r.Header.Get("X-Amz-Content-Sha256") == "" {
			t.Fatal("signature")
		}
		var response string
		switch r.URL.Path {
		case "/logs-*,archive/_field_caps":
			response = `{"fields":{"time":{"date":{"aggregatable":true}},"product":{"keyword":{"aggregatable":true}}}}`
		case "/logs-*,archive/_search":
			body, _ := io.ReadAll(r.Body)
			for _, key := range []string{"hidden:false", `"time"`, `"message"`} {
				if !strings.Contains(string(body), key) {
					t.Error("missing filter", key)
				}
			}
			response = `{"aggregations":{"values":{"buckets":[{"key":"books","doc_count":1}]}}}`
		default:
			t.Fatal(r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(response))}, nil
	}}
	out := d.Suggest(t.Context(), s, gpp.SuggestParams{Connection: x.Connection})
	if out.Fields["/auth/awsRegion"].Value != "eu-west-1" || out.Fields["/auth/awsService"].Value != "aoss" || out.Fields["/auth/mode"].Value != "awsSigV4" || count != 0 {
		t.Fatal(out)
	}
	if _, e := d.Execute(t.Context(), s, x); e != nil || count != 2 {
		t.Fatal(e, count)
	}
	for _, key := range []string{"indices", "timestampField", "messageField", "labelFields"} {
		copy := object(decode(x.Connection.Config))
		copy[key] = "a/b"
		if key == "indices" || key == "labelFields" {
			copy[key] = []string{"bad/path"}
		}
		cfg := x.Connection
		cfg.Config = raw(copy)
		if _, e := searchConfig("opensearch", cfg); e == nil {
			t.Error(key)
		}
	}
}
