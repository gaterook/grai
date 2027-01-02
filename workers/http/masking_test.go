package httpconn

import (
	"encoding/json"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
)

// A check of a response passes only for values that the answer shows.
func TestResponseChecksSeeOnlyWhatTheAnswerShows(t *testing.T) {
	for _, c := range []struct {
		env    gpp.Env
		fields []string
		path   string
		equals any
		want   bool
	}{
		{gpp.EnvDev, nil, "$.user.email", "anna@shop.example", true},
		{gpp.EnvProd, nil, "$.user.email", "anna@shop.example", false},
		{gpp.EnvProd, nil, "$.user.plan", "basic", true},
		{gpp.EnvProd, nil, "$.user.visits", json.Number("7"), true},
		{gpp.EnvDev, []string{"user.plan"}, "$.user.plan", "basic", false},
		{gpp.EnvDev, []string{"json.user.visits"}, "$.user.visits", json.Number("7"), false},
	} {
		s := worker.Session{Mask: workertest.Mask(c.env, c.fields...)}
		out := object{"status": 200, "truncated": false, "headers": object{}, "json": object{"user": object{"email": "anna@shop.example", "plan": "basic", "visits": 7}}}
		status := 200
		check := &expect{Status: &status, JSON: []object{{"path": c.path, "equals": c.equals}}}
		if e := check.apply(t.Context(), s, out); e != nil {
			t.Fatal(e)
		}
		checks := out["checks"].([]object)
		if checks[0]["passed"] != true || checks[1]["passed"] != c.want {
			t.Errorf("%s, policy %v, %s: %v, want %v", c.env, c.fields, c.path, checks, c.want)
		}
	}
}
