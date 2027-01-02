package logs

import (
	"net/http"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/workertest"
)

// A list of values hides what a search hides: the policy may name the field alone or
// as a search shows it, and an AI app may write the field in more than one way.
func TestDiscoveredValuesFollowThePolicy(t *testing.T) {
	const email = "anna@shop.example"
	for _, c := range []struct {
		env    gpp.Env
		fields []string
		field  string // whose values are listed
		value  string
		want   string
	}{
		{gpp.EnvDev, nil, "customer", email, email},
		{gpp.EnvProd, nil, "customer", email, "‹masked›"},
		{gpp.EnvProd, nil, "customer", "user " + email, "user ‹masked›"},
		{gpp.EnvProd, nil, "customer", "c-17", "c-17"},
		{gpp.EnvDev, []string{"customer"}, "customer", "c-17", "‹masked›"},
		{gpp.EnvDev, []string{"customer"}, "customer.keyword", "c-17", "‹masked›"},
		{gpp.EnvDev, []string{"customer"}, "customer_type", "c-17", "c-17"},
		{gpp.EnvDev, []string{"labels.customer"}, "customer", "c-17", "‹masked›"},
		{gpp.EnvDev, []string{"fields.customer"}, "customer", "c-17", "‹masked›"},
		{gpp.EnvDev, []string{"jsonPayload.customer"}, "jsonPayload.customer", "c-17", "‹masked›"},
		{gpp.EnvDev, []string{"customer"}, `jsonPayload."customer"`, "c-17", "‹masked›"},
		{gpp.EnvDev, nil, `labels."password"`, "c-17", "‹masked›"},
		{gpp.EnvDev, nil, `labels."k8s-pod/app"`, "c-17", "c-17"},
		{gpp.EnvDev, []string{"values"}, "customer", "c-17", "‹masked›"},
	} {
		s := (&handles{}).session(http.DefaultClient)
		s.Mask = workertest.Mask(c.env, c.fields...)
		got, e := plan{op: "logs_field_values", field: c.field}.shown(t.Context(), s, c.value)
		if e != nil || got != c.want {
			t.Errorf("%s, policy %v, field %s: %q, want %q: %v", c.env, c.fields, c.field, got, c.want, e)
		}
	}
}

// The match filter of a list of names sees the names as the answer shows them.
func TestNameFilterFindsOnlyWhatItShows(t *testing.T) {
	for _, c := range []struct {
		env    gpp.Env
		fields []string
		match  string
		want   int
	}{
		{gpp.EnvDev, nil, "anna@shop", 1},
		{gpp.EnvProd, nil, "anna@shop", 0},
		{gpp.EnvProd, nil, "USERS", 1},
		{gpp.EnvProd, nil, "", 2},
		{gpp.EnvDev, []string{"names.name"}, "level", 0},
	} {
		s := (&handles{}).session(http.DefaultClient)
		s.Mask = workertest.Mask(c.env, c.fields...)
		p := plan{op: "logs_fields", match: c.match, limit: 10, config: config{service: "opensearch"}}
		r, e := p.discoveryResult(t.Context(), client{p.config, s}, limits, []obj{{"name": "level"}, {"name": "users/anna@shop.example"}}, false, false, 1)
		if got := len(array(object(decode(r.StructuredContent))["names"])); e != nil || got != c.want {
			t.Errorf("%s, policy %v, match %q: %d names, want %d: %v", c.env, c.fields, c.match, got, c.want, e)
		}
	}
}
