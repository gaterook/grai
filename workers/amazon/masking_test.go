package amazon

import (
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/workertest"
)

// A filter of aws_describe finds a resource only by what the answer shows of it.
func TestDescribeFiltersFindOnlyWhatTheAnswerShows(t *testing.T) {
	for _, c := range []struct {
		env    gpp.Env
		fields []string
		where  obj
		want   bool
	}{
		{gpp.EnvDev, nil, obj{"tags.owner": "anna@shop.example"}, true},
		{gpp.EnvProd, nil, obj{"tags.owner": "anna@shop.example"}, false},
		{gpp.EnvProd, nil, obj{"tags.owner": "anna*"}, false},
		{gpp.EnvProd, nil, obj{"Contact.Email": "anna*"}, false},
		{gpp.EnvProd, nil, obj{"tags.team": "shop", "status": "running", "Contact.City": "Ber*"}, true},
		{gpp.EnvDev, []string{"resources.tags.team"}, obj{"tags.team": "shop"}, false},
		{gpp.EnvDev, []string{"properties.contact.city"}, obj{"Contact.City": "Berlin"}, false},
		{gpp.EnvDev, []string{"status"}, obj{"status": "running"}, false},
		{gpp.EnvDev, []string{"team"}, obj{"status": "running"}, true},
	} {
		r := &request{ctx: t.Context()}
		r.s.Mask = workertest.Mask(c.env, c.fields...)
		props := obj{"Contact": obj{"Email": "anna@shop.example", "City": "Berlin"}}
		view := obj{"identifier": "i-a", "status": "running", "tags": obj{"owner": "anna@shop.example", "team": "shop"}, "properties": obj{}}
		if got, e := r.matches(view, props, c.where); e != nil || got != c.want {
			t.Errorf("%s, policy %v, where %v: %v, want %v: %v", c.env, c.fields, c.where, got, c.want, e)
		}
	}
}
