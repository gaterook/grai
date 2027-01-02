package aws

import (
	"encoding/base64"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/workertest"
)

// Base64 would carry values past the masking, so an object that holds a value the
// answer would hide is not returned in that form.
func TestBinaryReadRefusesWhatTheAnswerWouldHide(t *testing.T) {
	for _, c := range []struct {
		env    gpp.Env
		fields []string
		data   string
		want   bool
	}{
		{gpp.EnvDev, nil, "to: anna@shop.example", true},
		{gpp.EnvProd, nil, "to: anna@shop.example", false},
		{gpp.EnvProd, nil, "\xff\xfet\x00o\x00:\x00a\x00@\x00b\x00.\x00d\x00e\x00", false}, // UTF-16
		{gpp.EnvProd, nil, "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", true},
		{gpp.EnvProd, nil, `{"buyer":"Anna"}`, true},
		{gpp.EnvDev, []string{"buyer"}, `{"buyer":"Anna"}`, false},
		{gpp.EnvDev, nil, `{"password":"x1"}`, false},
	} {
		r := &request{ctx: t.Context()}
		r.s.Mask = workertest.Mask(c.env, c.fields...)
		if got := s3Unmasked(r, []byte(c.data), base64.StdEncoding.EncodeToString([]byte(c.data)), "a", ""); got != c.want {
			t.Errorf("%s, policy %v, %q: %v, want %v", c.env, c.fields, c.data, got, c.want)
		}
	}
}
