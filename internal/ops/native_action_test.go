package ops

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestNativeApprovalBinding(t *testing.T) {
	mod := ModuleInfo{Generation: "go-test@1", SHA256: "first"}
	state, payload := json.RawMessage(`{"op":"bind"}`), json.RawMessage(`{"scope":"one"}`)
	raw, err := bindNativeAction(mod, state, payload)
	if err != nil {
		t.Fatal(err)
	}
	s, p, err := unpackNativeAction(&mod, true, raw)
	if err != nil || string(s) != string(state) || string(p) != string(payload) {
		t.Fatalf("state %s payload %s err %v", s, p, err)
	}
	changed := mod
	changed.SHA256 = "second"
	for _, tc := range []struct {
		mod    *ModuleInfo
		native bool
		raw    json.RawMessage
	}{{&changed, true, raw}, {&mod, false, raw}, {&mod, true, state}, {&mod, true, nil}} {
		if _, _, err := unpackNativeAction(tc.mod, tc.native, tc.raw); !errors.Is(err, ErrAccessDenied) {
			t.Errorf("allowed unbound approval: %v", tc)
		}
	}
}
