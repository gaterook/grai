package main

import (
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	contract := map[string]string{"a": "", "a/read": "", "b/read": ""}
	const one = "GRAI_EXEC_OK a read\n"
	const all = one + "GRAI_EXEC_OK b read\n"
	for _, bad := range []string{"", one + one, one + "ignored GRAI_EXEC_OK b read\n", all + "GRAI_EXEC_OK a write\n", all + "GRAI_EXEC_OK b read other"} {
		if _, err := check(strings.NewReader(bad), contract); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	pairs, err := check(strings.NewReader("diagnostic\n"+all+one), contract)
	if err != nil || strings.Join(pairs, ",") != "a/read,b/read" {
		t.Fatal(pairs, err)
	}
}
