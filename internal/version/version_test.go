package version

import (
	"encoding/json"
	"strings"
	"testing"
)

// A build without a test update key does not mention one, and a build with
// one says so (`grai version --json` prints Info).
func TestExtraUpdateKeysField(t *testing.T) {
	b, err := json.Marshal(Current())
	if err != nil || strings.Contains(string(b), "extraUpdateKeys") || ExtraUpdateKey() != "" {
		t.Fatalf("%s %v", b, err)
	}
	old := extraUpdateKey
	extraUpdateKey = "MIIB"
	defer func() { extraUpdateKey = old }()
	b, err = json.Marshal(Current())
	if err != nil || !strings.Contains(string(b), `"extraUpdateKeys":true`) || ExtraUpdateKey() != "MIIB" {
		t.Fatalf("%s %v", b, err)
	}
}
