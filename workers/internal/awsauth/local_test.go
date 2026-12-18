package awsauth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLocalHints(t *testing.T) {
	for _, name := range []string{"AWS_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION"} {
		t.Setenv(name, "")
	}
	home := t.TempDir()
	dir := filepath.Join(home, ".aws")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	config := "[profile reader]\nregion = eu-west-1\n[default]\nregion = eu-central-1\n[profile assumer]\nrole_arn = arn:aws:iam::123456789012:role/test\n[profile tool]\ncredential_process = do-not-run-this-credential-command\n"
	credentials := "[default]\naws_access_key_id = do-not-return-key-id\naws_secret_access_key = do-not-return-secret\n"
	for name, value := range map[string]string{"config": config, "credentials": credentials} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	key := map[string]any{"source": "accessKey"}
	draft := Local(home, key, "/regions", false)
	if draft.Fields["/credentials/source"].Value != "profile" || draft.Fields["/regions"].Value != "eu-central-1" || len(draft.Fields["/credentials/profile"].Options) > 0 {
		t.Fatal("incorrect draft default")
	}
	key["accessKeyId"] = "typed"
	if got := Local(home, key, "/region", false); got.Fields["/credentials/source"].Value != "" {
		t.Fatal("overrode an explicitly selected access key")
	}
	profile := map[string]any{"source": "profile"}
	hints := Local(home, profile, "/region", false)
	field := hints.Fields["/credentials/profile"]
	if field.Value != "default" || len(field.Options) != 4 || field.Options[1].Value != "reader" || field.Options[1].Detail != "eu-west-1" {
		t.Fatal(field)
	}
	if b, _ := json.Marshal(hints); strings.Contains(string(b), "do-not-") {
		t.Fatal("credential text leaked into suggestions")
	}
	profile["profile"] = "reader"
	active := Local(home, profile, "/regions", false)
	if active.Fields["/regions"].Value != "eu-west-1" || active.Fields["/credentials/profile"].Value != "" || len(active.Notes) > 0 {
		t.Fatal(active.Notes)
	}
	for _, name := range []string{"assumer", "tool", "missing"} {
		profile["profile"] = name
		suggested := Local(home, profile, "/regions", false)
		if len(suggested.Notes) == 0 {
			t.Fatal("missing warning", name)
		}
		if b, _ := json.Marshal(suggested); strings.Contains(string(b), "do-not-") {
			t.Fatal("profile details leaked")
		}
	}
	if _, _, process := Profiles(t.Context(), home, "tool"); !process {
		t.Fatal("failed to guard a credential process")
	}
	t.Setenv("AWS_PROFILE", "reader")
	openSearch := Local(home, nil, "/auth/awsRegion", true)
	if openSearch.Fields["/auth/awsCredentials/profile"].Value != "reader" || openSearch.Fields["/auth/awsRegion"].Value != "eu-west-1" {
		t.Fatal("OpenSearch profile and region")
	}
	t.Setenv("AWS_REGION", "us-east-2")
	if got := Local(t.TempDir(), nil, "/regions", false); got.Fields["/regions"].Value != "us-east-2" {
		t.Fatal("missing CLI region")
	}
}

func TestRegionOptions(t *testing.T) {
	list := RegionOptions([]string{"us-east-1", "ap-south-1", "eu-north-1", "eu-west-1", "eu-central-1", "us-east-1", "invalid", "eu-future-1"}, "eu-central-1")
	var got []string
	for _, v := range list {
		got = append(got, v.Value)
	}
	if !slices.Equal(got, []string{"eu-central-1", "eu-west-1", "eu-north-1", "eu-future-1", "us-east-1", "ap-south-1"}) || list[1].Detail != "Europe (Ireland)" {
		t.Fatal(list)
	}
}
