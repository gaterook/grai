package awsauth

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/worker"
)

func TestSignedRoleRequest(t *testing.T) {
	const role = "arn:aws:iam::123456789012:role/observer"
	spec, err := Parse([]byte(`{"source":"accessKey","accessKeyId":"AKIA1234567890123456","roleArn":"`+role+`","externalId":"example","sessionSeconds":1200}`), "/credentials", "eu-west-1")
	if err != nil {
		t.Fatal(err)
	}
	const policy = `{"Version":"2012-10-17","Statement":[]}`
	var masked []string
	s := worker.Session{Secret: func(_ context.Context, p string) (string, error) {
		if p != "/credentials/secretAccessKey" {
			t.Fatal(p)
		}
		return "access-secret", nil
	},
		Taint: func(value string) error { masked = append(masked, value); return nil },
		DoAWS: func(req *http.Request) (*http.Response, error) {
			if req.Method != "POST" || req.URL.String() != "https://sts.eu-west-1.amazonaws.com/" || !strings.Contains(req.Header.Get("Authorization"), "/eu-west-1/sts/aws4_request") {
				t.Fatal("invalid STS request")
			}
			if err := req.ParseForm(); err != nil {
				t.Fatal(err)
			}
			for k, want := range map[string]string{"Action": "AssumeRole", "RoleArn": role, "Policy": policy, "ExternalId": "example", "DurationSeconds": "1200"} {
				if req.PostForm.Get(k) != want {
					t.Fatal(k)
				}
			}
			const data = `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials><AccessKeyId>ASIA1234567890123456</AccessKeyId><SecretAccessKey>role-secret</SecretAccessKey><SessionToken>role-token</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/xml"}}, Body: io.NopCloser(strings.NewReader(data))}, nil
		}}
	req, _ := http.NewRequest("POST", "https://example.org/test?z=a&a=b&a=a", strings.NewReader("body"))
	if e := spec.Sign(t.Context(), s, req, []byte("body"), "es", "test", ""); e == nil {
		t.Fatal("missing policy")
	}
	if e := spec.Sign(t.Context(), s, req, []byte("body"), "es", "test", policy); e != nil {
		t.Fatal(e)
	}
	header := req.Header.Get("Authorization")
	if !strings.Contains(header, "ASIA1234567890123456") || !strings.Contains(header, "/eu-west-1/es/aws4_request") || req.Header.Get("X-Amz-Security-Token") != "role-token" || req.URL.RawQuery != "z=a&a=b&a=a" {
		t.Fatal("signed request changed or used wrong credentials")
	}
	for _, v := range []string{"access-secret", "role-token", "role-secret", header} {
		if !slices.Contains(masked, v) {
			t.Fatal("missing taint")
		}
	}
}

func TestProfiles(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".aws")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	for file, v := range map[string]string{"config": "[profile test]\nregion=us-west-1\n[profile remote]\ncredential_source=Ec2InstanceMetadata\nrole_arn=arn:aws:iam::123456789012:role/observer\n", "credentials": "[test]\naws_access_key_id=access-id\naws_secret_access_key=secret-key\naws_session_token=session-token\n"} {
		if e := os.WriteFile(filepath.Join(dir, file), []byte(v), 0600); e != nil {
			t.Fatal(e)
		}
	}
	profiles, region, process := Profiles(t.Context(), home, "test")
	if !slices.Equal(profiles, []string{"remote", "test"}) || region != "us-west-1" || process {
		t.Fatal(profiles, region)
	}
	s := worker.Session{UserHome: home, Taint: func(string) error { return nil }}
	spec, e := Parse([]byte(`{"source":"profile","profile":"test"}`), "/credentials", "us-west-1")
	if e != nil {
		t.Fatal(e)
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "ambient")
	c, e := spec.Resolve(t.Context(), s, "test", "")
	if e != nil || c.AccessKeyID != "access-id" || c.SessionToken != "session-token" {
		t.Fatal("local profile", e)
	}
	for _, name := range []string{"remote", "missing"} {
		spec.Profile = name
		if _, e := spec.Resolve(t.Context(), s, "test", ""); e == nil {
			t.Error("unsafe credential fallback", name)
		}
	}
	for _, src := range []string{`{}`, `{"source":"profile"}`, `{"source":"default"}`, `{"source":"profile","profile":"a","sessionSeconds":30}`} {
		if _, e := Parse([]byte(src), "/credentials", "us-west-1"); e == nil {
			t.Error(src)
		}
	}
}
