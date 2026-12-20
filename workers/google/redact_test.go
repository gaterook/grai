package google

import (
	"encoding/json"
	"strings"
	"testing"
)

// Environment values in Cloud Build, App Engine, Batch and Cloud Run answers are hidden
// whatever the variable's name; names and ordinary build data stay.
func TestCloudRedactEnvironment(t *testing.T) {
	for _, c := range []struct{ name, tree string }{
		{"build step env", `{"steps":[{"name":"gcr.io/cloud-builders/docker","env":["MODE=do-not-show","PLAIN"]}]}`},
		{"build options env", `{"options":{"env":["SIGNING_SALT=do-not-show"],"machineType":"E2_HIGHCPU_8"}}`},
		{"secret substitution", `{"substitutions":{"_DEPLOY_TOKEN":"do-not-show","COMMIT_SHA":"0f1e2d3c"}}`},
		{"app engine build env", `{"buildConfig":{"buildEnvVariables":{"mode":"do-not-show"}},"runtime":"python312"}`},
		{"functions build env", `{"buildConfig":{"BuildEnvironmentVariables":{"mode":"do-not-show"}}}`},
		{"composer env", `{"softwareConfig":{"envVariables":{"mode":"do-not-show"}}}`},
		{"user env vars", `{"userEnvVars":{"mode":"do-not-show"}}`},
		{"envs", `{"envs":[{"name":"MODE","value":"do-not-show"}]}`},
		{"batch task environments", `{"taskGroups":[{"taskEnvironments":[{"variables":{"mode":"do-not-show"}}]}]}`},
		{"batch task spec", `{"taskGroups":[{"taskSpec":{"environment":{"variables":{"mode":"do-not-show"}}}}]}`},
		{"mixed-case container", `{"EnvVars":{"mode":"do-not-show"}}`},
		{"run env", `{"template":{"containers":[{"image":"gcr.io/p/app:1","env":[{"name":"MODE","value":"do-not-show"}]}]}}`},
	} {
		var tree any
		if json.Unmarshal([]byte(c.tree), &tree) != nil {
			t.Fatal(c.name)
		}
		n := cloudRedact(tree, "")
		out, _ := json.Marshal(tree)
		if n == 0 || strings.Contains(string(out), "do-not-show") {
			t.Error(c.name, n, string(out))
		}
	}
	// A compound secret name is a secret whatever joins its words.
	for _, name := range []string{"private_key", "private-key", "private.key", "client-key", "connection.string", "user-data", "auth-string", "x-api-key", "api.key", "access-key"} {
		var tree any
		_ = json.Unmarshal([]byte(`{"metadata":{"`+name+`":"do-not-show","zone":"eu-west1-b"}}`), &tree)
		out, _ := json.Marshal(tree)
		if n := cloudRedact(tree, ""); n != 1 {
			t.Error(name, n, string(out))
		}
		if out, _ = json.Marshal(tree); strings.Contains(string(out), "do-not-show") || !strings.Contains(string(out), "eu-west1-b") {
			t.Error(name, string(out))
		}
	}
	// A user substitution without a secret name is build data, as the built-in ones are.
	var tree any
	_ = json.Unmarshal([]byte(`{"steps":[{"env":["MODE=x","PLAIN"]}],"substitutions":{"COMMIT_SHA":"0f1e2d3c","BRANCH_NAME":"main","_PR_NUMBER":"42","_DEPLOY_REGION":"eu-west1"},"environment":"prod","envId":"e1","variables":{"mode":"kept"}}`), &tree)
	cloudRedact(tree, "")
	out, _ := json.Marshal(tree)
	for _, keep := range []string{`"MODE=‹masked›"`, `"PLAIN"`, `"COMMIT_SHA":"0f1e2d3c"`, `"BRANCH_NAME":"main"`, `"_PR_NUMBER":"42"`, `"_DEPLOY_REGION":"eu-west1"`, `"environment":"prod"`, `"envId":"e1"`, `"mode":"kept"`} {
		if !strings.Contains(string(out), keep) {
			t.Error(keep, string(out))
		}
	}
}
