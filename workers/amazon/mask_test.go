package amazon

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

// Every environment container AWS returns hides its values, whatever the case of the
// container or of the variable names; ordinary fields next to them stay.
func TestEnvironmentVariablesMasked(t *testing.T) {
	cases := []struct{ svc, op, data, keep string }{
		{"batch", "DescribeJobDefinitions", `{"jobDefinitions":[{"jobDefinitionName":"etl","eksProperties":{"podProperties":{"containers":[{"name":"main","env":[{"name":"LOG_LEVEL","value":"do-not-show"}]}],"initContainers":[{"name":"init","env":[{"name":"seed","value":"do-not-show"}]}]}}}]}`, "LOG_LEVEL"},
		{"codebuild", "BatchGetBuilds", `{"builds":[{"id":"b1","exportedEnvironmentVariables":[{"name":"IMAGE_TAG","value":"do-not-show"}],"environment":{"type":"LINUX_CONTAINER","image":"aws/codebuild/standard:7.0","computeType":"BUILD_GENERAL1_SMALL"}}]}`, "aws/codebuild/standard:7.0"},
		{"sagemaker", "DescribeAppImageConfig", `{"AppImageConfigName":"j1","JupyterLabAppImageConfig":{"ContainerConfig":{"ContainerArguments":["--debug"],"ContainerEnvironmentVariables":{"log":"do-not-show"}}}}`, "--debug"},
		{"sagemaker", "DescribeModel", `{"ModelName":"m1","PrimaryContainer":{"Image":"repo/img:1","Environment":{"dbHost":"do-not-show"}}}`, "repo/img:1"},
		{"sagemaker", "DescribeOptimizationJob", `{"OptimizationJobName":"o1","OptimizationEnvironment":{"mode":"do-not-show"}}`, "o1"},
		{"apigateway", "GetStage", `{"stageName":"prod","deploymentId":"d1","variables":{"backendKey":"do-not-show"}}`, "backendKey"},
		{"apigateway", "GetStage", `{"stageName":"prod","canarySettings":{"percentTraffic":10,"stageVariableOverrides":{"backend":"do-not-show"}}}`, `"percentTraffic":10`},
		{"apigatewayv2", "GetStage", `{"StageName":"prod","StageVariables":{"target":"do-not-show"}}`, "prod"},
		{"appsync", "GetGraphqlApiEnvironmentVariables", `{"environmentVariables":{"dbHost":"do-not-show"}}`, "dbHost"},
		{"amplify", "GetApp", `{"app":{"appId":"a1","name":"web","environmentVariables":{"apiUrl":"do-not-show"}}}`, "web"},
		{"gameliftstreams", "GetStreamSession", `{"Arn":"arn:aws:gameliftstreams:eu-west-1:123456789012:streamsession/s1","AdditionalEnvironmentVariables":{"mode":"do-not-show"}}`, "streamsession/s1"},
		{"lightsail", "GetContainerServices", `{"containerServices":[{"containerServiceName":"svc","currentDeployment":{"containers":{"web":{"image":"nginx:1","environment":{"dbHost":"do-not-show"}}}}}]}`, "nginx:1"},
		{"codepipeline", "GetPipeline", `{"pipeline":{"name":"p","stages":[{"name":"build","actions":[{"name":"b","configuration":{"ProjectName":"proj","EnvironmentVariables":"[{\"name\":\"DEPLOY_KEY\",\"value\":\"do-not-show\",\"type\":\"PLAINTEXT\"}]"}}]}]}}`, "DEPLOY_KEY"},
		{"codepipeline", "GetPipeline", `{"pipeline":{"name":"p","stages":[{"name":"build","actions":[{"name":"b","configuration":{"ProjectName":"proj","EnvironmentVariables":" \n [{\"name\":\"MODE\",\"value\":\"do-not-show\"}]"}}]}]}}`, "proj"},
	}
	for _, c := range cases {
		m, e := service(c.svc)
		if e != nil {
			t.Fatal(c.svc, e)
		}
		op, e := m.operation(c.op)
		if e != nil {
			t.Fatal(c.op, e)
		}
		var data obj
		if decode([]byte(c.data), &data) != nil {
			t.Fatal(c.op)
		}
		if n := m.redact(op, data); n == 0 || strings.Contains(string(raw(data)), "do-not-show") || !strings.Contains(string(raw(data)), c.keep) {
			t.Error(c.svc, c.op, n, string(raw(data)))
		}
	}
	// A structure named "environment" keeps its members, and so do numbers and flags.
	m, _ := service("codebuild")
	op, _ := m.operation("BatchGetBuilds")
	data := obj{"builds": []any{obj{"environment": obj{"type": "LINUX_CONTAINER", "image": "aws/codebuild/standard:7.0", "PRIVILEGED": true}}}}
	if m.redact(op, data) != 0 {
		t.Fatal(raw(data))
	}
}

// Variables kept as JSON text are masked entry by entry when the text can be read. Text
// that cannot be read, too large for the JSON budget or not JSON, is hidden whole.
func TestPipelineVariablesTextFailsClosed(t *testing.T) {
	m, e := service("codepipeline")
	if e != nil {
		t.Fatal(e)
	}
	op, e := m.operation("GetPipeline")
	if e != nil {
		t.Fatal(e)
	}
	variables := `[{"name":"DEPLOY_KEY","value":"do-not-show","type":"PLAINTEXT"}`
	dense := variables + strings.Repeat(`,{"a":0}`, 700_000) + `]`
	if !jsonbudget.Refused(jsonbudget.Check([]byte(dense))) {
		t.Fatal("the dense text is within the budget")
	}
	for _, c := range []struct{ name, text, want string }{
		{"readable", variables + `]`, `[{"name":"DEPLOY_KEY","type":"PLAINTEXT","value":"‹masked›"}]`},
		{"over the budget", dense, hidden},
		{"not JSON", variables + `,`, hidden},
	} {
		configuration := obj{"ProjectName": "proj", "EnvironmentVariables": c.text}
		data := obj{"pipeline": obj{"name": "p", "stages": []any{obj{"name": "build", "actions": []any{obj{"name": "b", "configuration": configuration}}}}}}
		if n := m.redact(op, data); n != 1 || configuration["EnvironmentVariables"] != c.want || configuration["ProjectName"] != "proj" {
			t.Errorf("%s: masked %d, text %.100v", c.name, n, configuration["EnvironmentVariables"])
		}
	}
}

// API Gateway returns the key itself as "value" of a usage plan key, AppSync as the "id" of
// a new API key.
func TestUsagePlanKeyValuesMasked(t *testing.T) {
	for _, c := range []struct{ svc, op, data, keep string }{
		{"apigateway", "GetUsagePlanKeys", `{"items":[{"id":"k1","type":"API_KEY","name":"partner","value":"do-not-show"}],"position":"p2"}`, `"id":"k1"`},
		{"apigateway", "GetUsagePlanKey", `{"id":"k1","type":"API_KEY","name":"partner","value":"do-not-show"}`, `"id":"k1"`},
		{"apigateway", "CreateUsagePlanKey", `{"id":"k1","type":"API_KEY","name":"partner","value":"do-not-show"}`, `"id":"k1"`},
		{"appsync", "CreateApiKey", `{"apiKey":{"id":"do-not-show","description":"partner","expires":1767225600}}`, "partner"},
	} {
		m, e := service(c.svc)
		if e != nil {
			t.Fatal(c.svc, e)
		}
		op, e := m.operation(c.op)
		if e != nil {
			t.Fatal(c.op, e)
		}
		var data obj
		_ = decode([]byte(c.data), &data)
		if n := m.redact(op, data); n != 1 || strings.Contains(string(raw(data)), "do-not-show") || !strings.Contains(string(raw(data)), c.keep) {
			t.Error(c.op, n, string(raw(data)))
		}
	}
}

// Cloud Control properties have no shapes: stage variables, EKS env and an API key's value
// are hidden by name and type alone.
func TestDescribedResourcesMasked(t *testing.T) {
	for _, c := range []struct{ typ, props, keep string }{
		{"AWS::ApiGateway::Stage", `{"StageName":"prod","Variables":{"backendKey":"do-not-show"}}`, "backendKey"},
		{"AWS::ApiGateway::Deployment", `{"RestApiId":"a1","StageDescription":{"Description":"live","Variables":{"backendKey":"do-not-show"}}}`, "live"},
		{"AWS::ApiGatewayV2::Stage", `{"StageName":"prod","StageVariables":{"target":"do-not-show"}}`, "target"},
		{"AWS::ApiGatewayV2::Stage", `{"StageName":"prod","StageVariables":{"Backend":"do-not-show"}}`, "Backend"},
		{"AWS::Batch::JobDefinition", `{"EksProperties":{"PodProperties":{"Containers":[{"Name":"main","Env":[{"Name":"MODE","Value":"do-not-show"}]}]}}}`, "MODE"},
		{"AWS::SageMaker::Model", `{"PrimaryContainer":{"Image":"repo/img:1","Environment":{"dbHost":"do-not-show","Workers":4}}}`, `"Workers":4`},
		{"AWS::ApiGateway::ApiKey", `{"APIKeyId":"abc123","Name":"partner","Enabled":true,"Value":"do-not-show"}`, "abc123"},
		{"AWS::CodePipeline::Pipeline", `{"Stages":[{"Actions":[{"Configuration":{"EnvironmentVariables":"[{\"name\":\"MODE\",\"value\":\"do-not-show\"}]"}}]}]}`, "MODE"},
		{"AWS::Lambda::Function", `{"FunctionName":"f","Environment":{"Variables":{"MODE":"do-not-show","WORKERS":4}}}`, `"WORKERS":4`},
	} {
		var props obj
		_ = decode([]byte(c.props), &props)
		if n := redactResource(c.typ, props); n != 1 || strings.Contains(string(raw(props)), "do-not-show") || !strings.Contains(string(raw(props)), c.keep) {
			t.Error(c.typ, n, string(raw(props)))
		}
	}
	// CodeBuild's Environment is a structure: PascalCase members stay.
	props := obj{"Environment": obj{"Type": "LINUX_CONTAINER", "Image": "aws/codebuild/standard:7.0", "ComputeType": "BUILD_GENERAL1_SMALL"}}
	if redactResource("AWS::CodeBuild::Project", props) != 0 {
		t.Fatal(raw(props))
	}
}

// A compound secret name is a secret whatever joins its words: underscore, hyphen, dot
// or nothing.
func TestSecretNamesWithAnySeparator(t *testing.T) {
	for _, name := range []string{"private_key", "private-key", "private.key", "PrivateKey", "connection-string", "connection.string", "user-data", "auth.string", "x-api-key", "api.key", "access.key", "db-pwd", "db.pwd", "pwd"} {
		props := obj{"Settings": obj{name: "do-not-show", "Region": "eu-west-1"}}
		if n := redactResource("AWS::Custom::Thing", props); n != 1 || strings.Contains(string(raw(props)), "do-not-show") || !strings.Contains(string(raw(props)), "eu-west-1") {
			t.Error(name, n, string(raw(props)))
		}
	}
	for _, name := range []string{"privatekeyname", "private-key-id", "keypwdlength"} {
		props := obj{"Settings": obj{name: "kept"}}
		if n := redactResource("AWS::Custom::Thing", props); n != 0 {
			t.Error(name, n, string(raw(props)))
		}
	}
}

// A Lambda payload is the function's own JSON: "environment" and "env" there are settings,
// names, ids, flags and numbers that stay. Only the PascalCase rule of Cloud Control would
// take them.
func TestLambdaPayloadSettingsStay(t *testing.T) {
	for _, in := range []string{
		`{"environment":{"name":"prod","region":"eu-west-1","debug":true,"replicas":3}}`,
		`{"env":{"name":"prod","id":42}}`,
		`{"stageName":"dev","variables":{"name":"x"},"headers":[{"name":"accept","value":"json"}],"env":"[{\"name\":\"a\",\"value\":\"b\"}]"}`,
		`{"env":{"DB_HOST":"prod-db"},"envs":[{"name":"a","value":"b"}]}`,
		`{"environment":[{"name":"replicas","value":3}]}`,
	} {
		var payload any
		if decode([]byte(in), &payload) != nil {
			t.Fatal(in)
		}
		if n := redact(payload); n != 0 || string(raw(payload)) != string(raw(mustDecode(t, in))) {
			t.Error(in, n, string(raw(payload)))
		}
	}
	// What a payload does keep secret: an UPPER_CASE variable's text and secret-named keys.
	var payload any
	_ = decode([]byte(`{"environment":{"DB_HOST":"do-not-show","REPLICAS":3},"token":"do-not-show"}`), &payload)
	if n := redact(payload); n != 2 || strings.Contains(string(raw(payload)), "do-not-show") || !strings.Contains(string(raw(payload)), `"REPLICAS":3`) {
		t.Fatal(n, string(raw(payload)))
	}
}

func mustDecode(t *testing.T, in string) any {
	t.Helper()
	var v any
	if decode([]byte(in), &v) != nil {
		t.Fatal(in)
	}
	return v
}

// IoT rule HTTP actions keep headers as lower-case "headers": [{"key","value"}].
func TestLowerCaseHeaderListsMasked(t *testing.T) {
	m, e := service("iot")
	if e != nil {
		t.Fatal(e)
	}
	op, e := m.operation("GetTopicRule")
	if e != nil {
		t.Fatal(e)
	}
	var data obj
	_ = decode([]byte(`{"ruleArn":"arn:aws:iot:eu-west-1:123456789012:rule/r1","rule":{"ruleName":"r1","actions":[{"http":{"url":"https://hooks.example.com/in","headers":[{"key":"x-api-key","value":"do-not-show"}]}}]}}`), &data)
	if n := m.redact(op, data); n != 1 || strings.Contains(string(raw(data)), "do-not-show") || !strings.Contains(string(raw(data)), "x-api-key") {
		t.Fatal(n, string(raw(data)))
	}
}

// plainVariables are the string maps and name/value lists named for environments or
// variables in service answers that hold no secret values, with the reason.
var plainVariables = map[string]string{
	"chatbot CustomActionAttachment.Variables":                     "variables a custom action reads from a notification, as expressions",
	"codepipeline ActionExecutionOutput.outputVariables":           "outputs an action exports on purpose, shown in the console",
	"dlm Schedule.VariableTags":                                    "tag templates such as $(instance-id)",
	"frauddetector ModelOutputConfiguration.csvIndexToVariableMap": "column positions mapped to variable names",
	"frauddetector ModelOutputConfiguration.jsonKeyToVariableMap":  "JSON keys mapped to variable names",
	"mediatailor PrefetchRetrieval.DynamicVariables":               "ad decision server query parameters",
	"mediatailor RecurringRetrieval.DynamicVariables":              "ad decision server query parameters",
}

var variableMember = regexp.MustCompile(`(?i)(env|variable)`)

// Every string map and name/value list a service answer holds under a name with "env" or
// "variable" is masked by walk, at its place or under each structure that holds it, or
// listed in plainVariables.
func TestModelVariableContainersMasked(t *testing.T) {
	idx, e := index()
	if e != nil {
		t.Fatal(e)
	}
	checked, plain := 0, map[string]bool{}
	for name, entry := range idx.Services {
		if entry.Unsupported != "" {
			continue
		}
		m, e := service(name)
		if e != nil {
			t.Fatal(name, e)
		}
		reachable := answerShapes(m)
		for _, sname := range slices.Sorted(maps.Keys(reachable)) {
			s := m.Shapes[sname]
			if s.T != "structure" {
				continue
			}
			for mname, mem := range s.M {
				container := sampleVariables(m, mem.S)
				if container == nil || !variableMember.MatchString(mname) {
					continue
				}
				checked++
				key := name + " " + sname + "." + mname
				masked := hides(m, s, obj{mname: container()})
				if !masked {
					parents := holders(m, reachable, sname, func() obj { return obj{mname: container()} })
					masked = len(parents) > 0
					for _, p := range parents {
						masked = masked && hides(m, p.s, p.data)
					}
				}
				if _, ok := plainVariables[key]; ok {
					plain[key] = true
					if masked {
						t.Error("masked now, drop from plainVariables:", key)
					}
				} else if !masked {
					t.Error("variables shown:", key)
				}
			}
		}
	}
	for key := range plainVariables {
		if !plain[key] {
			t.Error("not in any service answer:", key)
		}
	}
	if checked < 80 {
		t.Fatal(checked)
	}
}

// answerShapes returns the shapes an operation's answer can contain.
func answerShapes(m *model) map[string]bool {
	seen := map[string]bool{}
	var visit func(string)
	visit = func(ref string) {
		if ref == "" || strings.HasPrefix(ref, "#") || seen[ref] {
			return
		}
		seen[ref] = true
		s := m.Shapes[ref]
		for _, mem := range s.M {
			visit(mem.S)
		}
		visit(s.Member.S)
		visit(s.Key.S)
		visit(s.Value.S)
	}
	for _, op := range m.Operations {
		visit(op.O)
	}
	return seen
}

// sampleVariables returns a maker of sample data for ref when it is a string map or a list
// of name/value structures, nil otherwise. The value is "plain-value" under a name no key
// rule knows.
func sampleVariables(m *model, ref string) func() any {
	target := m.shape(ref)
	text := func(r string) bool { return m.shape(r).T == "string" }
	switch target.T {
	case "map":
		if text(target.Key.S) && text(target.Value.S) {
			return func() any { return obj{"plain_name": "plain-value"} }
		}
	case "list":
		item := m.shape(target.Member.S)
		var name, value string
		for k, mem := range item.M {
			switch {
			case (strings.EqualFold(k, "name") || strings.EqualFold(k, "key")) && text(mem.S):
				name = k
			case strings.EqualFold(k, "value") && text(mem.S):
				value = k
			}
		}
		if item.T == "structure" && name != "" && value != "" {
			return func() any { return []any{obj{name: "plain_name", value: "plain-value"}} }
		}
	}
	return nil
}

type holder struct {
	s    shape
	data obj
}

// holders returns sample answers of every structure that holds the structure sname, directly,
// in a list or as a map value, with inner as the held instance.
func holders(m *model, reachable map[string]bool, sname string, inner func() obj) []holder {
	var out []holder
	for pname := range reachable {
		p := m.Shapes[pname]
		if p.T != "structure" {
			continue
		}
		for k, mem := range p.M {
			target := m.shape(mem.S)
			switch {
			case mem.S == sname:
				out = append(out, holder{p, obj{k: inner()}})
			case target.T == "list" && target.Member.S == sname:
				out = append(out, holder{p, obj{k: []any{inner()}}})
			case target.T == "map" && target.Value.S == sname:
				out = append(out, holder{p, obj{k: obj{"entry": inner()}}})
			}
		}
	}
	return out
}

func hides(m *model, s shape, data obj) bool {
	m.walk(s, data, true, fromAnswer)
	return !strings.Contains(string(raw(data)), "plain-value")
}
