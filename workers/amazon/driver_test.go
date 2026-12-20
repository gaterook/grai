package amazon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
	"github.com/gaterook/grai/workers/internal/awsauth"
)

type fixture struct {
	t    *testing.T
	d    worker.Driver
	s    worker.Session
	c    gpp.ConnectionConfig
	jvm  *gpp.HostProcess
	seen map[string]bool
}

func reply(body string) *http.Response {
	return &http.Response{Header: http.Header{}, StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}
}
func fixtureFor(t *testing.T) *fixture {
	f := &fixture{t: t, c: connection(), d: workertest.Track(Drivers())["aws"], jvm: reference(t), seen: map[string]bool{}}
	cursors := map[string]json.RawMessage{}
	f.s = worker.Session{
		Taint: func(string) error { return nil },
		Secret: func(_ context.Context, key string) (string, error) {
			if key != "/credentials/secretAccessKey" {
				t.Fatal(key)
			}
			return "local-test-key", nil
		},
		Acquire: func(_ context.Context, k string, n int) (bool, error) {
			if !strings.HasPrefix(k, "aws:") || n <= 0 {
				t.Fatal(k, n)
			}
			return true, nil
		},
		Mask: func(_ context.Context, b json.RawMessage) (json.RawMessage, error) { return b, nil },
		Seal: func(_ context.Context, p string, b json.RawMessage, ttl int64) (string, error) {
			if ok, _ := regexp.MatchString("^[a-z][a-z0-9.-]{0,47}$", p); !ok || ttl != 86400 {
				t.Fatal(p, ttl)
			}
			h := fmt.Sprint(len(cursors))
			cursors[p+h] = b
			return h, nil
		},
		Open: func(_ context.Context, p, h string) (json.RawMessage, error) { return cursors[p+h], nil },
		DoAWS: func(q *http.Request) (*http.Response, error) {
			if q.URL.Host != "sts.eu-west-1.amazonaws.com" || q.FormValue("Action") != "GetCallerIdentity" {
				t.Fatal("unexpected STS call")
			}
			r := reply(`<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/alice</Arn><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
			r.Header.Set("Content-Type", "text/xml")
			return r, nil
		},
	}
	return f
}
func (f *fixture) check(tool string, args, policy obj, want gpp.ClassificationKind) gpp.ExecuteParams {
	f.t.Helper()
	p := gpp.ExecuteParams{Generation: "aws@2.1.1", CallID: "fixture", Connection: f.c, Tool: "aws_" + tool, Arguments: raw(args), Limits: testLimits, Policy: gpp.PolicyView{Env: f.c.Env, Section: raw(policy), Limits: &testLimits}}
	x := gpp.ClassifyParams{Generation: p.Generation, Connection: p.Connection, Call: gpp.ToolCall{Tool: p.Tool, Connection: f.c.Name, Arguments: p.Arguments, CallID: p.CallID}, Policy: p.Policy}
	got := f.d.Classify(x)
	if got.Kind != want {
		f.t.Fatal(tool, args, got, want)
	}
	if f.jvm != nil {
		j, e := f.jvm.Classify(f.t.Context(), x)
		if e != nil || j.Kind != want {
			f.t.Fatal(tool, args, j, e, want)
		}
	}
	if want != gpp.ClassificationDeny {
		desc := gpp.DescribeActionParams{Generation: p.Generation, Connection: p.Connection, Call: x.Call}
		preview := f.d.Preview(desc)
		if len(preview.Payload) == 0 || preview.Text == "" {
			f.t.Fatal(preview)
		}
		if f.jvm != nil && want == gpp.ClassificationMutation {
			j, e := f.jvm.DescribeAction(f.t.Context(), desc)
			if e != nil || !equal(preview.Payload, j.Payload) {
				f.t.Fatal(tool, string(preview.Payload), string(j.Payload), e)
			}
		}
	}
	return p
}
func (f *fixture) approve(p gpp.ExecuteParams) gpp.ExecuteParams {
	f.t.Helper()
	if _, e := f.d.Execute(f.t.Context(), f.s, p); e == nil {
		f.t.Fatal("unapproved change accepted")
	}
	a, e := f.d.Prepare(f.t.Context(), f.s, gpp.PrepareParams{Call: gpp.ToolCall{Tool: p.Tool, CallID: p.CallID, Arguments: p.Arguments}, Connection: p.Connection, Limits: p.Limits, Policy: p.Policy})
	if e != nil || a.Outcome != gpp.PreparedApproval || a.Preview == nil {
		f.t.Fatal(e, a)
	}
	p.Approved = true
	p.ApprovalID = "local-approval"
	p.ApprovedPayload = a.Preview.Payload
	p.PreparedState = a.PreparedState
	return p
}
func (f *fixture) run(p gpp.ExecuteParams) obj {
	f.t.Helper()
	v, e := f.d.Execute(f.t.Context(), f.s, p)
	if e != nil {
		f.t.Fatal(p.Tool, e)
	}
	var m obj
	if decode(v.StructuredContent, &m) != nil || m["provider"] != "aws" || strings.Contains(string(v.StructuredContent), "do-not-show") {
		f.t.Fatal(string(v.StructuredContent))
	}
	f.seen[p.Tool] = true
	return m
}

func TestDriver(t *testing.T) {
	f := fixtureFor(t)
	code := "qwerty=="
	invokes, changes := 0, 0
	var period any
	f.s.Do = func(q *http.Request) (*http.Response, error) {
		if q.URL.Scheme != "https" || !strings.HasPrefix(q.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			t.Fatal("unsigned request")
		}
		b, e := io.ReadAll(q.Body)
		if e != nil {
			t.Fatal(e)
		}
		var args obj
		_ = decode(b, &args)
		target := q.Header.Get("X-Amz-Target")
		switch {
		case strings.HasSuffix(target, ".GetResource"):
			switch get(args, "TypeName") {
			case "AWS::ApiGateway::ApiKey":
				return reply(`{"ResourceDescription":{"Identifier":"k1","Properties":"{\"APIKeyId\":\"k1\",\"Name\":\"partner\",\"Value\":\"do-not-show\"}"}}`), nil
			case "AWS::ApiGateway::Stage":
				return reply(`{"ResourceDescription":{"Identifier":"prod","Properties":"{\"RestApiId\":\"a1\",\"StageName\":\"prod\",\"Variables\":{\"backendHost\":\"do-not-show\",\"mode\":\"do-not-show\"}}"}}`), nil
			}
			return reply(`{"ResourceDescription":{"Identifier":"i-a","Properties":"{\"State\":{\"Name\":\"running\"},\"UserData\":\"do-not-show\"}"}}`), nil
		case strings.HasSuffix(target, ".ListResources"):
			return reply(`{"ResourceDescriptions":[{"Identifier":"i-a","Properties":"{\"State\":{\"Name\":\"running\"},\"Tags\":[{\"Key\":\"env\",\"Value\":\"stage\"}],\"Password\":\"do-not-show\"}"},{"Identifier":"i-b","Properties":"{\"Tags\":{\"env\":\"stage\"}}" }]}`), nil
		case strings.HasSuffix(target, ".GetMetricData"):
			if len(array(args["MetricDataQueries"])) != 2 || args["ScanBy"] != "TimestampAscending" {
				t.Fatal(args)
			}
			if args["NextToken"] != nil {
				if args["StartTime"] != period || args["NextToken"] != "opaque" {
					t.Fatal(args)
				}
				return reply("{}"), nil
			}
			period = args["StartTime"]
			return reply(`{"MetricDataResults":[{"Id":"m1","Label":"CPU","StatusCode":"Complete","Timestamps":[1,2],"Values":[10,20]}],"NextToken":"opaque"}`), nil
		case strings.HasSuffix(target, ".ListMetrics"):
			return reply(`{"Metrics":[{"Namespace":"AWS/RDS","MetricName":"CPU"},{"Namespace":"AWS/EC2","MetricName":"CPU","Dimensions":[{"Name":"InstanceId","Value":"i-a"}]}]}`), nil
		case strings.HasSuffix(target, ".DescribeAlarms"):
			return reply(`{"MetricAlarms":[{"Namespace":"AWS/EC2","AlarmName":"cpu","StateValue":"ALARM","Threshold":50},{"Metrics":[{"MetricStat":{"Metric":{"Namespace":"AWS/RDS"}}}]}]}`), nil
		case strings.HasSuffix(target, ".DescribeServices"):
			if get(args, "cluster") != "test" {
				t.Fatal(args)
			}
			return reply(`{"services":[{"serviceName":"demo","environment":[{"name":"APP","value":"do-not-show"}]}]}`), nil
		case strings.HasSuffix(target, ".UpdateService"):
			if args["desiredCount"] != json.Number("2") {
				t.Fatal(args)
			}
			changes++
			if changes > 1 {
				return nil, errors.New("lost response")
			}
			return reply(`{"service":{"serviceName":"demo"}}`), nil
		case q.URL.Path == "/usageplans/p1/keys":
			if q.Method != "POST" || args["keyId"] != "k1" {
				t.Fatal(q.URL, string(b))
			}
			resp := reply(`{"id":"k1","type":"API_KEY","name":"partner","value":"do-not-show"}`)
			resp.StatusCode = 201
			return resp, nil
		case strings.HasSuffix(q.URL.Path, "/configuration"):
			if q.Method != "GET" || q.URL.Query().Get("Qualifier") != "live" {
				t.Fatal(q.URL)
			}
			return reply(`{"FunctionArn":"arn:aws:lambda:eu-west-1:123456789012:function:demo:7","State":"Active","LastUpdateStatus":"Successful","Version":"7","CodeSha256":"` + code + `"}`), nil
		case strings.HasSuffix(q.URL.Path, "/invocations"):
			if q.Method != "POST" || q.URL.Query().Get("Qualifier") != "7" || q.Header.Get("Content-Type") != "application/json" || !strings.Contains(q.URL.Path, ":function:demo/") || string(b) != `{"a":1}` {
				t.Fatal(q.URL, string(b))
			}
			invokes++
			if q.Header.Get("X-Amz-Invocation-Type") == "Event" {
				resp := reply("")
				resp.StatusCode = 202
				return resp, nil
			}
			if q.Header.Get("X-Amz-Log-Type") != "Tail" {
				t.Fatal("missing log request")
			}
			resp := reply(`{"token":"do-not-show","answer":42}`)
			resp.Header.Set("X-Amz-Log-Result", "bG9n")
			resp.Header.Set("X-Amz-Executed-Version", "7")
			return resp, nil
		case strings.Contains(string(b), "Action=DescribeRegions"):
			return reply(`<DescribeRegionsResponse><regionInfo><item><regionName>eu-west-1</regionName></item></regionInfo></DescribeRegionsResponse>`), nil
		case strings.Contains(string(b), "Action=ListAccountAliases"):
			return reply(`<ListAccountAliasesResponse><ListAccountAliasesResult><AccountAliases><member>fixture</member></AccountAliases></ListAccountAliasesResult></ListAccountAliasesResponse>`), nil
		default:
			t.Fatal("unexpected request", q.URL, target, string(b))
			return nil, nil
		}
	}
	p := f.check("api_read", obj{"service": "ecs", "operation": "describe-services", "parameters": obj{"cluster": "test", "services": []string{"demo"}}}, obj{}, gpp.ClassificationRead)
	if out := f.run(p); integer(out["masked"], -1) != 1 {
		t.Fatal(out)
	}
	change := f.approve(f.check("api_change", obj{"service": "ecs", "operation": "UpdateService", "parameters": obj{"service": "demo", "desiredCount": 2}}, obj{}, gpp.ClassificationMutation))
	f.run(change)
	bad := change
	bad.ApprovedPayload = raw(obj{})
	if _, e := f.d.Execute(t.Context(), f.s, bad); e == nil || changes != 1 {
		t.Fatal(e, changes)
	}
	if _, e := f.d.Execute(t.Context(), f.s, change); e != awsauth.Unknown || changes != 2 {
		t.Fatal(e, changes)
	}
	// Adding a key to a usage plan stays an approved change; its answer holds the key itself.
	key := f.approve(f.check("api_change", obj{"service": "apigateway", "operation": "CreateUsagePlanKey", "parameters": obj{"usagePlanId": "p1", "keyId": "k1", "keyType": "API_KEY"}}, obj{}, gpp.ClassificationMutation))
	if out := f.run(key); integer(out["masked"], -1) != 1 || !strings.Contains(string(raw(out)), "partner") {
		t.Fatal(out)
	}
	list := obj{"type": "AWS::EC2::Instance", "where": obj{"tags.env": "ST*"}, "limit": 1}
	first := f.run(f.check("describe", list, obj{}, gpp.ClassificationRead))
	if first["nextCursor"] == nil || integer(first["count"], 0) != 1 || integer(first["masked"], 0) != 1 {
		t.Fatal(first)
	}
	list["cursor"] = first["nextCursor"]
	if next := f.run(f.check("describe", list, obj{}, gpp.ClassificationRead)); next["nextCursor"] != nil || object(array(next["resources"])[0])["identifier"] != "i-b" {
		t.Fatal(next)
	}
	list["limit"] = 2
	if _, e := f.d.Execute(t.Context(), f.s, f.check("describe", list, obj{}, gpp.ClassificationRead)); e != badCursor {
		t.Fatal(e)
	}
	getOne := f.run(f.check("describe", obj{"type": "AWS::EC2::Instance", "identifier": "i-a"}, obj{}, gpp.ClassificationRead))
	if v := object(getOne["resource"]); v["complete"] != true || v["status"] != "running" || v["arn"] != "arn:aws:ec2:eu-west-1:123456789012:instance/i-a" {
		t.Fatal(getOne)
	}
	// describe masks Cloud Control properties by their resource type: an API key's value and
	// a stage's variables.
	for typ, want := range map[string]int{"AWS::ApiGateway::ApiKey": 1, "AWS::ApiGateway::Stage": 2} {
		if got := f.run(f.check("describe", obj{"type": typ, "identifier": "k1"}, obj{}, gpp.ClassificationRead)); integer(got["masked"], 0) != want {
			t.Fatal(typ, got)
		}
	}
	query := obj{"metrics": []obj{{"namespace": "AWS/EC2", "metric": "CPUUtilization"}}, "expressions": []obj{{"id": "e1", "expression": "AVG([m1])"}}}
	out := f.run(f.check("metrics", query, obj{}, gpp.ClassificationRead))
	if n := integer(object(object(array(out["series"])[0])["summary"])["avg"], 0); n != 15 || out["nextCursor"] == nil {
		t.Fatal(out)
	}
	query["cursor"] = out["nextCursor"]
	f.run(f.check("metrics", query, obj{}, gpp.ClassificationRead))
	for _, action := range []string{"list_metrics", "alarms"} {
		out = f.run(f.check("metrics", obj{"action": action}, obj{"allowedServices": []string{"ec2", "cloudwatch"}}, gpp.ClassificationRead))
		if integer(out["leftOut"], 0) != 1 {
			t.Fatal(out)
		}
	}
	lambda := obj{"function": "demo:live", "payload": obj{"a": 1}, "logTail": true}
	approved := f.approve(f.check("lambda_invoke", lambda, obj{}, gpp.ClassificationMutation))
	code = "different"
	if _, e := f.d.Execute(t.Context(), f.s, approved); e == nil || invokes != 0 {
		t.Fatal(e, invokes)
	}
	code = "qwerty=="
	bad = approved
	bad.PreparedState = nil
	if _, e := f.d.Execute(t.Context(), f.s, bad); e == nil || invokes != 0 {
		t.Fatal(e, invokes)
	}
	out = f.run(approved)
	if invokes != 1 || out["version"] != "7" || out["logTail"] != "log" {
		t.Fatal(out, invokes)
	}
	lambda["invocationType"] = "Event"
	delete(lambda, "logTail")
	if out = f.run(f.approve(f.check("lambda_invoke", lambda, obj{}, gpp.ClassificationMutation))); invokes != 2 || out["payloadType"] != "none" {
		t.Fatal(out)
	}
	for _, tool := range f.d.Tools {
		if !f.seen[tool] {
			t.Fatal("missing fixture", tool)
		}
	}
	test := gpp.TestParams{Connection: f.c, Limits: testLimits}
	if x := f.d.Test(t.Context(), f.s, test); !x.OK || x.Identity == "" {
		t.Fatal(x, x.Error)
	}
	if h := f.d.Health(t.Context(), f.s, test); h.State != "healthy" {
		t.Fatal(h)
	}
	sug := f.d.Suggest(t.Context(), f.s, gpp.SuggestParams{Connection: f.c, Scope: gpp.SuggestScopeService})
	if sug.Fields["/accountId"].Value != "123456789012" || sug.Fields["/accountAlias"].Value != "fixture" || len(sug.Fields["/regions"].Options) != 1 {
		t.Fatal(sug)
	}
	v, e := f.d.Describe(t.Context(), f.s, gpp.DescribeConnectionParams{Connection: f.c, Object: "ecs DescribeServices"})
	if e != nil || !strings.Contains(string(v.Value), "aws_api_read") {
		t.Fatal(string(v.Value), e)
	}
	defs, e := f.d.EndpointTools(gpp.ToolsParams{Endpoint: gpp.EndpointView{Connections: []gpp.ConnectionConfig{f.c}}}, []gpp.ToolDefinition{{InputSchema: raw(obj{"properties": obj{"region": obj{}}})}})
	if e != nil || !strings.Contains(string(defs[0].InputSchema), `"enum":["eu-central-1","eu-west-1"]`) {
		t.Fatal(defs, e)
	}
}
func TestRefusals(t *testing.T) {
	f := fixtureFor(t)
	for _, x := range []struct {
		tool string
		args obj
	}{
		{"api_read", obj{"service": "ecs", "operation": "UpdateService", "parameters": obj{"service": "demo"}}},
		{"api_change", obj{"service": "lambda", "operation": "Invoke", "parameters": obj{"FunctionName": "demo"}}},
		{"api_change", obj{"service": "dynamodb", "operation": "DeleteTable", "parameters": obj{"TableName": "demo"}}},
		{"api_read", obj{"service": "iam", "operation": "ListUsers"}},
		{"api_read", obj{"service": "ecs", "operation": "DescribeServices", "parameters": obj{"services": []string{"arn:aws:ecs:eu-west-1:123456789013:service/demo"}}}},
		{"describe", obj{"type": "AWS::SSM::Parameter"}},
		{"describe", obj{"type": "AWS::SecretsManager::Secret"}},
		{"describe", obj{"type": "Vendor::Foo::Resource"}},
		{"metrics", obj{"metrics": []obj{{"namespace": "AWS/EC2", "metric": "CPU"}}, "expressions": []obj{{"id": "e", "expression": `LAMBDA("demo")`}}}},
		{"lambda_invoke", obj{"function": "demo", "logTail": true, "invocationType": "Event"}},
		{"lambda_invoke", obj{"function": "demo", "unexpected": true}},
		{"lambda_invoke", obj{"function": "demo:prod", "qualifier": "stage"}},
	} {
		f.check(x.tool, x.args, obj{}, gpp.ClassificationDeny)
	}
	f.check("describe", obj{"type": "AWS::EC2::Instance", "identifier": "i-x"}, obj{"resources": []string{"arn:aws:ec2:*:*:instance/i-a"}}, gpp.ClassificationDeny)
	f.check("lambda_invoke", obj{"function": "demo"}, obj{"resources": []string{"arn:aws:lambda:*:*:function:demo"}}, gpp.ClassificationDeny)
	f.check("lambda_invoke", obj{"function": "arn:aws:lambda:eu-central-1:123456789012:function:demo:1"}, obj{}, gpp.ClassificationMutation)
	f.check("metrics", obj{"action": "alarms"}, obj{"allowedServices": []string{"ec2"}}, gpp.ClassificationDeny)
	f.c.Env = gpp.EnvProd
	f.check("describe", obj{"type": "AWS::EC2::Instance"}, obj{}, gpp.ClassificationDeny)
	var config obj
	_ = decode(f.c.Config, &config)
	object(config["credentials"])["roleArn"] = "arn:aws:iam::123456789012:role/read"
	f.c.Config = raw(config)
	f.check("describe", obj{"type": "AWS::EC2::Instance"}, obj{}, gpp.ClassificationRead)
	f.check("lambda_invoke", obj{"function": "demo"}, obj{}, gpp.ClassificationMutation)
}

func TestLambdaRoleAndPolicy(t *testing.T) {
	f := fixtureFor(t)
	var cfg obj
	_ = decode(f.c.Config, &cfg)
	object(cfg["credentials"])["roleArn"] = "arn:aws:iam::123456789012:role/test"
	f.c.Config = raw(cfg)
	f.c.Env = gpp.EnvProd
	const full = "arn:aws:lambda:eu-central-1:123456789012:function:billing"
	var grants []string
	f.s.DoAWS = func(q *http.Request) (*http.Response, error) {
		if q.URL.Host != "sts.eu-west-1.amazonaws.com" || q.FormValue("Action") != "AssumeRole" {
			t.Fatal(q.URL)
		}
		var policy obj
		text := q.FormValue("Policy")
		if len(text) > 2048 || decode([]byte(text), &policy) != nil {
			t.Fatal("expected restricted session")
		}
		allow := object(array(policy["Statement"])[0])
		actions, resources := texts(allow["Action"]), texts(allow["Resource"])
		if len(actions) != 1 || len(resources) != 1 {
			t.Fatal(allow)
		}
		grants = append(grants, actions[0]+" "+resources[0])
		out := reply("<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIA1234567890123456</AccessKeyId><SecretAccessKey>local-secret</SecretAccessKey><SessionToken>local-token</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>")
		out.Header.Set("Content-Type", "text/xml")
		return out, nil
	}
	f.s.Do = func(q *http.Request) (*http.Response, error) {
		if q.URL.Host != "lambda.eu-central-1.amazonaws.com" || !strings.Contains(q.Header.Get("Authorization"), "/eu-central-1/lambda/aws4_request") || q.Header.Get("X-Amz-Security-Token") != "local-token" {
			t.Fatal(q.URL)
		}
		if q.Method == "GET" && q.URL.Query().Get("Qualifier") == "live" {
			return reply(string(raw(obj{"FunctionArn": full, "CodeSha256": "deadbeef", "State": "Active", "Version": "12"}))), nil
		}
		if q.Method != "POST" || q.URL.Query().Get("Qualifier") != "12" {
			t.Fatal(q.URL)
		}
		return reply("{}"), nil
	}
	p := f.check("lambda_invoke", obj{"function": full + ":live"}, obj{"resources": []string{full + ":*"}}, gpp.ClassificationMutation)
	f.run(f.approve(p))
	read := "lambda:GetFunctionConfiguration " + full + ":live"
	write := "lambda:InvokeFunction " + full + ":12"
	if len(grants) != 3 || grants[0] != read || grants[1] != read || grants[2] != write {
		t.Fatal(grants)
	}
	p = f.check("lambda_invoke", obj{"function": full + ":live"}, obj{"resources": []string{full + ":live"}}, gpp.ClassificationMutation)
	a, e := f.d.Prepare(t.Context(), f.s, gpp.PrepareParams{Call: gpp.ToolCall{Tool: p.Tool, CallID: p.CallID, Arguments: p.Arguments}, Connection: p.Connection, Limits: p.Limits, Policy: p.Policy})
	if e != nil || a.Outcome != gpp.PreparedReject {
		t.Fatal("approved an alias outside the resolved version scope", a, e)
	}
}

func TestSecretsAndExpressionGuard(t *testing.T) {
	m, e := service("sqs")
	if e != nil {
		t.Fatal(e)
	}
	msg := obj{"Body": "do-not-show", "MessageAttributes": obj{"a": obj{"StringValue": "do-not-show"}}}
	result := obj{"Messages": []any{msg}, "link": "https://example.invalid?X-Amz-Signature=do-not-show"}
	if m.redact(m.Operations["ReceiveMessage"], result) < 3 || strings.Contains(string(raw(result)), "do-not-show") {
		t.Fatal(result)
	}
	ids := map[string]bool{"m1": true}
	for _, expr := range []string{"m1/10", "IF(m1>1,0,1)", "SUM(METRICS(\"m\"))"} {
		if !safeMath(expr, ids) {
			t.Fatal(expr)
		}
	}
	for _, expr := range []string{"LAMBDA(\"example\")", "SELECT * FROM test", "DB_PERF_INSIGHTS(m1)", "m1 + mystery", "m1 + SEARCH(m1)", "METRICS(\"Lambda\")", "SUM(\"m1\")", "m1\n"} {
		if safeMath(expr, ids) {
			t.Fatal(expr)
		}
	}
}
