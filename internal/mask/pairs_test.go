package mask

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/bits"
	"math/rand"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

func maskedTree(t *testing.T, m *Masker, in string) string {
	t.Helper()
	var v any
	d := json.NewDecoder(strings.NewReader(in))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(m.Tree(v, NewTaint(), SecretsOnly).Tree)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// A value is judged by the name its sibling field holds, as if that name were its key.
func TestPairValueJudgedBySiblingName(t *testing.T) {
	m := NewMasker(NewSecretFingerprints())
	for _, in := range []string{
		`{"name":"DB_PASSWORD","value":"do-not-show"}`,
		`{"Name":"ADMIN_PW","Value":"do-not-show"}`,
		`{"ParameterKey":"DbPassword","ParameterValue":"do-not-show"}`,
		`{"OutputKey":"DbPassword","OutputValue":"do-not-show","Description":"admin"}`,
		`{"key":"Authorization","value":"do-not-show"}`,
		`{"name":"x-api-key","values":["do-not-show"]}`,
		`{"Variable":"SMTP_TOKEN","Value":"do-not-show"}`,
		`{"name":"SECRET_KEY_BASE","value":"do-not-show"}`,
		`{"env":[{"name":"GITHUB_TOKEN","value":"do-not-show"}]}`,
	} {
		if out := maskedTree(t, m, in); strings.Contains(out, "do-not-show") || !strings.Contains(out, Mask) {
			t.Errorf("%s -> %s", in, out)
		}
	}
	for _, in := range []string{
		`{"Key":"Environment","Value":"prod"}`,
		`{"OutputKey":"BucketName","OutputValue":"logs"}`,
		`{"name":"LOG_LEVEL","value":"debug"}`,
		`{"name":"PORT","value":"8080"}`,
		`{"name":"AWS_REGION","value":"us-east-1"}`,
		`{"name":"Reset password","value":"clicked"}`,
		`{"name":"password_min_length","value":"12"}`,
		`{"name":"next_page_token","value":"opaque-cursor"}`,
		`{"name":"API_TOKEN","valueFrom":{"secretKeyRef":{"name":"db","key":"token"}}}`,
		`{"Key":"TokenRotation","Value":"enabled"}`,
		`{"name":"GPU_PW","value":250}`,
	} {
		if out := maskedTree(t, m, in); strings.Contains(out, Mask) {
			t.Errorf("ordinary pair masked: %s -> %s", in, out)
		}
	}
}

// "pw" names a password as "pass" does, for text only: a number under gpu_pw is a measure.
func TestPWNamesHoldTextPasswords(t *testing.T) {
	for _, k := range []string{"ADMIN_PW", "db-pw", "pw", "Smtp_Pw"} {
		if !isPWName(k) || IsSensitiveKey(k) {
			t.Error(k)
		}
	}
	for _, k := range []string{"pwm", "pw_reset_url", "spw", "pwd_changed_at", "w"} {
		if isPWName(k) {
			t.Error(k)
		}
	}
	m := NewMasker(NewSecretFingerprints())
	out := maskedTree(t, m, `{"ADMIN_PW":"do-not-show","db-pw":"do-not-show","gpu_pw":250,"max_pw":12.5,"pw":true}`)
	if strings.Contains(out, "do-not-show") || !strings.Contains(out, `"gpu_pw":250`) || !strings.Contains(out, `"max_pw":12.5`) || !strings.Contains(out, `"pw":true`) {
		t.Fatal(out)
	}
}

// Rails keeps its signing secret in secret_key_base.
func TestSecretKeyBaseIsSecret(t *testing.T) {
	for _, k := range []string{"SECRET_KEY_BASE", "secret_key_base", "secretKeyBase"} {
		if !IsSensitiveKey(k) {
			t.Error(k)
		}
	}
	m := NewMasker(NewSecretFingerprints())
	for _, in := range []string{"SECRET_KEY_BASE=abc123def456", "  secret_key_base: abc123def456"} {
		if res := m.Text(in, NewTaint(), SecretsOnly); strings.Contains(res.Text, "abc123def456") {
			t.Error(in, res.Text)
		}
	}
}

// Environment lists hold "NAME=VALUE" strings: a secret name hides the whole value, spaces too.
func TestEnvListEntries(t *testing.T) {
	m := NewMasker(NewSecretFingerprints())
	out := maskedTree(t, m, `{"Config":{"Env":["NODE_ENV=production","API_TOKEN=correct horse battery","JAVA_OPTS=-Xmx1g -Dfoo=bar","SECRET_KEY_BASE=do-not-show"]},"steps":[{"env":["ADMIN_PW=do-not-show"]}],"buildEnvVars":["db-pw=do not show"],"environment":["MODE=a=b"]}`)
	for _, want := range []string{`"NODE_ENV=production"`, `"API_TOKEN=‹masked›"`, `"JAVA_OPTS=-Xmx1g -Dfoo=bar"`, `"SECRET_KEY_BASE=‹masked›"`, `"ADMIN_PW=‹masked›"`, `"db-pw=‹masked›"`, `"MODE=a=b"`} {
		if !strings.Contains(out, want) {
			t.Error(want, out)
		}
	}
	// A query string and prose are not entries of a variable.
	if out := maskedTree(t, m, `{"env":["q=1&page=2","my token=abc"],"query":"a=b"}`); out != `{"env":["q=1\u0026page=2","my token=abc"],"query":"a=b"}` {
		t.Error(out)
	}
}

// An assignment of a secret-named variable hides its value in the forms shells, .env files,
// Dockerfiles, systemd units and command lines use.
func TestEnvAssignmentForms(t *testing.T) {
	m := NewMasker(NewSecretFingerprints())
	for _, tc := range []struct{ in, want string }{
		{"SLACK_BOT_TOKEN=s1ackb0t", "SLACK_BOT_TOKEN=‹masked›"},
		{"export API_TOKEN='a b c'", "export API_TOKEN='‹masked›'"},
		{"DB_HOST=db\nSESSION_COOKIE=c00kie\nPORT=5432\n", "DB_HOST=db\nSESSION_COOKIE=‹masked›\nPORT=5432\n"},
		{"  app.secret_key = d3v-k3y", "  app.secret_key = ‹masked›"},
		{"SECRET_KEY=django-insecure-abc", "SECRET_KEY=‹masked›"},
		{"API_TOKEN=abc123 curl -s https://api.example.com", "API_TOKEN=‹masked› curl -s https://api.example.com"},
		{"- API_TOKEN=abc123", "- API_TOKEN=‹masked›"},
		{`API_TOKEN="a b"; echo ok`, `API_TOKEN="‹masked›"; echo ok`},
		{"ENV SIGNING_KEY=abc123 MODE=prod", "ENV SIGNING_KEY=‹masked› MODE=prod"},
		{"env API_TOKEN=abc123 ./run", "env API_TOKEN=‹masked› ./run"},
		{"ARG GITHUB_TOKEN=abc123", "ARG GITHUB_TOKEN=‹masked›"},
		{"Environment=MODE=prod API_TOKEN=abc123", "Environment=MODE=prod API_TOKEN=‹masked›"},
		{`Environment="API_TOKEN=a b" MODE=prod`, `Environment="API_TOKEN=‹masked›" MODE=prod`},
		{"set API_TOKEN=abc123", "set API_TOKEN=‹masked›"},
		{"SET API_TOKEN=abc123", "SET API_TOKEN=‹masked›"},
		{"docker run --rm -e API_TOKEN=abc123 app", "docker run --rm -e API_TOKEN=‹masked› app"},
		{"docker run --env API_TOKEN=abc123 app", "docker run --env API_TOKEN=‹masked› app"},
		{"docker run --env=API_TOKEN=abc123 app", "docker run --env=API_TOKEN=‹masked› app"},
		{"cd /app; API_TOKEN=abc123 ./run", "cd /app; API_TOKEN=‹masked› ./run"},
		{"make && API_TOKEN=abc123 ./run", "make && API_TOKEN=‹masked› ./run"},
		{"cat in | API_TOKEN=abc123 ./run", "cat in | API_TOKEN=‹masked› ./run"},
		{"MODE=1\x00API_TOKEN=abc123\x00", "MODE=1\x00API_TOKEN=‹masked›\x00"},
		{"API_TOKEN=abc123&user=bob", "API_TOKEN=‹masked›&user=bob"},
		{"API_TOKEN=a&b", "API_TOKEN=‹masked›"},
		{"MODE=1 API_TOKEN=abc123 ./run", "MODE=1 API_TOKEN=‹masked› ./run"},
		{`"Env":["PATH=/bin","API_TOKEN=abc123"]`, `"Env":["PATH=/bin","API_TOKEN=‹masked›"]`},
		{`  "API_TOKEN=abc123",`, `  "API_TOKEN=‹masked›",`},
		{"db-pw=hunter22", "db-pw=‹masked›"},
		{"API_TOKEN=$OTHER", "API_TOKEN=‹masked›"},
		{"SIGNING_KEY = 'quoted'", "SIGNING_KEY = '‹masked›'"},
		{"API_TOKEN = \"x\" # not a call", "API_TOKEN = \"‹masked›\" # not a call"},
		{"API_TOKEN = null-s3cr3t", "API_TOKEN = ‹masked›"},
		// A pattern rule that matches only the start of a value leaves the rest to this rule.
		{"API_TOKEN=AKIAIOSFODNN7EXAMPLE:hunter2xx", "API_TOKEN=‹masked›"},
		{`API_TOKEN="AKIAIOSFODNN7EXAMPLE:hunter2xx"`, `API_TOKEN="‹masked›"`},
		{"SESSION_COOKIE=sid=" + testJWT + "|hunter2xx", "SESSION_COOKIE=‹masked›"},
		// A keyword argument keeps the "," after it; a ")" stays part of a value.
		{"    credentials=creds,", "    credentials=‹masked›,"},
		{"    API_TOKEN=s3cr3t),", "    API_TOKEN=‹masked›,"},
		{"API_TOKEN=Pa55word)", "API_TOKEN=‹masked›"},
		{"API_TOKEN=Pa(ss", "API_TOKEN=‹masked›"},
		{"API_TOKEN=abc(1)x", "API_TOKEN=‹masked›"},
		{"API_TOKEN=1abc()", "API_TOKEN=‹masked›"},
		{"API_TOKEN=a-b()", "API_TOKEN=‹masked›"},
		{"API_TOKEN = abc123,", "API_TOKEN = ‹masked›,"},
		// Build arguments, commands that set variables and PowerShell.
		{"docker build --build-arg NPM_TOKEN=abc123xyz .", "docker build --build-arg NPM_TOKEN=‹masked› ."},
		{"docker build --build-arg=NPM_TOKEN=abc123xyz .", "docker build --build-arg=NPM_TOKEN=‹masked› ."},
		{"kubectl set env deploy/web SESSION_COOKIE=c00kie-v4lue", "kubectl set env deploy/web SESSION_COOKIE=‹masked›"},
		{"kubectl set env deploy/web -c app MODE=prod API_TOKEN=abc123xyz", "kubectl set env deploy/web -c app MODE=prod API_TOKEN=‹masked›"},
		{"kubectl set env deploy/web --env=API_TOKEN=abc123xyz", "kubectl set env deploy/web --env=API_TOKEN=‹masked›"},
		{"heroku config:set API_TOKEN=abc123xyz", "heroku config:set API_TOKEN=‹masked›"},
		{"heroku config:set -a app API_TOKEN=abc123xyz; echo done", "heroku config:set -a app API_TOKEN=‹masked›; echo done"},
		{"fly secrets set API_TOKEN=abc123xyz", "fly secrets set API_TOKEN=‹masked›"},
		{"config:set API_TOKEN=abc123xyz", "config:set API_TOKEN=‹masked›"},
		{`$env:API_TOKEN = "abc123xyz"`, `$env:API_TOKEN = "‹masked›"`},
		{`PS C:\> $Env:API_TOKEN="abc123xyz"`, `PS C:\> $Env:API_TOKEN="‹masked›"`},
		// A value with brackets that another rule masks in part is masked whole; at the margin,
		// after "export" or "- ", a call-shaped value is a value.
		{"DB_PASSWORD=Pa(ss&word1x)", "DB_PASSWORD=‹masked›"},
		{"API_KEY=k3y(9f&Zq7!vR)", "API_KEY=‹masked›"},
		{"SECRET_KEY=rwk2wuzr_82ky(h8lxwze$cv0f8%ozp^0vig84#^vxsh&rx&d)", "SECRET_KEY=‹masked›"},
		{"      - SECRET_KEY=j(apejep$@bmc_+q(fenj^eepiuhz855)46$91jmp1!=+wb=k)", "      - SECRET_KEY=‹masked›"},
		{"export STRIPE_SECRET_KEY=gF(0jmh/::>'k-seXMe)", "export STRIPE_SECRET_KEY=‹masked›"},
		{"GITHUB_TOKEN=Pa55(w0rd))", "GITHUB_TOKEN=‹masked›"},
		{"GITHUB_TOKEN=get_token()", "GITHUB_TOKEN=‹masked›"},
		{"export API_TOKEN=get_token()", "export API_TOKEN=‹masked›"},
		{"    SECRET_KEY=rwk2wuzr_82ky(h8lxwze$cv0f8%ozp^0vig84#^vxsh&rx&d)", "    SECRET_KEY=‹masked›"},
		// On an indented line a call left open must go on past a blank or the line's end,
		// with a name that reads as code.
		{"    API_TOKEN=Ab(c; echo x", "    API_TOKEN=‹masked›; echo x"},
		{"    API_TOKEN=CfaWTWtWH6_(", "    API_TOKEN=‹masked›"},
		{"    API_TOKEN=ab(c,d", "    API_TOKEN=‹masked›"},
		{"    API_TOKEN=x(1)y", "    API_TOKEN=‹masked›"},
		{"    API_TOKEN=a.b", "    API_TOKEN=‹masked›"},
		{"    api_key=vault.read('kv/app')['data']['key'],", "    api_key=‹masked›,"},
		{"    SECRET_KEY=aq(&&rest", "    SECRET_KEY=‹masked›&&rest"},
		{"    api_token=get_token('AKIAIOSFODNN7EXAMPLE'),", "    api_token=‹masked›,"},
		{"API_TOKEN = get_token('AKIAIOSFODNN7EXAMPLE')", "API_TOKEN = ‹masked›"},
		{"cd /app; API_TOKEN=get_token()", "cd /app; API_TOKEN=‹masked›"},
		{"cd /app;  API_TOKEN=get_token()", "cd /app;  API_TOKEN=‹masked›"},
		{"    export API_TOKEN=get_token()", "    export API_TOKEN=‹masked›"},
		{"  Environment=API_TOKEN=get_token()", "  Environment=API_TOKEN=‹masked›"},
		// On an indented line an upper-case name is an environment variable, as in an .env
		// file inside a YAML block or a shell if body, not a keyword argument: its value is
		// masked whatever it holds, from its first character.
		{"    SECRET_KEY=Winter[2023]", "    SECRET_KEY=‹masked›"},
		{"    GITHUB_TOKEN=Pa55(w0rd)", "    GITHUB_TOKEN=‹masked›"},
		{"    SLACK_BOT_TOKEN=letmein[1]", "    SLACK_BOT_TOKEN=‹masked›"},
		{"  NPM_TOKEN=hunter(2) npm publish", "  NPM_TOKEN=‹masked› npm publish"},
		{"    SECRET_KEY=MyPass(", "    SECRET_KEY=‹masked›"},
		{"    API_TOKEN=os.environ[", "    API_TOKEN=‹masked›"},
		{"data:\n  .env: |\n    SECRET_KEY=Winter[2023]\n    LOG_LEVEL=debug", "data:\n  .env: |\n    SECRET_KEY=‹masked›\n    LOG_LEVEL=debug"},
		{"    SECRET_KEY==cqf4q8p6dixnj0", "    SECRET_KEY=‹masked›"},
		{"\tAPI_TOKEN=>B_^=6id ./deploy.sh", "\tAPI_TOKEN=‹masked› ./deploy.sh"},
		{"    API_TOKEN=&&k3y-v4lue", "    API_TOKEN=‹masked›"},
		// A lower-case name is a keyword argument only on an indented line, and a quoted
		// NAME=VALUE entry, as docker inspect prints them, is an assignment wherever it stands.
		{"api_token=Summer(2024)", "api_token=‹masked›"},
		{`                "api_token==abc123xyz",`, `                "api_token=‹masked›",`},
		// A keyword argument left open after a "," must hold a quote or an "="; an attribute
		// may follow a call or an index only when the name called reads as code.
		{"    secret_key=abc(d,", "    secret_key=‹masked›,"},
		{"    api_token=Cr31[Vx,", "    api_token=‹masked›,"},
		{"    session_cookie=z(JiuOR,", "    session_cookie=‹masked›,"},
		{"    token=get_token(scope,", "    token=‹masked›,"},
		{"    secret_key=Ab(c=d", "    secret_key=‹masked›"},
		{"    secret_key=abc(d, x y z", "    secret_key=‹masked›, x y z"},
		{"    secret_key=abc(d, x$y)", "    secret_key=‹masked›, x$y)"},
		{"    secret_key=abc(d, 'x)", "    secret_key=‹masked›, 'x)"},
		{"    secret_key=YU[P4].m", "    secret_key=‹masked›"},
		{"    token=(b, c),", "    token=‹masked›, c),"},
		{"    token=get_token(a b)", "    token=‹masked› b)"},
		{"    api_token=AWS4Auth(a).x,", "    api_token=‹masked›,"},
		// "}" ends a PowerShell statement as ";" does.
		{"if ($ci) { $env:API_TOKEN = abc123xyz }", "if ($ci) { $env:API_TOKEN = ‹masked› }"},
		{"if ($ci) { $env:API_TOKEN = 'abc123xyz' }", "if ($ci) { $env:API_TOKEN = '‹masked›' }"},
		// Where only an assignment can stand, a secret-named variable's value starts right after
		// its "=", whatever character comes next.
		{"SECRET_KEY==cqf=4q*^4p6dixnj0#4#b2l)#qv*oajfs*ha8l5*=gw^d-4rf", "SECRET_KEY=‹masked›"},
		{"export SECRET_KEY==cqf4qp6dixnj0b2l", "export SECRET_KEY=‹masked›"},
		{"      - SECRET_KEY==cqf4qp6dixnj0b2l", "      - SECRET_KEY=‹masked›"},
		{"GITHUB_TOKEN=>abc123xyz", "GITHUB_TOKEN=‹masked›"},
		{"docker run -e API_TOKEN==abc123xyz app", "docker run -e API_TOKEN=‹masked› app"},
		{`            "SECRET_KEY==cqf4qp6dixnj0b2l",`, `            "SECRET_KEY=‹masked›",`},
		{"SECRET_KEY=&&k3y-v4lue", "SECRET_KEY=‹masked›"},
		{"SECRET_KEY=&kdfk_=k4qh+a+g7i9", "SECRET_KEY=‹masked›"},
		{"a=&token=s3cr3t-v4lue", "a=&token=‹masked›"},
		// PowerShell literals: a quoted string, or a single word alone in its statement.
		{"$env:API_TOKEN = 'abc123xyz'", "$env:API_TOKEN = '‹masked›'"},
		{"$env:API_TOKEN = abc123xyz", "$env:API_TOKEN = ‹masked›"},
		{"$env:API_TOKEN = abc123xyz # set", "$env:API_TOKEN = ‹masked› # set"},
		{"$env:API_TOKEN = abc123xyz; echo hi", "$env:API_TOKEN = ‹masked›; echo hi"},
		{"$env:API_TOKEN=abc123xyz", "$env:API_TOKEN=‹masked›"},
		{"$env:API_TOKEN = abc123xyz\r\nnext", "$env:API_TOKEN = ‹masked›\r\nnext"},
		// Other commands that set secrets.
		{"kubectl create secret generic app --from-literal=API_TOKEN=abc123xyz", "kubectl create secret generic app --from-literal=API_TOKEN=‹masked›"},
		{"kubectl create secret generic app --from-literal API_TOKEN=abc123xyz", "kubectl create secret generic app --from-literal API_TOKEN=‹masked›"},
		{"kubectl create secret generic app --from-literal=username=admin --from-literal=API_TOKEN=abc123xyz", "kubectl create secret generic app --from-literal=username=admin --from-literal=API_TOKEN=‹masked›"},
		{"gcloud run deploy svc --set-env-vars API_TOKEN=abc123xyz", "gcloud run deploy svc --set-env-vars API_TOKEN=‹masked›"},
		{"gcloud run deploy svc --set-env-vars=API_TOKEN=abc123xyz,LOG=1", "gcloud run deploy svc --set-env-vars=API_TOKEN=‹masked›,LOG=1"},
		{"gcloud run deploy svc --set-env-vars=LOG_LEVEL=debug,API_TOKEN=abc123xyz", "gcloud run deploy svc --set-env-vars=LOG_LEVEL=debug,API_TOKEN=‹masked›"},
		{`gcloud run deploy svc --set-env-vars "LOG_LEVEL=debug,API_TOKEN=abc123xyz"`, `gcloud run deploy svc --set-env-vars "LOG_LEVEL=debug,API_TOKEN=‹masked›"`},
		{`gcloud run deploy svc --set-env-vars "API_TOKEN=abc123xyz,LOG=1"`, `gcloud run deploy svc --set-env-vars "API_TOKEN=‹masked›,LOG=1"`},
		{"gcloud run services update svc --update-env-vars SESSION_COOKIE=c00kie", "gcloud run services update svc --update-env-vars SESSION_COOKIE=‹masked›"},
		{"gcloud run services update svc --update-env-vars=A=1,SESSION_COOKIE=c00kie", "gcloud run services update svc --update-env-vars=A=1,SESSION_COOKIE=‹masked›"},
		{"az webapp config appsettings set -g rg -n app --settings API_TOKEN=abc123xyz", "az webapp config appsettings set -g rg -n app --settings API_TOKEN=‹masked›"},
		{`az functionapp config appsettings set --settings "API_TOKEN=abc123xyz"`, `az functionapp config appsettings set --settings "API_TOKEN=‹masked›"`},
		{"az webapp config appsettings set --settings A=1 API_TOKEN=abc123xyz", "az webapp config appsettings set --settings A=1 API_TOKEN=‹masked›"},
		{"systemctl set-environment API_TOKEN=abc123xyz", "systemctl set-environment API_TOKEN=‹masked›"},
		{"systemctl --user set-environment MODE=1 API_TOKEN=abc123xyz", "systemctl --user set-environment MODE=1 API_TOKEN=‹masked›"},
		{"railway variables set API_TOKEN=abc123xyz", "railway variables set API_TOKEN=‹masked›"},
		{`railway variables --set "API_TOKEN=abc123xyz"`, `railway variables --set "API_TOKEN=‹masked›"`},
		{"helm install app chart --set env.API_TOKEN=abc123xyz", "helm install app chart --set env.API_TOKEN=‹masked›"},
		{"helm install app chart --set image.tag=1.2,env.API_TOKEN=abc123xyz", "helm install app chart --set image.tag=1.2,env.API_TOKEN=‹masked›"},
		{"helm install app chart --set-string env.API_TOKEN=123456", "helm install app chart --set-string env.API_TOKEN=‹masked›"},
		{"terraform apply -var api_token=abc123xyz", "terraform apply -var api_token=‹masked›"},
		{"terraform apply -var=api_token=abc123xyz", "terraform apply -var=api_token=‹masked›"},
		{"az webapp config appsettings set --settings=API_TOKEN=abc123xyz", "az webapp config appsettings set --settings=API_TOKEN=‹masked›"},
		{"helm install app chart --set=env.API_TOKEN=abc123xyz", "helm install app chart --set=env.API_TOKEN=‹masked›"},
		{"helm install app chart --set-string=env.API_TOKEN=123456", "helm install app chart --set-string=env.API_TOKEN=‹masked›"},
		{"helm install app chart --set a=1,db-pw=s3cr3t", "helm install app chart --set a=1,db-pw=‹masked›"},
		{`gcloud run deploy svc --set-env-vars=LOG="a b",API_TOKEN=abc123xyz`, `gcloud run deploy svc --set-env-vars=LOG="a b",API_TOKEN=‹masked›`},
		// Only a flag's list splits at "," before NAME=, and only before a name.
		{"gcloud run deploy svc --set-env-vars=API_TOKEN=a,=b,1B=2,LOG", "gcloud run deploy svc --set-env-vars=API_TOKEN=‹masked›"},
		{"API_TOKEN=abc,LOG=1", "API_TOKEN=‹masked›"},
		{`export API_TOKEN="a,b=c"`, `export API_TOKEN="‹masked›"`},
		// vault kv put and patch, aws lambda's --environment, az --secrets.
		{"vault kv put secret/app api_token=abc123xyz", "vault kv put secret/app api_token=‹masked›"},
		{"vault kv put -mount=secret app SESSION_COOKIE=c00kie", "vault kv put -mount=secret app SESSION_COOKIE=‹masked›"},
		{"vault kv patch -mount=secret app ttl=30m api_token=abc123xyz", "vault kv patch -mount=secret app ttl=30m api_token=‹masked›"},
		{"kv put secret/app api_token=abc123xyz", "kv put secret/app api_token=‹masked›"},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN=abc123xyz,LOG=1}"`,
			`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN=‹masked›,LOG=1}"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={LOG=1,API_TOKEN=abc123xyz}"`,
			`aws lambda update-function-configuration --function-name f --environment "Variables={LOG=1,API_TOKEN=‹masked›}"`},
		{"aws lambda create-function --function-name f --environment Variables={API_TOKEN=abc123xyz}",
			"aws lambda create-function --function-name f --environment Variables={API_TOKEN=‹masked›}"},
		{"aws lambda create-function --environment=Variables={LOG=1,API_TOKEN=abc123xyz} --timeout 5",
			"aws lambda create-function --environment=Variables={LOG=1,API_TOKEN=‹masked›} --timeout 5"},
		{"aws lambda create-function --environment 'Variables={LOG=1,API_TOKEN=abc123xyz}'", "aws lambda create-function --environment 'Variables={LOG=1,API_TOKEN=‹masked›}'"},
		{`aws lambda create-function --environment "Variables={LOG=1,API_TOKEN=abc 123}"`, `aws lambda create-function --environment "Variables={LOG=1,API_TOKEN=‹masked›}"`},
		{`aws lambda create-function --environment "Variables={LOG=1,API_TOKEN=AKIAIOSFODNN7EXAMPLE:hunter2xx}"`, `aws lambda create-function --environment "Variables={LOG=1,API_TOKEN=‹masked›}"`},
		{"API_TOKEN=ab}cd", "API_TOKEN=‹masked›"},
		// aws lambda's shorthand allows blanks after "{" and "," and before "," and "}".
		{`aws lambda update-function-configuration --function-name f --environment "Variables={LOG=1, API_TOKEN=abc123xyz}"`,
			`aws lambda update-function-configuration --function-name f --environment "Variables={LOG=1, API_TOKEN=‹masked›}"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={ API_TOKEN=abc123xyz }"`,
			`aws lambda update-function-configuration --function-name f --environment "Variables={ API_TOKEN=‹masked› }"`},
		{`aws lambda create-function --environment 'Variables={API_TOKEN=abc123xyz, LOG=1}'`, `aws lambda create-function --environment 'Variables={API_TOKEN=‹masked›, LOG=1}'`},
		{"aws lambda create-function --environment Variables={ API_TOKEN=abc123xyz }", "aws lambda create-function --environment Variables={ API_TOKEN=‹masked› }"},
		{`aws lambda create-function --environment "Variables={API_TOKEN=abc 123 , LOG=1}"`, `aws lambda create-function --environment "Variables={API_TOKEN=‹masked› , LOG=1}"`},
		{"aws lambda create-function --environment 'Variables={LOG=1,API_TOKEN=abc123xyz\t}'", "aws lambda create-function --environment 'Variables={LOG=1,API_TOKEN=‹masked›\t}'"},
		{"aws lambda create-function --environment \"Variables={API_TOKEN=abc123xyz,  LOG=1,\tDB_HOST=db}\"",
			"aws lambda create-function --environment \"Variables={API_TOKEN=‹masked›,  LOG=1,\tDB_HOST=db}\""},
		{`gcloud run deploy svc --set-env-vars "LOG=1, API_TOKEN=abc123xyz"`, `gcloud run deploy svc --set-env-vars "LOG=1, API_TOKEN=‹masked›"`},
		// It allows blanks around each "=" and before "{" too, and reads a value in quotes of its
		// own up to the quote that closes it, a "," inside included.
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN = abc123xyz}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN = ‹masked›}"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={LOG=1, API_TOKEN =abc123xyz}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={LOG=1, API_TOKEN =‹masked›}"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables= {API_TOKEN=abc123xyz}"`, `aws lambda update-function-configuration --function-name f --environment "Variables= {API_TOKEN=‹masked›}"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables = {API_TOKEN=abc123xyz}"`, `aws lambda update-function-configuration --function-name f --environment "Variables = {API_TOKEN=‹masked›}"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN = abc123xyz , LOG=1}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN = ‹masked› , LOG=1}"`},
		{"aws lambda create-function --environment Variables = {LOG=1,API_TOKEN=abc123xyz}", "aws lambda create-function --environment Variables = {LOG=1,API_TOKEN=‹masked›}"},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN='abc123, LOG=1'}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN='‹masked›'}"`},
		{`aws lambda update-function-configuration --function-name f --environment 'Variables={API_TOKEN="abc123, LOG=1"}'`, `aws lambda update-function-configuration --function-name f --environment 'Variables={API_TOKEN="‹masked›"}'`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN='abc123', LOG=1}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN='‹masked›', LOG=1}"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={LOG=1, API_TOKEN = 'a b,c'}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={LOG=1, API_TOKEN = '‹masked›'}"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN='a, b' , DB_TOKEN=xyz123}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN='‹masked›' , DB_TOKEN=‹masked›}"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN ==abc123xyz}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN =‹masked›}"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN = Pa55(w0rd)}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN = ‹masked›}"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN = get_token()}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN = ‹masked›}"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={LOG = 1, API_TOKEN=abc123xyz}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={LOG = 1, API_TOKEN=‹masked›}"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN='x, y', DB_TOKEN=abc 123}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN='‹masked›', DB_TOKEN=‹masked›}"`},
		// A shell script escapes the flag's quote to quote a value: the shell passes \" on as ".
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN=\"9qca61m8, MZS=p8w7qo6m\"}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN=\"‹masked›\"}"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN=\"abc, LOG=1\", LOG=1}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN=\"‹masked›\", LOG=1}"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN=\"abc, X=1\",DB_TOKEN=xyz}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN=\"‹masked›\",DB_TOKEN=‹masked›}"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={LOG=1, API_TOKEN = \"a, B=1\" }"`, `aws lambda update-function-configuration --function-name f --environment "Variables={LOG=1, API_TOKEN = \"‹masked›\" }"`},
		{`aws lambda update-function-configuration --function-name f --environment 'Variables={API_TOKEN=\'abc, X=1\'}'`, `aws lambda update-function-configuration --function-name f --environment 'Variables={API_TOKEN=\'‹masked›\'}'`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN=\"abc, LOG=1}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN=‹masked›, LOG=1}"`},
		{"aws lambda create-function --environment Variables={LOG=1,API_TOKEN =abc123xyz}", "aws lambda create-function --environment Variables={LOG=1,API_TOKEN =‹masked›}"},
		// A quote left open is no value's own, nor one the list does not end or go on after:
		// the value ends as before, a password that starts with a quote among them.
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN='g'iEn8s5(N^w'}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN=‹masked›}"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN='X'?P!4pF*pA, LOG=1}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN=‹masked›, LOG=1}"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN='ab',xyz'}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN=‹masked›}"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN='ab'  }"`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN='‹masked›'  }"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN='abc123'`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN='‹masked›'`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN=''}abc123'}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN=‹masked›}abc123'}"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN='', LOG=1}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN=‹masked›, LOG=1}"`},
		{"aws lambda create-function --environment Variables={API_TOKEN='abc123}", "aws lambda create-function --environment Variables={API_TOKEN='‹masked›}"},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN='abc123}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN=‹masked›}"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN='abc, LOG=1}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN=‹masked›, LOG=1}"`},
		{`aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN='ab" --x 'c'}"`, `aws lambda update-function-configuration --function-name f --environment "Variables={API_TOKEN=‹masked›" --x 'c'}"`},
		// Elsewhere a quoted value keeps its blanks.
		{`gcloud run deploy svc --set-env-vars "API_TOKEN=abc123xyz , LOG=1"`, `gcloud run deploy svc --set-env-vars "API_TOKEN=‹masked›, LOG=1"`},
		{`export API_TOKEN="abc123xyz "`, `export API_TOKEN="‹masked›"`},
		// A name with a "." or a "-" is no Python identifier: on an indented line it is the key
		// of a properties file, not a keyword argument, whatever its value looks like.
		{"    app.api-token=hunter(2)", "    app.api-token=‹masked›"},
		{"    api-token=Summer(2024)", "    api-token=‹masked›"},
		{"    app.token=hunter(2)", "    app.token=‹masked›"},
		// Only on an indented line, outside quotes, may "==" after such a name compare, and
		// never after an environment variable's name.
		{"    API_TOKEN==abc123", "    API_TOKEN=‹masked›"},
		{"    SECRET_KEY==abc123)", "    SECRET_KEY=‹masked›"},
		{"    app.api-token==abc123", "    app.api-token=‹masked›"},
		{"    api-token==abc123)", "    api-token=‹masked›"},
		{"app.token==abc123xyz", "app.token=‹masked›"},
		// An operand that ends the line is a value: code goes on after a comparison.
		{"        self.token==0", "        self.token=‹masked›"},
		{"    self.token==nX50Q6US3CdNIqwT", "    self.token=‹masked›"},
		{"    apiToken===expected", "    apiToken=‹masked›"},
		{"    APP.TOKEN==abc123 ", "    APP.TOKEN=‹masked› "},
		{"    self.token=='x'\r\nnext", "    self.token=‹masked›\r\nnext"},
		{"app.token==abc123 xyz", "app.token=‹masked› xyz"},
		{`    "app.token==abc123 xyz"`, `    "app.token=‹masked›"`},
		// Nor is a name with an upper-case letter a keyword argument as PEP 8 writes them.
		{"    Api_Token=Winter[2023]", "    Api_Token=‹masked›"},
		{"    apiToken=Summer(2024)", "    apiToken=‹masked›"},
		{"    SecretString=Pa55(w0rd)", "    SecretString=‹masked›"},
		// A call left open at a "," closes later only when Python's argument syntax comes before
		// its bracket: no argument starts with another operator or ends with one, and "&&", "||",
		// "|" and ">" join shell commands.
		{"    token=Happy(world, >)", "    token=‹masked›, >)"},
		{"    token=Abc(def, *ghi!)", "    token=‹masked›, *ghi!)"},
		{"    api_token=Sunny(day, 42!)", "    api_token=‹masked›, 42!)"},
		{"    secret_key=Blue(sky, ~~)", "    secret_key=‹masked›, ~~)"},
		{"    token=Summer(you, @home)", "    token=‹masked›, @home)"},
		{"    token=Love(me, :)", "    token=‹masked›, :)"},
		{"    token=Good(night, **)", "    token=‹masked›, **)"},
		{"    token=Pass(word, <3)", "    token=‹masked›, <3)"},
		{"    token=Dragon(fly, 1 +, 2)", "    token=‹masked›, 1 +, 2)"},
		{"    token=Abc(def, x && y)", "    token=‹masked›, x && y)"},
		{"    token=Abc(def, x || y)", "    token=‹masked›, x || y)"},
		{"    token=Abc(def, x > out)", "    token=‹masked›, x > out)"},
		{"    token=Abc(def, x | tee log)", "    token=‹masked›, x | tee log)"},
		// Nor does an operator follow another outside Python's two-byte operators, "!" stand
		// before anything but "=", or ":" stand in "(…)" outside ":=" and a lambda.
		{"    token=Summer(world, me!too)", "    token=‹masked›, me!too)"},
		{"    token=Love(me, x !y)", "    token=‹masked›, x !y)"},
		{"    api_token=Winter(you, a:b)", "    api_token=‹masked›, a:b)"},
		{"    secret_key=Hello(x, a :b)", "    secret_key=‹masked›, a :b)"},
		{"    token=Pass(word, x=:y)", "    token=‹masked›, x=:y)"},
		{"    token=Good(night, a^^b)", "    token=‹masked›, a^^b)"},
		{"    token=Happy(home, x%%y)", "    token=‹masked›, x%%y)"},
		{"    token=Secret(life, x@@y)", "    token=‹masked›, x@@y)"},
		{"    token=Love(me, me~too)", "    token=‹masked›, me~too)"},
		{"    token=Dragon(fly, x===y)", "    token=‹masked›, x===y)"},
		{"    token=Monkey(123, lambda: 0: 1)", "    token=‹masked›, lambda: 0: 1)"},
		{"    token=Monkey(123, lambdas: 1)", "    token=‹masked›, lambdas: 1)"},
		// PowerShell words shaped like commands that are none: no approved verb, no noun, or a
		// noun of other characters.
		{"$env:API_TOKEN = Abc-Def1", "$env:API_TOKEN = ‹masked›"},
		{"$env:API_TOKEN = Get-", "$env:API_TOKEN = ‹masked›"},
		{"$env:API_TOKEN = Get-1x", "$env:API_TOKEN = ‹masked›"},
		{"$env:API_TOKEN = Get-To_ken", "$env:API_TOKEN = ‹masked›"},
		{"$env:API_TOKEN = Get-Token-2", "$env:API_TOKEN = ‹masked›"},
		{"if ($ci) { $env:API_TOKEN = s3cr3t-v4lue }", "if ($ci) { $env:API_TOKEN = ‹masked› }"},
		{"az containerapp secret set -n app -g rg --secrets api-token=abc123xyz", "az containerapp secret set -n app -g rg --secrets api-token=‹masked›"},
		{`az containerapp create -n app --secrets "api-token=abc 123" "other=x" db-pw=hunter22`, `az containerapp create -n app --secrets "api-token=‹masked›" "other=x" db-pw=‹masked›`},
		{"az containerapp secret set --secrets=api-token=abc123xyz", "az containerapp secret set --secrets=api-token=‹masked›"},
		// helm reads "\," as a comma of the value and the shell "\ " as a blank of it.
		{`helm install app chart --set env.API_TOKEN=abc\,def=ghi,replicas=3`, "helm install app chart --set env.API_TOKEN=‹masked›,replicas=3"},
		{`helm install app chart --set env.API_TOKEN=abc\ def`, "helm install app chart --set env.API_TOKEN=‹masked›"},
		{`helm install app chart --set a=x\,API_TOKEN=s3cr3t`, `helm install app chart --set a=x\,API_TOKEN=‹masked›`},
		{"helm install app chart --set env.API_TOKEN=abc\\\r\nnext", "helm install app chart --set env.API_TOKEN=‹masked›\r\nnext"},
		{"helm install app chart --set env.API_TOKEN=abc\\", "helm install app chart --set env.API_TOKEN=‹masked›"},
		// Outside a list a backslash escapes nothing: cmd.exe keeps it in the value.
		{`set API_TOKEN=C:\keys\ & echo done`, "set API_TOKEN=‹masked› & echo done"},
	} {
		res := m.Text(tc.in, NewTaint(), SecretsOnly)
		if res.Text != tc.want || res.Outcome.ByRule["env-assignment"] == 0 {
			t.Errorf("%q -> %q %v, want %q", tc.in, res.Text, res.Outcome.ByRule, tc.want)
		}
	}
	for _, in := range []string{
		"LOG_LEVEL=debug", "PORT=8080", "AWS_REGION=us-east-1", "tokens=5", "token == null",
		"if token=='x' then", "https://example.com/cb?token=abc", "export PATH=/usr/bin:/bin",
		"password_min_length=12", "SECRET_ROTATION_DAYS=30", "MAX_TOKENS=4096", "a = token == b",
		"account_key = 9e107d9d372bb6826bd81d3542a419d6", "API_TOKEN=", "x => API_TOKEN",
		// Code that names a secret without holding it.
		"API_TOKEN = get_token()", "SECRET_KEY = os.environ['SECRET_KEY']", "SIGNING_KEY = settings.SIGNING_KEY",
		"API_TOKEN = $API_TOKEN", "API_TOKEN = ${API_TOKEN}", "API_TOKEN = $(cat /run/t)", "SLACK_TOKEN = %SLACK_TOKEN%",
		"API_TOKEN = None", "API_TOKEN = null", "API_TOKEN = nil", "API_TOKEN = true", "API_TOKEN = false",
		"API_TOKEN = undefined", "SESSION_COOKIE = cookies[name]", "db-pw = read_pw()", "API_TOKEN = None,", "    API_TOKEN = None)",
		// Keyword arguments written one per line (PEP 8).
		"    token=get_token(),", "    session_cookie=request.cookies.get('s'),", "    authorization=headers['Authorization'],",
		"    token=get_token())", "    credentials=load_credentials(", "    api_token=os.environ[", "    token=load(path)",
		// Commands that set variables, without a secret among them.
		"kubectl set env deploy/web LOG_LEVEL=debug", "kubectl set env deploy/web --list", "heroku config:set MODE=prod&&echo API_TOKEN=x",
		"kubectl set env deploy/web --list | grep API_TOKEN=x", "kubectl set env deploy/web --list; echo hi API_TOKEN=x",
		"kubectl set env deploy/web&& echo hi API_TOKEN=x", "echo $env:API_TOKEN", "$env:Path = \"C:\\bin\"",
		"docker build --build-arg VERSION=1.2 .", "docker build --build-arg API_TOKEN .",
		// More keyword arguments: several on a line, arguments that go on past a blank or on
		// the next line, tabs, comments.
		"    token=get_token(), timeout=5,", "    timeout=5, token=get_token(),", "    token=get_token(scope='x', ttl=60),",
		"    token=fn(a=1, b='x'),", "        credentials=service_account.Credentials.from_service_account_file(path),",
		"    api_token=config['api']['token'])", "    token=x[\"a\"][0].y(),", "    token=self.getToken(", "\ttoken=get_token(),",
		"    token=get_token(),  # refresh later", "    token=get_token(\r", "    token=get_token(scope='x',",
		"    token=fn(a=1,", "    token=fn(\"x\",", "    token=Client(cfg).session,", "    token=vault.read('kv/app')['data'].strip(),",
		"    token=get_token(a, b),", "    token=get_token(client_id, client_secret)", "    token=get_token(a, f(b), c),",
		"    token=get_token(a, 'x y'),", "    token=get_token(a,\tb),",
		// The rest of Python's argument syntax after the ",".
		"    token=get_token(client, **opts),", "    token=get_token(client, *scopes),", "    token=get_token(a, timeout=5*60),",
		"    token=fetch(url, headers={'a': 1}),", "    token=sign(data, now + 3600),", "    token=get(a, b[0:2]),",
		"    token=get_token(a, b or c, not d, e if f else g, lambda x: x),", `    token=get_token(a, f"{b}"),`,
		"    token=get_token(a, d & e, ~f, g ^ h, i @ j, k % l, m // n, o ** p, q < r, s <= t, u != v, w == x),",
		"    token=get_token(a, +1, -x, {x}, x+y, b[:2], b[1:], a[:, 0], {**d}, lambda: 0, ..., z,),",
		`    token=get_token(a, {"k": [1, (2, 3)]}),`, "    token=get_token(a, b)  # c", "    token=get_token(a, b), timeout=5,",
		"    token=get_token(a, x != y, (y := 1), lambda x, y: x, key=lambda x=f(1): x),",
		"    token=get_token(a, b // c, d << e, f <= g, h==-1, i**-2, j[::2], {k: lambda: 0}, ~m & ~n),",
		// PowerShell cmdlets alone in their statement.
		"$env:API_TOKEN = Read-Host", "$env:API_TOKEN = Get-Token", "$env:API_TOKEN=read-host", "$env:API_TOKEN = ConvertTo-Json", "$env:API_TOKEN = Get-S3Object",
		"if ($ci) { $env:API_TOKEN = Read-Host }", "if ($ci) { $env:API_TOKEN = Get-Token }", "$env:API_TOKEN = Read-Host; echo ok",
		// Comparisons and maps in code.
		"if token==expected:", "token == expected", "    token==expected", "    token=>token.trim()", "LOG_LEVEL==debug",
		"        self.token==expected):", "        this.token===expected;", "        request.token==token or",
		"        self.token=='x' and", "        self.token==None,", "        self.token==0)", "        apiToken===expected;",
		"        Api_Token==expected &&", "    APP.TOKEN==None,", "        self.token==expected ):", "        self.token==x\tor y",
		// PowerShell commands and expressions.
		"$env:GITHUB_TOKEN = gh auth token", "$env:API_TOKEN = Get-Content token.txt",
		"$env:NPM_TOKEN = Get-Secret -Name npm -AsPlainText", "$env:API_TOKEN = (Get-Secret -Name x)",
		"$env:AWS_SESSION_TOKEN = (aws sts get-session-token | ConvertFrom-Json).Credentials.SessionToken",
		"$env:API_TOKEN = $secret", "$env:API_TOKEN = $env:OTHER_TOKEN", "$env:API_TOKEN = $null",
		"$env:API_TOKEN = [Environment]::GetEnvironmentVariable('X')", "$env:API_TOKEN = @(1,2)",
		"$env:API_TOKEN = & gh auth token", "$env:API_TOKEN = .\\get-token.ps1", "$env:API_TOKEN = -join $chars",
		"$env:API_TOKEN = (Get-Token)", "$env:API_TOKEN = &$getToken", "$env:API_TOKEN = -join($chars)",
		"if ($ci) { $env:API_TOKEN = Get-Secret -Name x }", "if ($ci) { $env:API_TOKEN = $secret }",
		// An empty value before "&&" ends the command.
		"API_TOKEN= && echo done",
		// The new command forms with nothing secret, URLs and code.
		"kubectl create secret generic app --from-literal=username=admin", "kubectl create secret generic app --from-file=key=./id",
		"gcloud run deploy svc --set-env-vars=LOG_LEVEL=debug,REGION=eu", "gcloud run deploy svc --update-env-vars MODE=1",
		"az webapp config appsettings set --settings WEBSITE_RUN_FROM_PACKAGE=1", "systemctl set-environment LANG=C",
		"railway variables set PORT=8080", "helm install app chart --set image.tag=1.2,replicas=3",
		"terraform apply -var region=us-east-1", "terraform apply -var-file=prod.tfvars",
		"python manage.py runserver --settings mysite.settings", "see https://example.com/deploy?--set-env-vars=API_TOKEN=x",
		"curl https://example.com/?a=1 --set foo=bar", `args := []string{"--set", "image.tag=1.2"}`,
		`cmd.Flags().String("set-env-vars", "", "")`,
		// Outside a flag's list the shell reads A="1",API_TOKEN=x as one value of A.
		`export A="1",API_TOKEN=abc123xyz`,
		// Values vault reads from a file or its input and Key Vault references name where a
		// secret is; other commands and flags that look alike.
		"vault kv put secret/app api_token=@token.txt", "vault kv put secret/app api_token=-", `vault kv put secret/app api_token="@token.txt"`,
		"kv put secret/app api_token=@token.txt",
		"vault kv put secret/app ttl=30m user=admin", "vault kv get -field=api_token secret/app",
		"az containerapp secret set -n app --secrets api-token=keyvaultref:https://v.vault.azure.net/secrets/x,identityref:system",
		`aws lambda update-function-configuration --function-name f --environment "Variables={LOG=debug,REGION=eu}"`,
		"aws lambda update-function-configuration --function-name f --environment file://env.json",
		"conda env create --environment API_TOKEN=x", "sam deploy --environment production API_TOKEN=x", "helm install app chart --set image.tag=1\\,2,replicas=3",
	} {
		if res := m.Text(in, NewTaint(), SecretsOnly); res.Text != in {
			t.Errorf("%q -> %q", in, res.Text)
		}
	}
	// Commands and expressions on the right of a PowerShell assignment are not values, even
	// where kv-password masks one by its name.
	for _, in := range []string{`$env:API_KEY = Read-Host "Enter key"`, "$env:API_KEY = Get-Content key.txt"} {
		if res := m.Text(in, NewTaint(), SecretsOnly); res.Outcome.ByRule["env-assignment"] != 0 {
			t.Error(in, res.Text, res.Outcome.ByRule)
		}
	}
	// kv-password already masks these values (it now knows "_pw"): no second hit.
	for _, in := range []string{"DB_PASSWORD=hunter22", "ADMIN_PW=hunter22"} {
		if res := m.Text(in, NewTaint(), SecretsOnly); res.Text == in || res.Outcome.ByRule["env-assignment"] != 0 || res.Outcome.ByRule["kv-password"] != 1 {
			t.Error(in, res.Text, res.Outcome.ByRule)
		}
	}
}

// Generated secrets hold any character of their alphabet. In an .env file, after "export",
// in a Compose list, a docker flag or under an upper-case name on an indented line their
// value is masked from its first character, and whole unless an "&" may end it as it ends a
// shell command; a last ";" that may end a command and the "," of a keyword argument stay.
// Django's secret keys and printable passwords show it. A value that starts with a quote is
// read as a quoted string, as the shell reads it.
func TestEnvAssignmentGeneratedSecrets(t *testing.T) {
	m := NewMasker(nil)
	r := rand.New(rand.NewSource(11))
	const django = "abcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*(-_=+)"
	var printable []byte
	for c := byte('!'); c <= '~'; c++ {
		printable = append(printable, c)
	}
	forms := []string{"SECRET_KEY=", "export SECRET_KEY=", "      - SECRET_KEY=", "DJANGO_SECRET_KEY=", "STRIPE_SECRET_KEY=", "GITHUB_TOKEN=", "docker run -e API_TOKEN=",
		"    SECRET_KEY=", "\tAPI_TOKEN=", "  GITHUB_TOKEN="}
	check := func(prefix, key string) {
		t.Helper()
		out := m.Text(prefix+key, nil, SecretsOnly).Text
		want := prefix + Mask
		switch {
		case key[0] == '"' || key[0] == '\'':
			return
		case strings.ContainsRune(key, '&'):
		default:
			if want += key[len(strings.TrimRight(strings.TrimSuffix(key, ";"), ",")):]; out != want {
				t.Fatalf("%q -> %q, want %q", prefix+key, out, want)
			}
			return
		}
		if !strings.HasPrefix(out, want) {
			t.Fatalf("%q -> %q, want it to start %q", prefix+key, out, want)
		}
	}
	// Starts that kept the value visible, and values shaped like calls.
	for _, key := range []string{"=cqf4qp6dixnj0b2l", "==cqf4qp6dixnj0b2l", ">abc123xyz", "&&k3y-v4lue", "&kdfk_=k4qh", "get_token()", "rwk2(h8)", "a(b)c", "x[1]", "load(", "f(a,"} {
		for _, f := range forms {
			check(f, key)
		}
	}
	for i := 0; i < 5000; i++ {
		check(forms[i%len(forms)], randomWord(r, django, 50))
		check(forms[i%len(forms)], randomWord(r, string(printable), []int{12, 20, 32}[i%3]))
	}
}

func TestCallShape(t *testing.T) {
	deep := func(n int) string { return "f" + strings.Repeat("(", n) + strings.Repeat(")", n) }
	for _, tc := range []struct {
		v          string
		open, want bool
	}{
		{"get_token()", false, true},
		{"_get()", false, true},
		{"request.cookies.get('s')", false, true},
		{"headers['Authorization']", false, true},
		{"vault.read('kv/app')['data'].strip()", false, true},
		{`fn(a=1,b=-2,c="x y")`, false, true},
		{"cfg.get(path.name)", false, true},
		{"fn(a)(b)", false, true},
		{strings.Repeat("a", maxCallName) + "()", false, true},
		{deep(64), false, true},
		{"load_credentials(", true, true},
		{"os.environ[", true, true},
		{"get_token(scope='x'", true, true},
		{"get_token(ENV", true, true},
		{"self.getToken(", true, true},
		{"load_credentials(", false, false},
		{"get_token(scope='x'", false, false},
		{"CfaWTWtWH6_(", true, false},
		{"getURL(", true, false},
		{"Q(", true, false},
		{"", false, false},
		{"(a)", false, false},
		{"abc", false, false},
		{"s.abc", false, false},
		{"x.(a)", false, false},
		{"1abc()", false, false},
		{"a-b()", false, false},
		{"Pa(ss", false, false},
		{"abc(1)x", false, false},
		{"fn(a).", false, false},
		{"fn(a).1", false, false},
		{"Client(cfg).session", false, true},
		{"YU[P4].m", false, false},
		{"AWS4Auth(a).x", false, false},
		{"x[0].Y", false, true},
		{"fn(a)]", false, false},
		{"fn(a))(", false, false},
		{"fn(a]", false, false},
		{"fn[a)", false, false},
		{"fn(a'b)", false, false},
		{"fn(*args)", false, false},
		{"fn(a$b)", false, false},
		{"rwk2wuzr_82ky(h8lxwze$cv0f8%ozp^0vig84#^vxsh&rx&d)", false, false},
		{strings.Repeat("a", maxCallName+1) + "()", false, false},
		{deep(65), false, false},
	} {
		if got := callShape(tc.v, tc.open, nil); got != tc.want {
			t.Errorf("callShape(%q, %v) = %v", tc.v, tc.open, got)
		}
	}
	for name, want := range map[string]bool{"load_credentials": true, "os.environ": true, "loadCredentials": true, "Client": true, "b64": true,
		"getURL": false, "Q": false, "aB": false, "AWS4Auth": false, "iyWvD0_75Q": false} {
		if got := codeName(name, nil); got != want {
			t.Errorf("codeName(%q) = %v", name, got)
		}
	}
	// The bracket that closes the call is the 256th byte after the value, or the 257th.
	inside := " " + strings.Repeat("a", 254)
	for _, tc := range []struct {
		v, rest string
		want    bool
	}{
		{"get_token(a", " b)", true},
		{"get_token(a", " f(b), c),", true},
		{"get_token(a", " 'x y')", true},
		{"get(a[b", " c])", true},
		{"os.environ[a", " b]", true},
		{"get_token(f(a)", " b)", true},
		{"get_token(f(a", " b)", false},
		{"get_token(f(a", " b))", true},
		{"vault.read(a[0]", " b)", true},
		{"get_token(a", " x[0])", true},
		{"f(a)(b", " c)", true},
		// The rest of Python's argument syntax.
		{"get_token(client", " **opts)", true},
		{"get_token(client", " *scopes)", true},
		{"get_token(a", " timeout=5*60)", true},
		{"fetch(url", " headers={'a': 1})", true},
		{"fetch(url", " headers={'a': (1, 2)})", true},
		{"sign(data", " now + 3600)", true},
		{"get(a", " b[0:2])", true},
		{"get(a", " b / c % d @ e ^ ~f, g & h, i < j, l != m, n <= o, p == q)", true},
		{"get_token(a", " -1)", true},
		{"get_token(a", " +1, -x, ~y, {x}, x+y, x-y)", true},
		{"get(a", " b[:2], b[1:], c[:, 0], d[::2])", true},
		{"get(a", " {**d}, lambda: 0, ..., x.y)", true},
		{"get(a", " b,)", true},
		{"get(a", " x=-1, y=*z)", true},
		{"get(a", " f() % 2, g[0] @ h, (x) // 2, 'a' % b)", true},
		{"get(a", " x!=y, x<<y, x//y, x == -y, z**-3, (y := 1), (y:=1))", true},
		{"get(a", " key=lambda x, y: x, default=lambda: 0, f=lambda *a, **k: (a, k))", true},
		{"get(a", " lambda x=f(1): x, lambda: lambda: 0, lambda: {'k': lambda: 1})", true},
		{"get(a", " f(lambda: 0), [lambda: 0], {1: 2}, x[1:2])", true},
		{"get(a", " ~b, c & ~d, e=~f, -~g)", true},
		{"get(a", " x+=1, y-=2, z*=3, w/=4, v%=5, u&=6, t^=7, s@=8)", true},
		// More lambdas wait for their ":" than the count holds: it stays at 255.
		{"get(" + strings.Repeat("lambda-", 300) + "x", " y" + strings.Repeat(":0", 100) + ")", true},
		// An argument starts with an operand, or with a unary operator before one; no operator
		// ends one; "&&", "|" and ">" join shell commands.
		{"Happy(world", " >)", false},
		{"Happy(world", " !)", false},
		{"Happy(world", " @home)", false},
		{"Happy(world", " *)", false},
		{"Happy(world", " **)", false},
		{"Happy(world", " ~)", false},
		{"Happy(world", " ~~)", false},
		{"Happy(world", " <3)", false},
		{"Happy(world", " :)", false},
		{"Happy(world", " 1!)", false},
		{"Happy(world", " %)", false},
		{"Happy(world", " /)", false},
		{"Happy(world", " =)", false},
		{"Happy(world", " 1 +, 2)", false},
		{"Happy(world", " -, 2)", false},
		{"Happy(world", " x[1 +])", false},
		{"Happy(world", " {x:})", false},
		{"Happy(world", " x && y)", false},
		{"Happy(world", " && y)", false},
		{"Happy(world", " x &&y)", false},
		{"Happy(world", " x || y)", false},
		{"Happy(world", " x | y)", false},
		{"Happy(world", " x > y)", false},
		{"Happy(world", " x >= y)", false},
		// One operator between operands, except inside Python's two-byte operators; "!" only
		// before "="; in "(…)" a ":" only in ":=" or after a lambda's parameters.
		{"Summer(world", " me!too)", false},
		{"Summer(world", " x !y)", false},
		{"Summer(world", " x!)", false},
		{"Summer(world", " a:b)", false},
		{"Summer(world", " a :b)", false},
		{"Summer(world", " x=:y)", false},
		{"Summer(world", " a^^b)", false},
		{"Summer(world", " x%%y)", false},
		{"Summer(world", " x@@y)", false},
		{"Summer(world", " x===y)", false},
		{"Summer(world", " x<<<y)", false},
		{"Summer(world", " x!==y)", false},
		{"Summer(world", " lambda: 0: 1)", false},
		{"Summer(world", " lambdas: 0)", false},
		{"Summer(world", " x.lambda: 0)", false},
		{"Summer(world", " f(lambda): 0)", false},
		{"Summer(world", " [lambda]: 0)", false},
		{"Summer(world", " xlambda: 0)", false},
		{"Summer(world", " me~too)", false},
		{"Summer(world", " x ~y)", false},
		{"Summer(world", " x//=y)", false},
		{"Summer(world", " x<<=y)", false},
		{"get_token(a", " f'{b}')", true},
		{"get_token(a", " f(b)", false},
		{"get_token(a)", " f(b)", false},
		{"get_token(a", " b", false},
		{"get_token(a", "", false},
		{"get_token(a", " b$)", false},
		{"get_token(a", " 'b)", false},
		{"get_token(a", " b) # c)", true},
		{"get_token(a", " b # c)", false},
		{"get_token(a", " b; c)", false},
		{"get_token(a", " `b`)", false},
		{"get_token(a", " b?)", false},
		{"get_token(a", " b\\)", false},
		{"get_token(a", " b]", false},
		{"get_token(a", " b})", false},
		{"get_token(a", " {b)}", false},
		{"get_token(a", " é)", false},
		{"get_token(a", inside + ")", true},
		{"get_token(a", inside + "b)", false},
		{"get_token(a)", " b)", false},
	} {
		if got := closesLater(tc.v, tc.rest); got != tc.want {
			t.Errorf("closesLater(%q, %q) = %v", tc.v, tc.rest, got)
		}
	}
	for name, want := range map[string]bool{"secret_key": true, "token": true, "api_token2": true, "_token": true, "s3_key": true,
		"Secret_Key": false, "SECRET_KEY": false, "apiToken": false, "secret-key": false, "app.token": false, "tokén": false} {
		if got := lowerName(name); got != want {
			t.Errorf("lowerName(%q) = %v", name, got)
		}
	}
	for name, want := range map[string]bool{"apiToken": true, "Api_Token": true, "self.token": true, "this.api_token2": true,
		"APP.TOKEN": true, "SECRET_KEY": false, "API_TOKEN2": false, "_TOKEN": false, "api-token": false, "app.api-token": false,
		"APP-TOKEN": false, "Api-Token": false} {
		if got := operandName(name); got != want {
			t.Errorf("operandName(%q) = %v", name, got)
		}
	}
	for _, tc := range []struct {
		line string
		want bool
	}{
		{"self.token==expected):", true},
		{"self.token===expected;", true},
		{"self.token==token or", true},
		{"self.token==None,", true},
		{"self.token=='a b' and", true},
		{"self.token==0)", true},
		{"self.token==1.5)", true},
		{"self.token==a.b,", true},
		{"self.token==x  and", true},
		{"self.token==x\tor", true},
		{"self.token=='x',", true},
		// An operand that ends the line, before blanks or not, is a value's end.
		{"self.token==0", false},
		{"self.token==a.b", false},
		{"self.token==expected ", false},
		{"self.token==expected \r", false},
		{"self.token==expected\r", false},
		{"self.token=='x'", false},
		{"self.token== x)", false},
		{"self.token=expected", false},
		{"self.token==", false},
		{"self.token===", false},
		{"self.token==)", false},
		{"self.token== x", false},
		{"self.token==x(", false},
		{"self.token==x!y", false},
		{"self.token==x=y", false},
		{"self.token==3)v2x", true},
		{"self.token==3a", false},
		{"self.token=='abc", false},
		{"self.token=='a'b", false},
	} {
		c, eq := NewCounter(), strings.IndexByte(tc.line, '=')
		if got := comparesAt(tc.line, eq, c); got != tc.want {
			t.Errorf("comparesAt(%q) = %v", tc.line, got)
		}
		// A step for each byte it reads past the "=", once it reads past "==".
		if strings.Contains(tc.line, "==") && (c.work < 2 || c.work > len(tc.line)-eq) {
			t.Errorf("comparesAt(%q) counted %d steps", tc.line, c.work)
		}
	}
	// The blanks after an operand are read, and counted, to see whether more of the line follows.
	if c := NewCounter(); !comparesAt("self.token==x  \tand", len("self.token"), c) || c.work != len("==x  \t") {
		t.Errorf("comparesAt counted %d steps through blanks", c.work)
	}
}

// closesLater reports whether callsCloseLater finds that the call v, a keyword argument's value,
// leaves open at a "," closes in rest, the text after that ",".
func closesLater(v, rest string) bool {
	at := openBracket(v)
	if at < 0 {
		return false
	}
	const pre = "x="
	line := pre + v + "," + rest
	found := []envValue{{start: len(pre), end: len(pre) + len(v), call: len(pre) + at, rest: len(pre) + len(v) + 1}}
	callsCloseLater(line, found, new([]bracket), nil)
	return found[0].expr
}

// closesAlone decides one value as callsCloseLater does, on its own: from the bracket of its
// call to the one that closes it, within maxCallRest bytes after the value, with only Python's
// argument syntax between.
func closesAlone(line string, v envValue) bool {
	end := min(len(line), v.rest+maxCallRest)
	var open []byte
	var lambdas []int // for each open bracket, the lambdas in it whose ":" has yet to come
	operator := false // an operator came last, so an operand must come next
	start := true     // the argument has not started
	for i := v.call; i < end; i++ {
		switch c := line[i]; {
		case c == '(' || c == '[' || c == '{':
			open, lambdas = append(open, c), append(lambdas, 0)
			operator, start = false, true
		case c == ')' || c == ']' || c == '}':
			if len(open) == 0 || open[len(open)-1] != openerOf(c) || operator {
				return false
			}
			if open, lambdas = open[:len(open)-1], lambdas[:len(lambdas)-1]; len(open) == 0 {
				return true
			}
			start = false
		case c == '\'' || c == '"':
			k := strings.IndexByte(line[i+1:end], c)
			if k < 0 {
				return false
			}
			i += k + 1
			operator, start = false, false
		case c == ' ' || c == '\t':
		case isWordASCII(c) || c == '.':
			if rest, ok := strings.CutPrefix(line[i:], "lambda"); ok && !isWordASCII(line[i-1]) && line[i-1] != '.' &&
				(rest == "" || !isWordASCII(rest[0])) {
				lambdas[len(lambdas)-1]++
			}
			operator, start = false, false
		case c == ',' || c == ':' && open[len(open)-1] == '[':
			if operator {
				return false
			}
			start = true
		case c == '~' && !operator && !start:
			return false // a sign only
		case strings.IndexByte("+-~*", c) >= 0:
			operator = true // as a sign or between operands
		case strings.IndexByte("=/%@&^<!:", c) >= 0:
			// The second byte of a two-byte operator; otherwise one operator after an operand: "!"
			// only before "=", no "&&", and in "(…)" a ":" only after a lambda's parameters or in ":=".
			paired := operator && !start && slices.Contains([]string{"//", "<<", "<=", "==", "!=", ":=", "@=", "%=", "&=", "^=", "/=", "*=", "+=", "-="}, line[i-1:i+1]) &&
				!strings.ContainsAny(line[i-2:i-1], "+-~*=/%@&^<!:")
			switch {
			case paired:
			case start || operator || strings.HasPrefix(line[i:], "&&") || c == '!' && !strings.HasPrefix(line[i:], "!="):
				return false
			case c == ':' && open[len(open)-1] == '(' && !strings.HasPrefix(line[i:], ":="):
				if lambdas[len(lambdas)-1] == 0 {
					return false
				}
				lambdas[len(lambdas)-1]--
			}
			operator = true
		default:
			return false
		}
	}
	return false
}

// lineValues returns the secret values of an indented line, with callsCloseLater's answers.
func lineValues(t *testing.T, line string, counter *Counter) []envValue {
	t.Helper()
	j, ctx, ok := envStart(line, 0)
	if !ok || !ctx.indented {
		t.Fatalf("%q starts no indented assignment", line)
	}
	found, _ := envWords(line, j, ctx, nil)
	callsCloseLater(line, found, new([]bracket), counter)
	return found
}

// One walk decides every call a line's values leave open, as a walk for each value on its own
// would, except for a value inside a string the walk opened before it: that value stays a
// secret. Lines hold many such values, nested and closed calls, more brackets than the walk
// keeps, Python's argument syntax, operators where an operand belongs, strings and bytes that
// end the arguments.
func TestCallsCloseLaterMatchesAWalkPerValue(t *testing.T) {
	r := rand.New(rand.NewSource(12))
	deep := "f(" + strings.Repeat("a(", 62) + "b"
	shapes := []string{"f(a", "f(a(b", "g[a", "o.m(x", "f(a)(b", "g(a[0]", "h(a)", deep, "f('a'", "f('a", `g("a`}
	// Mostly what arguments hold, sometimes what ends them or a lone quote.
	tokens := []string{"a", "b1", ", ", " ", ")", ")", "]", "}", "(", "[", "{", "'x'", `"y z"`, " + ", "*", ":", "=",
		"))", ")))", strings.Repeat(")", 63), "#", "$", "'", `"`, "\\"}
	// Less often, operators and what joins shell commands.
	operators := []string{"-", "~", "!", "@", "<", "&", " && ", "|", ">", ".", "**", "+", "!=", "==", "//", "<<", "<=", ":=", "^^",
		"===", "=:", "lambda", "lambda x", " lambda: ", "lambdas"}
	checked, closed, differ := 0, 0, 0
	for round := 0; round < 4000; round++ {
		var sb strings.Builder
		sb.WriteString("    ")
		for k := r.Intn(10); k >= 0; k-- {
			sb.WriteString("token=" + shapes[r.Intn(len(shapes))] + ", ")
		}
		for n := r.Intn(150); n > 0; n-- {
			if r.Intn(16) == 0 {
				sb.WriteString(operators[r.Intn(len(operators))])
			} else {
				sb.WriteString(tokens[r.Intn(len(tokens))])
			}
		}
		line := sb.String()
		quoted := strings.ContainsAny(line, `'"`)
		for _, v := range lineValues(t, line, nil) {
			if v.rest == 0 {
				continue
			}
			checked++
			alone := closesAlone(line, v)
			switch {
			case v.expr && !alone:
				t.Fatalf("%q: the walk closes the call of %q, a walk for it alone does not", line, line[v.start:v.end])
			case !v.expr && alone && !quoted:
				t.Fatalf("%q: the walk leaves the call of %q open, a walk for it alone closes it", line, line[v.start:v.end])
			case v.expr != alone:
				differ++
			}
			if v.expr {
				closed++
			}
		}
	}
	if closed < checked/20 || checked-closed < checked/20 || differ > checked/10 {
		t.Fatalf("%d calls checked, %d closed, %d decided apart: the comparison proves little", checked, closed, differ)
	}
}

// Each value's call must close within maxCallRest bytes after it, also while the walk goes on
// for a later value; the walk stops maxCallRest bytes after the last.
func TestCallsCloseLaterBounds(t *testing.T) {
	head, rest := "    token=f(a, token=g(b, ", len("    token=f(a,")
	for _, tc := range []struct {
		after int // from where the first value ends to the ")" that closes its call
		first bool
	}{{maxCallRest - 1, true}, {maxCallRest, false}} {
		line := head + strings.Repeat("c", tc.after-(len(head)-rest)-1) + "))"
		found := lineValues(t, line, nil)
		if len(found) != 2 || found[0].rest != rest || len(line)-1-rest != tc.after {
			t.Fatalf("%q: %+v", line, found)
		}
		if found[0].expr != tc.first || !found[1].expr {
			t.Errorf("closed %d bytes after the first value: the calls close %v and %v, want %v and true", tc.after, found[0].expr, found[1].expr, tc.first)
		}
	}
	// The ")" closes only the second value's call, 255 bytes after it and past the first
	// value's bound: the walk goes on for the last value.
	line := head + strings.Repeat("c", maxCallRest-2) + ")"
	if found := lineValues(t, line, nil); len(found) != 2 || found[0].expr || !found[1].expr || len(line)-1-found[1].rest != maxCallRest-1 {
		t.Fatalf("%q: %+v", line, found)
	}
	// A call inside a string the walk opened is passed over, and the calls after the string
	// are still decided.
	line = "    token=f(a, token=g('b, token=h(c, token=m('x, token=k(d, e)"
	if found := lineValues(t, line, nil); len(found) != 5 || found[2].rest == 0 || found[2].expr || found[4].rest == 0 || !found[4].expr {
		t.Fatalf("%q: %+v", line, found)
	}
	c := NewCounter()
	line = "    token=f(a, " + strings.Repeat("b", 10000)
	if found := lineValues(t, line, c); found[0].expr || c.work != found[0].rest-found[0].call+maxCallRest+startSlots {
		t.Fatalf("closed %v after %d steps", found[0].expr, c.work)
	}
	// While a call is open, the bytes at the start of a word that match "lambda" are read again,
	// with the byte after them: 24 words "lambda", or 64 words "la", start within maxCallRest
	// bytes after the value. None is read again once the walk stopped at "#".
	for _, tc := range []struct {
		line  string
		again int
	}{
		{"    token=f(a, " + strings.Repeat("lambda: 0, ", 100), 24 * len("lambda:")},
		{"    token=f(a, " + strings.Repeat("la, ", 100), 64 * len("la,")},
		{"    token=f(a, #" + strings.Repeat("lambda: 0, ", 100), 0},
	} {
		c := NewCounter()
		found := lineValues(t, tc.line, c)
		if found[0].expr || c.work != found[0].rest-found[0].call+maxCallRest+startSlots+tc.again {
			t.Fatalf("%.30q: closed %v after %d steps", tc.line, found[0].expr, c.work)
		}
	}
	// More brackets open than the walk keeps: only the last call closes in time.
	line = "    " + strings.Repeat("token=f("+strings.Repeat("a(", 62)+"b, ", 9) + strings.Repeat(")", 63*9)
	found := lineValues(t, line, nil)
	for k, v := range found {
		if v.rest == 0 || v.expr != (k == len(found)-1) || v.expr != closesAlone(line, v) {
			t.Fatalf("value %d of %d: %+v", k, len(found), v)
		}
	}
}

// The walk zeroes startSlots slots of its own for a line and moves its brackets to twice as
// many when those are full, up to openCalls. The larger slots stay for the next lines of the
// text: a text of deeply nested lines makes them once, not once a line.
func TestCallsCloseLaterSlots(t *testing.T) {
	walk := func(line string, spare *[]bracket) (found []envValue, ring int) {
		j, ctx, ok := envStart(line, 0)
		if !ok {
			t.Fatalf("%q starts no assignment", line)
		}
		found, _ = envWords(line, j, ctx, nil)
		c := NewCounter()
		callsCloseLater(line, found, spare, c)
		last := found[len(found)-1].rest
		return found, c.work - (min(len(line), last+maxCallRest) - found[0].call)
	}
	spare := new([]bracket)
	shallow := "    token=f(a, g(b), [c]),"
	few, ring := walk(shallow, spare)
	if !few[0].expr || ring != startSlots || len(*spare) != 0 {
		t.Fatalf("%q: closed %v, %d steps beyond the bytes read, %d slots kept", shallow, few[0].expr, ring, len(*spare))
	}
	// 567 brackets open: the slots double six times, 8 to 512. The first such line makes 16 + 32
	// + ... + 512 slots; every line moves 8 + 16 + ... + 256 brackets.
	deep := "    " + strings.Repeat("token=f("+strings.Repeat("a(", 62)+"b, ", 9) + strings.Repeat(")", 63*9)
	var first []envValue
	for round, want := range []int{startSlots + 1008 + 504, startSlots + 504} {
		found, ring := walk(deep, spare)
		if ring != want || len(*spare) != openCalls {
			t.Fatalf("deep line %d: %d steps beyond the bytes read, want %d; %d slots kept", round, ring, want, len(*spare))
		}
		if round == 0 {
			first = found
		} else if !slices.Equal(found, first) {
			t.Fatalf("the kept slots changed the answers: %+v, then %+v", first, found)
		}
	}
	// Brackets the walk dropped at a byte arguments do not hold leave their slots behind: the
	// slots move by where each bracket stands in the ring, not from the start.
	reset := "    token=f(a, token=x$y, token=g(b, ((((((((c" + strings.Repeat(")", 10)
	if found, _ := walk(reset, new([]bracket)); len(found) != 3 || found[0].expr || !found[2].expr || !closesAlone(reset, found[2]) {
		t.Fatalf("%q: %+v", reset, found)
	}
	// A text makes the slots once: each further line costs the same.
	work := func(n int) int {
		c := NewCounter()
		ApplySecretRules(strings.Repeat(deep+"\n", n), Mask, c)
		return c.work
	}
	one, two, three := work(1), work(2), work(3)
	if two-one != three-two || one-(two-one) != 1008 {
		t.Fatalf("%d, %d and %d steps for 1, 2 and 3 deep lines: the slots are not made once", one, two, three)
	}
	// Neither the walk's own slots nor kept ones are made again.
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	many, _ := walk(deep, spare)
	for i := 0; i < 1000; i++ {
		callsCloseLater(deep, many, spare, nil)
		callsCloseLater(shallow, few, spare, nil)
	}
	runtime.ReadMemStats(&after)
	// A ring made for each line would take 8 MiB here.
	if made := after.TotalAlloc - before.TotalAlloc; made > 1<<20 {
		t.Fatalf("2000 walks allocated %d bytes", made)
	}
}

// bracesAfter and innerQuoteAt read aws lambda's shorthand as the AWS CLI does, and innerQuoteAt
// counts a step for each byte it reads.
func TestLambdaShorthand(t *testing.T) {
	for _, tc := range []struct {
		line string
		k    int
		ok   bool
	}{
		{"Variables={A=1}", 11, true},
		{"Variables = { A=1}", 13, true},
		{"Variables\t=\t{A=1}", 13, true},
		{"Variables{A=1}", 0, false},
		{"Variables {A=1}", 0, false},
		{"Variables=A=1", 0, false},
		{"Variables=", 0, false},
		{"Variables =", 0, false},
		{"Variable={A=1}", 0, false},
	} {
		if k, ok := bracesAfter(tc.line, 0, "Variables"); k != tc.k || ok != tc.ok {
			t.Errorf("bracesAfter(%q) = %d, %v", tc.line, k, ok)
		}
	}
	for _, tc := range []struct {
		line  string
		outer byte
		value string // the value read whole, "" for none
		width int
		work  int
	}{
		{`{A='abc', B=1}`, 0, "abc", 1, 5},
		{`"Variables={A='x, B=1'}"`, '"', "x, B=1", 1, 15},
		{`"{A='ab' "`, '"', "ab", 1, 8},
		{`{A='ab'  `, 0, "ab", 1, 6},
		{`{A='abc}`, 0, "", 0, 5},      // left open
		{`{A='', B=1}`, 0, "", 0, 1},   // empty
		{`"{A='a"b'}"`, '"', "", 0, 6}, // closes after the flag's quote
		{`"{A="x"}"`, '"', "", 0, 0},   // the flag's own quote
		{`{A='ab'cd}`, 0, "", 0, 4},    // the value goes on after it
		{`{A='ab',xyz'}`, 0, "", 0, 4}, // no NAME= after the ","
		{`{A=abc}`, 0, "", 0, 0},
		{`"{A='', B=1}"`, '"', "", 0, 1}, // empty, in the flag's quotes
		// A backslash and the flag's quote, which the shell passes on as a quote.
		{`"Variables={A=\"x, B=1\"}"`, '"', "x, B=1", 2, 10},
		{`"{A=\"ab\", B=1}"`, '"', "ab", 2, 6},
		{`'{A=\'ab\'}'`, '\'', "ab", 2, 6},
		{`"{A=\"a\$b\" }"`, '"', `a\$b`, 2, 9},
		{`"{A=\"ab"}"`, '"', "", 0, 4},          // the flag's quote ends the flag's value first
		{`"{A=\"ab\"cd}"`, '"', "", 0, 6},       // the value goes on after it
		{`"{A=\"\", B=1}"`, '"', "", 0, 2},      // empty
		{`"{A=\"abc}`, '"', "", 0, 6},           // left open
		{`{A=\"ab\"}`, 0, "", 0, 0},             // no flag's quote
		{`"{A=\'ab\'}"`, '"', "", 0, 0},         // not the flag's quote
		{"{A=\\\x00ab\\\x00}", 0, "", 0, 0},     // no flag's quote, so none to escape
		{"\"{A=\\\"ab\\", '"', "", 0, 5},        // a backslash ends the line
		{`"{A=\"ab\\"}`, '"', "", 0, 6},         // an escaped backslash, then the flag's quote
		{"\"{A=\\\"ab\r\\\"}\"", '"', "", 0, 4}, // a line break comes first
	} {
		c, i := NewCounter(), strings.Index(tc.line, "A=")+2
		end, width := innerQuoteAt(tc.line, i, tc.outer, c)
		if width != tc.width || width > 0 && tc.line[i+width:end] != tc.value || c.work != tc.work {
			t.Errorf("innerQuoteAt(%q) = %d, %d after %d steps", tc.line, end, width, c.work)
		}
	}
}

// Reading the quotes of values in aws lambda's braces takes steps in proportion to a line,
// whether the quotes close where the list goes on or not, and whether the flag's own quote
// closes the line or is left open.
func TestEnvAssignmentLambdaQuoteWorkGrowsWithText(t *testing.T) {
	for _, tc := range []struct{ start, unit string }{
		{`aws lambda x --environment "Variables={`, "A_TOKEN='1', "},
		{`aws lambda x --environment "Variables={`, "A_TOKEN='1, "},
		{`aws lambda x --environment "Variables={`, `A_TOKEN='1, B_TOKEN="2, `},
		{`aws lambda x --environment 'Variables={`, `A_TOKEN="1"x, `},
		{"aws lambda x --environment Variables={", "A_TOKEN='1', "},
		{`aws lambda x --environment "Variables={`, `A_TOKEN=\"1\", `},
		{`aws lambda x --environment "Variables={`, `A_TOKEN=\"1, `},
		{`aws lambda x --environment 'Variables={`, `A_TOKEN=\'1\\'x, `},
	} {
		run := func(n int) (work, size int) {
			text := tc.start + strings.Repeat(tc.unit, n)
			c := NewCounter()
			ApplySecretRules(text, Mask, c)
			return c.work, len(text)
		}
		small, _ := run(1000)
		large, size := run(4000)
		if large > 8*size || large > 5*small {
			t.Errorf("%q: %d steps for 1x, %d for 4x, %d bytes", tc.start+tc.unit, small, large, size)
		}
	}
}

// Telling keyword arguments from values takes steps in proportion to a line, however its
// values are shaped: each may leave a call open after a ",", hold an attribute after every
// call, or assign nothing secret.
func TestEnvAssignmentCodeWorkGrowsWithText(t *testing.T) {
	for _, tc := range []struct{ start, unit string }{
		// After the value of "token", which lets the rule run, values of names that hold no
		// secret take no steps.
		{"    token=x, ", "a=(b, "},
		{"    token=x, ", "a=f(b, "},
		{"    ", "token=(b, "},
		{"    ", "token=f(b, "},
		{"    ", "token=f(b(c, "},
		{"    token=f(", "b, "},
		{"    token=" + strings.Repeat("a", 128) + "()", ".b"},
	} {
		run := func(n int) (work, size int) {
			text := tc.start + strings.Repeat(tc.unit, n)
			c := NewCounter()
			ApplySecretRules(text, Mask, c)
			return c.work, len(text)
		}
		small, _ := run(1000)
		large, size := run(4000)
		if strings.HasPrefix(tc.unit, "a=") != (large < 100) || large > 3*size || large > 4*small+4*maxCallRest {
			t.Errorf("%q: %d steps for 1x, %d for 4x, %d bytes", tc.start+tc.unit, small, large, size)
		}
	}
}

// Workers repeat structuredContent as text, whole, in part or formatted their own way: the
// values the tree hides by key, pair or environment name are hidden in every copy.
func TestResultTextCopiesOfStructuredContent(t *testing.T) {
	m := NewMasker(NewSecretFingerprints())
	body := `{"api_token":"do-not-show","env":[{"name":"DB_PASSWORD","value":"do-not-show-2"}],"status":"ok"}`
	res := gpp.ToolResult{Content: []gpp.Content{gpp.TextContent("HTTP 200 GET /config\n" + body), gpp.TextContent("plain note")}, StructuredContent: json.RawMessage(body)}
	out := m.Result(res, NewTaint(), SecretsOnly).Result
	text := *out.Content[0].Text
	if strings.Contains(text, "do-not-show") || strings.Contains(string(out.StructuredContent), "do-not-show") || !strings.HasPrefix(text, "HTTP 200 GET /config\n") || !strings.Contains(text, `"status":"ok"`) {
		t.Fatal(text, string(out.StructuredContent))
	}
	if *out.Content[1].Text != "plain note" {
		t.Fatal(*out.Content[1].Text)
	}

	// A part of the tree after a title (Cloudflare style), an indented copy, URL-encoded and
	// Base64 copies, and a value under a connector's mask path.
	tree := map[string]any{"result": []any{map[string]any{"name": "API_TOKEN", "value": `s3cr3t/v"lue-1`}, map[string]any{"name": "MODE", "value": "prod"}}, "config": map[string]any{"Env": []any{"SECRET_KEY_BASE=env-v4lue-22"}}, "note": "path-v4lue-333"}
	structured, _ := json.Marshal(tree)
	items, _ := json.Marshal(tree["result"])
	indented, _ := json.MarshalIndent(tree, "", "  ")
	texts := []string{
		"Variables (2):\n" + string(items),
		string(indented),
		"next=" + url.QueryEscape(`s3cr3t/v"lue-1`) + "&mode=env-v4lue-22",
		"b64 " + base64.StdEncoding.EncodeToString([]byte("token s3cr3t/v\"lue-1 end")),
		"note: path-v4lue-333",
	}
	res = gpp.ToolResult{StructuredContent: structured, MaskPaths: []string{"/note"}}
	for _, s := range texts {
		res.Content = append(res.Content, gpp.TextContent(s))
	}
	masked := m.Result(res, NewTaint(), SecretsOnly)
	for i, c := range masked.Result.Content {
		for _, secret := range []string{`s3cr3t/v`, `s3cr3t%2Fv`, "env-v4lue-22", "path-v4lue-333", "czNjcjN0L3Yi"} {
			if strings.Contains(*c.Text, secret) {
				t.Errorf("copy %d keeps %q: %s", i, secret, *c.Text)
			}
		}
	}
	if !strings.Contains(*masked.Result.Content[0].Text, `"MODE"`) || !strings.Contains(*masked.Result.Content[0].Text, `"prod"`) || masked.Outcome.ByRule["sensitive-field"] < 3 {
		t.Error(*masked.Result.Content[0].Text, masked.Outcome.ByRule)
	}

	// A verbatim copy becomes the masked tree, short values included.
	short := `{"name":"API_TOKEN","value":"x1"}`
	res = gpp.ToolResult{Content: []gpp.Content{gpp.TextContent("result: " + short)}, StructuredContent: json.RawMessage(short)}
	if text := *m.Result(res, NewTaint(), SecretsOnly).Result.Content[0].Text; text != `result: {"name":"API_TOKEN","value":"‹masked›"}` {
		t.Fatal(text)
	}

	// Values the tree keeps, short hidden values and text without copies stay as they are.
	clean := `{"status":"ok","count":2}`
	res = gpp.ToolResult{Content: []gpp.Content{gpp.TextContent("HTTP 200 GET /health\n" + clean)}, StructuredContent: json.RawMessage(clean)}
	if text := *m.Result(res, NewTaint(), SecretsOnly).Result.Content[0].Text; text != "HTTP 200 GET /health\n"+clean {
		t.Fatal(text)
	}
	res = gpp.ToolResult{Content: []gpp.Content{gpp.TextContent("admin logged in; status ok")}, StructuredContent: json.RawMessage(`{"password":"admin","status":"ok"}`)}
	if text := *m.Result(res, NewTaint(), SecretsOnly).Result.Content[0].Text; text != "admin logged in; status ok" {
		t.Fatal(text)
	}
}

// Past the caps, a text block that is more than a verbatim copy of structuredContent is
// withheld rather than searched in part.
func TestResultTextWithheldPastEchoCaps(t *testing.T) {
	m := NewMasker(NewSecretFingerprints())
	rows := make([]any, maxEchoValues+1)
	for i := range rows {
		rows[i] = map[string]any{"password": fmt.Sprintf("hidden-value-%05d", i)}
	}
	structured, _ := json.Marshal(map[string]any{"rows": rows})
	res := gpp.ToolResult{Content: []gpp.Content{gpp.TextContent("rows: hidden-value-04096"), gpp.TextContent(string(structured))}, StructuredContent: structured}
	out := m.Result(res, NewTaint(), SecretsOnly).Result
	if *out.Content[0].Text != echoWithheld {
		t.Fatal(*out.Content[0].Text)
	}
	if copyText := *out.Content[1].Text; copyText != string(out.StructuredContent) || strings.Contains(copyText, "hidden-value") {
		t.Fatal(copyText[:200])
	}
}

// SQL rows given as arrays are cells of columns, not name/value pairs.
func TestTableArrayRowsAreNotPairs(t *testing.T) {
	m := NewMasker(NewSecretFingerprints())
	res := gpp.ToolResult{Table: &gpp.Table{Columns: []gpp.Column{{Name: "name"}, {Name: "value"}}, Rows: []any{[]any{"DB_PASSWORD", "plain-cell-1"}}}}
	out := m.Result(res, NewTaint(), SecretsOnly).Result
	if row := out.Table.Rows[0].([]any); row[1] != "plain-cell-1" {
		t.Fatal(row)
	}
}

// AddAll registers what Add does with one rebuild, duplicates once; with many forms a scan
// looks them up by their first bytes and finds the same spans as one search per form.
func TestTaintAddAllAndLargeSets(t *testing.T) {
	values := make([]string, 120)
	for i := range values {
		values[i] = fmt.Sprintf("s%03d/Värde \"%d\"", i, i*7919)
	}
	one, all := NewTaint(), NewTaint()
	for _, v := range values {
		one.Add(v)
		one.Add(v)
	}
	all.AddAll(append(values, values...))
	if one.FormCount() != all.FormCount() || all.FormCount() < quadForms || all.snapshot().quads == nil {
		t.Fatal(one.FormCount(), all.FormCount())
	}
	a, b := one.snapshot().sorted, all.snapshot().sorted
	for i := range a {
		if string(a[i]) != string(b[i]) || i > 0 && string(a[i]) == string(a[i-1]) {
			t.Fatal(i, string(a[i]), string(b[i]))
		}
	}
	// The same forms searched one by one, every occurrence.
	forms := all.snapshot().sorted
	r := rand.New(rand.NewSource(1))
	for n := 0; n < 300; n++ {
		var text strings.Builder
		for k := 0; k < 6; k++ {
			v := values[r.Intn(len(values))]
			switch r.Intn(4) {
			case 0:
				text.WriteString(v)
			case 1:
				text.WriteString(base64.StdEncoding.EncodeToString([]byte(v)))
			case 2:
				text.WriteString(v[:r.Intn(len(v))])
			default:
				text.WriteString(strings.ToUpper(v))
			}
			text.WriteString([]string{" ", "", "x", "\""}[r.Intn(4)])
		}
		s := text.String()
		quad, slow := NewCounter(), NewCounter()
		got := replaceRanges(s, all.snapshot().spans(s), Mask, quad, "stored-secret")
		want := replaceRanges(s, everyOccurrence(forms, s), Mask, slow, "stored-secret")
		if got != want || quad.Replacements() != slow.Replacements() || all.OccursIn(s) != (slow.Replacements() > 0) {
			t.Fatalf("%q\n%q\n%q", s, got, want)
		}
	}
	all.Clear()
	if !all.IsEmpty() || all.OccursIn(values[0]) {
		t.Fatal("cleared taint still matches")
	}
}

// testJWT is a well-formed JWT the jwt rule matches.
const testJWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"

// spanCover answers as a look at every range does, for ranges that nest, touch and overlap.
func TestSpanCoverMatchesEveryRange(t *testing.T) {
	r := rand.New(rand.NewSource(5))
	for round := 0; round < 300; round++ {
		ranges := make([]spanRange, r.Intn(12))
		for i := range ranges {
			start := r.Intn(60)
			ranges[i] = spanRange{start: start, end: start + 1 + r.Intn(15)}
		}
		var c *Counter
		if round%2 == 0 {
			c = NewCounter()
		}
		cover := newSpanCover(append([]spanRange(nil), ranges...))
		for start := 0; start < 80; start++ {
			for end := start + 1; end < start+20; end++ {
				contains, overlaps := false, false
				for _, rg := range ranges {
					contains = contains || rg.start <= start && end <= rg.end
					overlaps = overlaps || rg.start < end && start < rg.end
				}
				if cover.contains(start, end, c) != contains || cover.overlaps(start, end, c) != overlaps {
					t.Fatalf("%v [%d,%d): contains %v, overlaps %v", ranges, start, end, contains, overlaps)
				}
			}
		}
	}
}

// Rule 21 compares each value with the ranges earlier rules found by a binary search, so its
// work grows with the text and not with the text's square, and a value kv-password masks
// counts once.
func TestEnvAssignmentWorkGrowsWithText(t *testing.T) {
	run := func(n int) (work int, c *Counter, out string) {
		text := strings.Repeat("DB_PASSWORD=hunter22\nA_TOKEN=x\n", n)
		c = NewCounter()
		out = ApplySecretRules(text, Mask, c)
		return c.work, c, out
	}
	small, c, out := run(2000)
	if out != strings.Repeat("DB_PASSWORD=‹masked›\nA_TOKEN=‹masked›\n", 2000) || c.byRule["env-assignment"] != 2000 || c.byRule["kv-password"] != 2000 {
		t.Fatalf("%v %.80q", c.byRule, out)
	}
	large, c, _ := run(8000)
	// Each of the 16000 values takes one search among 8000 ranges, of at least one step.
	if small < 4000 || large > 16000*(bits.Len(8000)+1) || large > 6*small || c.byRule["env-assignment"] != 8000 {
		t.Fatalf("work %d for 1x, %d for 4x, %v", small, large, c.byRule)
	}
}
