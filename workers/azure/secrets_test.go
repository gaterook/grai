package azure

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
)

// weak is a secret that the core masker's entropy rule would miss, so only
// the worker's own rules can hide it.
const weak = "Sup3r-Weak"

// armServer answers every Resource Manager request with body and records it.
func armServer(t *testing.T, body string, seen *[]string) worker.Session {
	token := "test." + base64.RawURLEncoding.EncodeToString(raw(obj{"tid": tenant, "appid": tenant})) + ".test"
	return worker.Session{
		Secret:  func(context.Context, string) (string, error) { return "test", nil },
		Taint:   func(string) error { return nil },
		Acquire: func(context.Context, string, int) (bool, error) { return true, nil },
		Mask:    func(_ context.Context, b json.RawMessage) (json.RawMessage, error) { return b, nil },
		Do: func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == "login.microsoftonline.com" {
				return answer(200, obj{"access_token": token}), nil
			}
			if r.URL.Host != "management.azure.com" || r.Header.Get("Authorization") != "Bearer "+token {
				t.Fatalf("unexpected request %s", r.URL)
			}
			*seen = append(*seen, r.Method+" "+r.URL.Path)
			return answer(200, body), nil
		},
	}
}

func armTool(method string) string {
	if method == "GET" {
		return "azure_api_read"
	}
	return "azure_api_change"
}

// runARM classifies one ARM call, approves it when it is a change and runs it
// against armServer. It fails the test when the call is denied or does not
// reach Azure exactly once.
func runARM(t *testing.T, method, path, body string) (string, error) {
	t.Helper()
	d := workertest.Track(Drivers())["azure"]
	tool := armTool(method)
	args := raw(obj{"method": method, "path": path, "apiVersion": "2024-01-01"})
	call := gpp.ToolCall{Tool: tool, Arguments: args}
	var seen []string
	s := armServer(t, body, &seen)
	p := gpp.ExecuteParams{Tool: tool, Arguments: args, Connection: cfg, Limits: limits, Policy: gpp.PolicyView{Limits: &limits}}
	switch kind := d.Classify(gpp.ClassifyParams{Call: call, Connection: cfg}); kind.Kind {
	case gpp.ClassificationDeny:
		t.Fatalf("%s %s denied: %s", method, path, kind.Reason)
	case gpp.ClassificationMutation:
		prepared, e := d.Prepare(t.Context(), s, gpp.PrepareParams{Call: call, Connection: cfg, Limits: limits})
		if e != nil || prepared.Preview == nil {
			t.Fatal(e)
		}
		p.Approved, p.ApprovalID, p.ApprovedPayload = true, "approved", prepared.Preview.Payload
	}
	res, e := d.Execute(t.Context(), s, p)
	if len(seen) != 1 || e == nil && res.IsError {
		t.Fatalf("%v %s %v", e, res.StructuredContent, seen)
	}
	return string(res.StructuredContent), e
}

// armResult runs one ARM call that must succeed. It returns the result as
// JSON without HTML escaping, so that expectations can quote URLs and XML as
// they are, and decoded.
func armResult(t *testing.T, method, path, body string) (string, obj) {
	t.Helper()
	out, e := runARM(t, method, path, body)
	if e != nil {
		t.Fatal(e)
	}
	result := object(decode([]byte(out)))
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if e := enc.Encode(result); e != nil {
		t.Fatal(e)
	}
	return b.String(), result
}

func TestARMSecretPathsAreDenied(t *testing.T) {
	d := workertest.Track(Drivers())["azure"]
	connection := root + "Microsoft.Network/connections/c1"
	link := root + "Microsoft.Network/vpnGateways/g/vpnConnections/c/vpnLinkConnections/l"
	site := root + "Microsoft.Web/sites/app/hostruntime/admin"
	api := root + "Microsoft.Web/connections/kv"
	for _, tc := range []struct{ method, path string }{
		{"GET", connection + "/sharedkey"},
		{"PUT", connection + "/sharedkey"},
		{"POST", connection + "/sharedkey/reset"},
		{"GET", link + "/sharedKeys/default"},
		{"GET", link + "/sharedKeys"},
		{"POST", root + "Microsoft.OperationalInsights/workspaces/w/sharedKeys"},
		{"POST", connection + "/vpndeviceconfigurationscript"},
		{"POST", root + "Microsoft.ApiManagement/service/s/namedValues/nv/listValue"},
		{"POST", root + "Microsoft.ContainerRegistry/registries/r/tasks/t/listDetails"},
		{"POST", root + "Microsoft.ContainerRegistry/registries/r/webhooks/w/getCallbackConfig"},
		{"GET", root + "Microsoft.Automation/automationAccounts/a/agentRegistrationInformation"},
		{"POST", root + "Microsoft.Automation/automationAccounts/a/webhooks/generateUri"},
		{"POST", root + "Microsoft.NotificationHubs/namespaces/ns/notificationHubs/h/pnsCredentials"},
		{"GET", root + "Microsoft.ContainerService/managedClusters/c/accessProfiles/clusterAdmin"},
		{"POST", root + "Microsoft.Kubernetes/connectedClusters/c/providers/Microsoft.HybridContainerService/provisionedClusterInstances/default/listAdminKubeconfig"},
		// Actions in an odd place, which only the POST rule sees.
		{"POST", root + "Microsoft.Web/sites/app/hostruntime/webhooks/api/workflows/wf/triggers/t/listCallbackUrl"},
		{"POST", root + "Microsoft.ApiManagement/service/s/tenant/access/git/regeneratePrimaryKey"},
		// Functions host admin routes that answer with keys or reach the
		// secrets folder.
		{"GET", site + "/host/systemkeys/_master"},
		{"GET", site + "/host/functionkeys"},
		{"GET", site + "/functions/f/keys"},
		{"GET", site + "/vfs/data/Functions/secrets/host.json"},
		{"GET", site + "/vfs/site/wwwroot/secrets/host.json"},
		{"GET", site + "/vfs/data/Functions/secrets./host.json"},
		{"GET", site + "/vfs/data/wwwroot/host.json"},
		{"GET", site + "/vfs/site/deployments/active"},
		{"GET", site + "/vfs/site"},
		{"GET", site + "/vfs"},
		{"GET", site + "/zip/data"},
		{"GET", root + "Microsoft.Web/sites/hostruntime/hostruntime/admin/vfs/data/x"},
		{"GET", site + "/host/token"},
		// Kudu routes that ARM forwards: settings, process environments, files
		// outside site/wwwroot and commands.
		{"GET", root + "Microsoft.Web/sites/app/extensions/api/settings"},
		{"GET", root + "Microsoft.Web/sites/app/extensions/api/environment"},
		{"GET", root + "Microsoft.Web/sites/app/extensions/api/processes/0"},
		{"GET", root + "Microsoft.Web/sites/app/slots/staging/extensions/api/vfs/data/Functions/secrets/host.json"},
		{"GET", root + "Microsoft.Web/sites/app/extensions/api/vfs/site/wwwroot/secrets/host.json"},
		{"GET", root + "Microsoft.Web/sites/app/extensions/api/vfs/site/deployments/active"},
		{"GET", root + "Microsoft.Web/sites/app/extensions/api/vfs/site"},
		{"GET", root + "Microsoft.Web/sites/app/extensions/api/zip/data"},
		{"GET", root + "Microsoft.Web/sites/app/extensions/api"},
		{"GET", root + "Microsoft.Web/sites/app/extensions/api/settings/site/wwwroot"},
		{"POST", root + "Microsoft.Web/sites/app/extensions/api/command"},
		// The same Kudu routes without api/, which ARM forwards as well, and
		// any other name after extensions.
		{"GET", root + "Microsoft.Web/sites/app/extensions/settings"},
		{"GET", root + "Microsoft.Web/sites/app/extensions/settings/Payments"},
		{"PUT", root + "Microsoft.Web/sites/app/extensions/settings/Payments"},
		{"GET", root + "Microsoft.Web/sites/app/slots/staging/extensions/settings"},
		{"GET", root + "Microsoft.Web/sites/app/instances/i1/extensions/settings"},
		{"GET", root + "Microsoft.Web/sites/app/slots/staging/instances/i1/extensions/environment"},
		{"GET", root + "Microsoft.Web/sites/app/extensions/vfs/data/Functions/secrets/host.json"},
		{"GET", root + "Microsoft.Web/sites/app/extensions/vfs/site/deployments/active"},
		{"GET", root + "Microsoft.Web/sites/app/extensions/vfs/site/wwwroot/secrets/host.json"},
		{"GET", root + "Microsoft.Web/sites/app/extensions/zip/data/Functions/secrets"},
		{"GET", root + "Microsoft.Web/sites/app/extensions/scmvfs/x"},
		{"GET", root + "Microsoft.Web/sites/app/extensions/diagnostics/processes/0"},
		{"GET", root + "Microsoft.Web/sites/app/extensions/SettingsAPISample/settings"},
		{"GET", root + "Microsoft.Web/sites/app/extensions"},
		{"GET", root + "Microsoft.Web/sites/app/extensions/log"},
		{"GET", root + "Microsoft.Web/sites/app/extensions/MSDeploy/settings"},
		{"GET", root + "Microsoft.Web/sites/app/extensions/MSDeploy/log/x"},
		{"GET", root + "Microsoft.Web/sites/app/extensions/settings/log"},
		{"GET", root + "Microsoft.Web/sites/app/extensions/onedeploy/settings"},
		{"GET", root + "Microsoft.Web/sites/extensions/extensions/settings"},
		{"GET", root + "Microsoft.Web/sites/app/Extensions/Settings"},
		{"GET", root + "Microsoft.Web/\u017Fites/app/exten\u017Fions/settings"},
		{"POST", root + "Microsoft.Web/sites/app/extensions/command"},
		// Kudu's api/ routes after any other type, as before.
		{"GET", root + "Microsoft.Web/connections/c1/extensions/api/settings"},
		// Types follow the provider, wherever it is.
		{"GET", "/subscriptions/" + sub + "/resourceGroups/providers/providers/Microsoft.Web/sites/app/extensions/api/settings"},
		{"GET", "/subscriptions/" + sub + "/resourceGroups/demo/x/providers/Microsoft.Web/sites/app/extensions/api/settings"},
		// API connections that run their connector with stored credentials.
		{"GET", api + "/extensions/proxy/secrets/db/value"},
		{"GET", api + "/extensions/proxy/secrets/testconnection"},
		{"GET", root + "Microsoft.Web/connections/blob/extensions/proxy/datasets/default/files/f/content"},
		{"POST", api + "/dynamicInvoke"},
		// Letters that a comparison which upper-cases first reads as ASCII.
		{"GET", connection + "/\u017Fharedkey"},
		{"GET", root + "Microsoft.Automation/automationAccounts/a/agentReg\u0131strationInformation"},
		{"POST", root + "Microsoft.ApiManagement/service/s/namedValues/nv/l\u0131stValue"},
		{"GET", root + "Microsoft.ContainerService/managedClusters/c/acce\u017F\u017FProfiles/clusterAdmin"},
		{"GET", site + "/host/\u017Fystemkeys/_master"},
		{"GET", site + "/vfs/data/Functions/\u017Fecrets/host.json"},
		{"GET", root + "Micro\u017Foft.Web/sites/app/hostruntime/admin/host/systemkeys/_master"},
		{"GET", root + "Micro\u017Foft.AppConfiguration/configurationStores/c/keyValues"},
	} {
		call := gpp.ToolCall{Tool: armTool(tc.method), Arguments: raw(obj{"method": tc.method, "path": tc.path, "apiVersion": "2024-01-01"})}
		kind := d.Classify(gpp.ClassifyParams{Call: call, Connection: cfg})
		if kind.Kind != gpp.ClassificationDeny || kind.Reason != reason("azure_secret_action") {
			t.Errorf("%s %s: %s %s", tc.method, tc.path, kind.Kind, kind.Reason)
		}
	}
	// A provider keyword or namespace spelled with such letters still meets
	// the rule for sensitive services.
	for _, path := range []string{
		"/subscriptions/" + sub + "/resourceGroups/demo/prov\u0131ders/Microsoft.KeyVault/vaults/v",
		root + "Micro\u017Foft.KeyVault/vaults/v",
	} {
		call := gpp.ToolCall{Tool: "azure_api_read", Arguments: raw(obj{"path": path, "apiVersion": "2024-01-01"})}
		if kind := d.Classify(gpp.ClassifyParams{Call: call, Connection: cfg}); kind.Kind != gpp.ClassificationDeny || kind.Reason != errAccess.Error() {
			t.Errorf("%s: %s %s", path, kind.Kind, kind.Reason)
		}
	}
}

func TestARMOrdinaryPathsStayReads(t *testing.T) {
	d := workertest.Track(Drivers())["azure"]
	for _, path := range []string{
		"/subscriptions/" + sub + "/providers/Microsoft.Compute/sshPublicKeys",
		root + "Microsoft.Sql/servers/s1/keys",
		root + "Microsoft.Cdn/profiles/p/secrets",
		root + "Microsoft.Insights/components/c/ApiKeys",
		root + "Microsoft.Network/connections/c1",
		root + "Microsoft.ApiManagement/service/s/namedValues/nv",
		root + "Microsoft.Automation/automationAccounts/a/variables/v",
		root + "Microsoft.Automation/automationAccounts/a/webhooks",
		root + "Microsoft.Web/sites/app/processes/1234",
		root + "Microsoft.Web/sites/app/hostruntime/admin/vfs/site/wwwroot/wf/workflow.json",
		root + "Microsoft.Web/sites/app/hostruntime/admin/zip/site/wwwroot",
		root + "Microsoft.Web/sites/app/extensions/api/vfs/site/wwwroot/index.html",
		root + "Microsoft.Web/sites/app/slots/staging/extensions/api/zip/site/wwwroot",
		root + "Microsoft.Web/sites/app/extensions/MSDeploy",
		root + "Microsoft.Web/sites/app/extensions/vfs/site/wwwroot/index.html",
		root + "Microsoft.Web/sites/app/instances/i1/extensions/zip/site/wwwroot",
		root + "Microsoft.Web/sites/app/extensions/MSDeploy/log",
		root + "Microsoft.Web/sites/app/slots/staging/extensions/MSDeploy",
		root + "Microsoft.Web/sites/app/slots/staging/instances/i1/extensions/MSDeploy/log",
		root + "Microsoft.Web/sites/app/extensions/onedeploy",
		root + "Microsoft.Web/sites/app/extensions/ZipDeploy",
		root + "Microsoft.Web/sites/extensions",
		root + "Microsoft.Web/sites/extensions/slots/staging",
		root + "Microsoft.Web/sites/app/hostruntime/admin/host/status",
		root + "Microsoft.Web/sites/app/hostruntime/admin/functions/f",
		root + "Microsoft.Web/sites/app/hostruntime/admin",
		root + "Microsoft.Web/sites/app/hostruntime/runtime/zip/status",
		root + "Microsoft.Web/sites/app/hostruntime/runtime/webhooks/workflow/api/management/workflows/wf/runs",
		root + "Microsoft.Web/connections/c1",
		root + "Microsoft.Web/connections/kv/extensions/proxy/testconnection",
		root + "Microsoft.Web/connections/c1/extensions",
		root + "Microsoft.Web/connections/c1/details/proxy",
		// Files inside site/wwwroot whose paths hold extensions, and names
		// that only look like it.
		root + "Microsoft.Web/sites/app/extensions/api/vfs/site/wwwroot/sites/default/extensions/x.php",
		root + "Microsoft.Web/sites/app/extensions/api/vfs/site/wwwroot/w/sites/wiki1/extensions/Cite/extension.json",
		root + "Microsoft.Web/sites/app/extensions/api/vfs/site/wwwroot/data/slots/2026/extensions/list.json",
		root + "Microsoft.Web/sites/app/extensions/api/vfs/site/wwwroot/extensions/api/index.php",
		root + "Microsoft.Web/sites/sites/slots/extensions",
		root + "Microsoft.Web/sites/instances/functions/extensions",
		// Names that look like secret routes.
		root + "Microsoft.Compute/virtualMachines/sharedkey",
		root + "Microsoft.Web/sites/listdetails",
		root + "Microsoft.Web/sites/connections/slots/dynamicInvoke",
		root + "Microsoft.Sql/servers/hostruntime/keys",
		// Types that only contain the name of a secret route.
		root + "Microsoft.Example/widgets/w/listValueRanges",
		root + "Microsoft.Example/widgets/w/pricelistValue",
	} {
		call := gpp.ToolCall{Tool: "azure_api_read", Arguments: raw(obj{"path": path, "apiVersion": "2024-01-01"})}
		if kind := d.Classify(gpp.ClassifyParams{Call: call, Connection: cfg}); kind.Kind != gpp.ClassificationRead {
			t.Errorf("%s: %s %s", path, kind.Kind, kind.Reason)
		}
	}
}

// Deployments through a site's extensions and file changes under site/wwwroot
// stay changes that a person can approve.
func TestKuduDeploymentsAreChanges(t *testing.T) {
	d := workertest.Track(Drivers())["azure"]
	site := root + "Microsoft.Web/sites/app"
	for _, tc := range []struct{ method, path string }{
		{"PUT", site + "/extensions/MSDeploy"},
		{"PUT", site + "/slots/staging/extensions/onedeploy"},
		{"PUT", site + "/extensions/ZipDeploy"},
		{"PUT", site + "/extensions/api/vfs/site/wwwroot/index.html"},
		{"DELETE", site + "/instances/i1/extensions/vfs/site/wwwroot/old.txt"},
	} {
		call := gpp.ToolCall{Tool: armTool(tc.method), Arguments: raw(obj{"method": tc.method, "path": tc.path, "apiVersion": "2024-01-01"})}
		if kind := d.Classify(gpp.ClassifyParams{Call: call, Connection: cfg}); kind.Kind != gpp.ClassificationMutation {
			t.Errorf("%s %s: %s %s", tc.method, tc.path, kind.Kind, kind.Reason)
		}
	}
}

// Percent-encoding, empty and dot segments and a trailing slash never reach
// the route rules: the path is refused as it is.
func TestARMEncodedPathsAreRefused(t *testing.T) {
	d := workertest.Track(Drivers())["azure"]
	site := root + "Microsoft.Web/sites/app/extensions/"
	for _, path := range []string{
		site + "%73ettings",
		site + "vfs/site/wwwroot/%2E%2E/%2E%2E/data/Functions/secrets/host.json",
		site + "api/vfs/site/wwwroot/../../data/Functions/secrets/host.json",
		site + "./settings",
		site + "/settings",
		site + "settings/",
		site + `vfs\site\wwwroot\..\..\data`,
	} {
		call := gpp.ToolCall{Tool: "azure_api_read", Arguments: raw(obj{"path": path, "apiVersion": "2024-01-01"})}
		if kind := d.Classify(gpp.ClassifyParams{Call: call, Connection: cfg}); kind.Kind != gpp.ClassificationDeny || kind.Reason != reason("azure_path") {
			t.Errorf("%s: %s %s", path, kind.Kind, kind.Reason)
		}
	}
}

func TestARMMasksSecretValues(t *testing.T) {
	const w = weak
	policy := root + "Microsoft.ApiManagement/service/s/apis/a/policies/policy"
	site := root + "Microsoft.Web/sites/app/hostruntime/admin/vfs/site/wwwroot/"
	for _, tc := range []struct {
		name, method, path, body string
		masked                   int
		keep                     []string
	}{
		{"function key", "PUT", root + "Microsoft.Web/sites/app/functions/f/keys/k1",
			`{"properties":{"name":"k1","value":"` + w + `"}}`, 1, []string{`"name":"k1"`}},
		{"host function key", "PUT", root + "Microsoft.Web/sites/app/host/default/functionkeys/k2",
			`{"properties":{"name":"k2","value":"` + w + `"}}`, 1, []string{`"name":"k2"`}},
		{"string answer on a secret path", "GET", root + "Microsoft.Web/sites/app/functions/f/keys/k1",
			`"` + w + `"`, 1, nil},
		{"declared secret named values", "GET", root + "Microsoft.ApiManagement/service/s/namedValues",
			`{"value":[{"properties":{"displayName":"db-pass","value":"` + w + `","secret":true}},{"properties":{"displayName":"region","value":"westeurope","secret":false}},{"properties":{"displayName":"vault-ref","value":null,"secret":true}},{"properties":{"displayName":"old","value":"‹masked›","secret":true}}]}`,
			1, []string{"db-pass", `"value":"westeurope"`, `"value":null`}},
		{"declared secret attribute", "GET", root + "Microsoft.EventGrid/topics/t/eventSubscriptions/es",
			`{"properties":{"destination":{"properties":{"deliveryAttributeMappings":[{"name":"X-Tenant-Auth","type":"Static","properties":{"value":"` + w + `","isSecret":true}},{"name":"tenant","type":"Static","properties":{"value":"contoso","isSecret":false}}]}}}}`,
			1, []string{`"value":"contoso"`, "X-Tenant-Auth"}},
		{"secret flags", "GET", root + "Microsoft.Automation/automationAccounts/a/variables",
			`{"properties":{"parameters":[{"name":"a","isEncrypted":true,"value":"` + w + `"},{"name":"b","sensitive":true,"value":"` + w + `"},{"name":"c","isSensitive":true,"value":"` + w + `"},{"name":"d","secret":"True","value":"` + w + `"},{"name":"e","isEncrypted":false,"sensitive":false,"isSensitive":"false","value":"westeurope"}]}}`,
			5, []string{`"value":"westeurope"`}},
		{"template parameters", "GET", root + "Microsoft.Resources/templateSpecs/ts/versions/1.0",
			`{"properties":{"mainTemplate":{"parameters":{"dbConn":{"type":"secureString","defaultValue":"` + w + `"},"adminPassword":{"type":"string","defaultValue":"` + w + `"},"location":{"type":"string","defaultValue":"westeurope"}}}}}`,
			2, []string{`"defaultValue":"westeurope"`, "dbConn", "adminPassword"}},
		{"secure object parameter", "GET", root + "Microsoft.Resources/templateSpecs/ts/versions/2.0",
			`{"properties":{"mainTemplate":{"parameters":{"dbConfig":{"type":"secureObject","defaultValue":{"user":"` + w + `","password":"` + w + `"}}}}}}`,
			1, []string{`"defaultValue":"‹masked›"`}},
		{"process environment", "GET", root + "Microsoft.Web/sites/app/processes/1234",
			`{"properties":{"name":"w3wp","environment_variables":{"APPSETTING_Stripe":"` + w + `","WEBSITE_SITE_NAME":"` + w + `"}}}`,
			2, []string{"w3wp", "APPSETTING_Stripe"}},
		{"environment maps", "GET", root + "Microsoft.App/containerApps/ca",
			`{"properties":{"env":{"MODE":"` + w + `"},"envVars":{"LEVEL":"` + w + `"},"appSettings":{"Stripe":"` + w + `"},"connectionStrings":{"Db":"` + w + `"}}}`,
			4, []string{`"MODE"`, `"LEVEL"`, `"Stripe"`, `"Db"`}},
		{"environment list", "GET", root + "Microsoft.ContainerInstance/containerGroups/cg",
			`{"properties":{"containers":[{"name":"web","properties":{"environmentVariables":[{"name":"REGION","value":"` + w + `"},{"name":"DB","secureValue":"` + w + `"}]}}]}}`,
			2, []string{`"name":"REGION"`, `"name":"DB"`, `"name":"web"`}},
		{"application settings list", "GET", root + "Microsoft.Web/sites/app/config/web",
			`{"properties":{"appSettings":[{"name":"WEBSITE_RUN_FROM_PACKAGE","value":"1"},{"name":"Stripe","value":"` + w + `"}]}}`,
			2, []string{`"name":"WEBSITE_RUN_FROM_PACKAGE"`, `"name":"Stripe"`}},
		{"string answer with signature", "POST", root + "Microsoft.Network/virtualNetworkGateways/gw/getvpnprofilepackageurl",
			`"https://x.blob.core.windows.net/c/p.zip?sv=2020-08-04&sig=` + w + `"`, 1, []string{"p.zip?sv=2020-08-04&sig=‹masked›"}},
		{"relay send key", "GET", root + "Microsoft.Web/sites/app/hybridConnectionNamespaces/ns/relays/r",
			`{"properties":{"sendKeyName":"RootManageSharedAccessKey","sendKeyValue":"` + w + `","hostname":"db.internal"}}`,
			1, []string{"RootManageSharedAccessKey", "db.internal"}},
		{"backend credentials", "GET", root + "Microsoft.ApiManagement/service/s/backends/b",
			`{"properties":{"url":"https://func.example.net/api","credentials":{"certificateIds":["/certificates/c1"],"header":{"x-functions-key":["` + w + `"],"X-Backend-Auth":["` + w + `"]},"query":{"code":["` + w + `"]}}}}`,
			3, []string{"https://func.example.net/api", "X-Backend-Auth", "/certificates/c1"}},
		{"backend authorization", "GET", root + "Microsoft.ApiManagement/service/s/backends/b2",
			`{"properties":{"url":"https://backend.example.net","credentials":{"authorization":{"scheme":"Basic","parameter":"` + w + `"}}}}`,
			1, []string{`"scheme":"Basic"`}},
		{"cluster storage key", "GET", root + "Microsoft.HDInsight/clusters/c/configurations/core-site",
			`{"fs.azure.account.key.store.blob.core.windows.net":"` + w + `","fs.defaultFS":"abfs://c@store.dfs.core.windows.net"}`,
			1, []string{"abfs://c@store.dfs.core.windows.net"}},
		{"machine key", "GET", root + "Microsoft.Web/sites/app/config/web",
			`{"properties":{"machineKey":{"validation":"HMACSHA256","validationKey":"` + w + `","decryption":"AES","decryptionKey":"` + w + `"}}}`,
			2, []string{"HMACSHA256", `"decryption":"AES"`}},
		{"vault extended info", "GET", root + "Microsoft.RecoveryServices/vaults/v/extendedInformation/vaultExtendedInfo",
			`{"properties":{"integrityKey":"` + w + `","encryptionKey":"` + w + `","encryptionKeyThumbprint":"ABCD","algorithm":"None"}}`,
			2, []string{`"encryptionKeyThumbprint":"ABCD"`, `"algorithm":"None"`}},
		{"push certificate key", "GET", root + "Microsoft.NotificationHubs/namespaces/ns/notificationHubs/h",
			`{"properties":{"apnsCredential":{"properties":{"certificateKey":"` + w + `","endpoint":"https://api.push.apple.com:443/3/device","thumbprint":"ABCD"}}}}`,
			1, []string{"https://api.push.apple.com:443/3/device", `"thumbprint":"ABCD"`}},
		{"function trigger URL", "GET", root + "Microsoft.Insights/actionGroups/ag",
			`{"properties":{"azureFunctionReceivers":[{"name":"notify","httpTriggerUrl":"https://f.azurewebsites.net/api/h?code=` + w + `"}]}}`,
			1, []string{`"name":"notify"`, "https://f.azurewebsites.net/api/h?code=‹masked›"}},
		{"portal sign-in URL", "POST", root + "Microsoft.ApiManagement/service/s/users/u/generateSsoUrl",
			`{"value":"https://contoso.developer.azure-api.net/signin-sso?token=` + w + `"}`, 1, []string{"signin-sso?token=‹masked›"}},
		{"query secrets", "GET", root + "Microsoft.Insights/actionGroups/ag2",
			`{"properties":{"webhookReceivers":[{"name":"hook","serviceUri":"https://x.azure-api.net/hook?subscription-key=` + w + `"},{"name":"api","serviceUri":"https://api.example.com/x?api-key=` + w + `&apikey=` + w + `&api_key=` + w + `&client_secret=` + w + `&region=eu"},{"name":"items","serviceUri":"https://api.example.com/v1/items?access_token=` + w + `&page=2"}]}}`,
			6, []string{"hook?subscription-key=‹masked›", "x?api-key=‹masked›&apikey=‹masked›&api_key=‹masked›&client_secret=‹masked›&region=eu", "items?access_token=‹masked›&page=2"}},
		{"query secret in XML", "GET", policy,
			`{"properties":{"format":"rawxml","value":"<policies><inbound><set-backend-service base-url=\"https://f.azurewebsites.net/api/h?x=1&amp;code=` + w + `\" /></inbound></policies>"}}`,
			1, []string{"api/h?x=1&amp;code=‹masked›"}},
		{"policy values", "GET", policy,
			`{"properties":{"format":"xml","value":"<policies><inbound><set-header name=\"x-api-key\" exists-action=\"override\"><value>` + w + `</value></set-header><set-query-parameter name='code' exists-action='override'><value>` + w + `</value></set-query-parameter><check-header name=\"Authorization\" failed-check-httpcode=\"401\"><value>Bearer ` + w + `</value></check-header><set-header name=\"Ocp-Apim-Subscription-Key\"><value>\n` + w + `\n</value></set-header><set-header name=\"x-trace\"><value>trace-on</value></set-header></inbound></policies>"}}`,
			4, []string{`name=\"x-api-key\" exists-action=\"override\"><value>‹masked›</value>`, `<set-header name=\"x-trace\"><value>trace-on</value>`}},
		{"policy claims after a secret header", "GET", policy,
			`{"properties":{"format":"xml","value":"<policies><inbound><set-header name=\"x-api-key\"><value>` + w + `</value></set-header><validate-jwt header-name=\"Authorization\"><required-claims><claim name=\"aud\"><value>api://backend</value></claim></required-claims></validate-jwt></inbound></policies>"}}`,
			1, []string{"<value>api://backend</value>"}},
		{"policy value with attributes", "GET", policy,
			`{"properties":{"format":"xml","value":"<policies><inbound><set-header name=\"Ocp-Apim-Subscription-Key\" exists-action=\"override\"><value xml:space=\"preserve\">` + w + `</value><value></value><value> </value><value xml:space=\"preserve\" /></set-header><set-header name=\"x-trace\"><value>trace-on</value></set-header></inbound></policies>"}}`,
			1, []string{`<value xml:space=\"preserve\">‹masked›</value><value></value><value> </value><value xml:space=\"preserve\" />`, "<value>trace-on</value>"}},
		{"policy variables", "GET", policy,
			`{"properties":{"format":"xml","value":"<policies><inbound><set-variable name=\"apiKey\" value=\"` + w + `\" /><set-variable value='` + w + `' name='backendSecret'/><set-variable name=\"code\" value=\"` + w + `\"></set-variable><set-variable name=\"token\" value=\"\" /><set-variable name=\"region\" value=\"westeurope\" /></inbound></policies>"}}`,
			3, []string{`<set-variable name=\"apiKey\" value=\"‹masked›\" />`, `<set-variable value='‹masked›' name='backendSecret'/>`, `<set-variable name=\"code\" value=\"‹masked›\"></set-variable>`, `<set-variable name=\"token\" value=\"\" />`, `<set-variable name=\"region\" value=\"westeurope\" />`}},
		{"raw policy expressions", "GET", policy,
			`{"properties":{"format":"rawxml","value":"<policies><inbound><set-variable name=\"clientSecret\" value=\"@(context.Variables.GetValueOrDefault<string>(\"fallback\", \"` + w + `\"))\" /><set-variable name=\"apiKey\" value=\"@{ return \"` + w + `\"; }\" /><set-variable name='token' value='@(context.Request.Headers.GetValueOrDefault(\"X-Key\", \"\").Trim(' ') + \"` + w + `\")' /></inbound></policies>"}}`,
			3, []string{`value=\"@(context.Variables.GetValueOrDefault<string>(\"fallback\", \"‹masked›\"))\" />`, `value=\"@{ return \"‹masked›\"; }\" />`, `value='@(context.Request.Headers.GetValueOrDefault(\"X-Key\", \"\").Trim(' ') + \"‹masked›\")' />`}},
		{"policy signing and decryption keys", "GET", policy,
			`{"properties":{"format":"xml","value":"<policies><inbound><validate-jwt header-name=\"Authorization\"><issuer-signing-keys><key>` + w + `</key><key certificate-id=\"c1\" /><key certificate-id=\"c2\"></key><key id=\"k3\">` + w + `</key></issuer-signing-keys><decryption-keys><key>` + w + `</key></decryption-keys><required-claims><claim name=\"aud\"><value>api://backend</value></claim></required-claims></validate-jwt></inbound></policies>"}}`,
			3, []string{`<key certificate-id=\"c1\" />`, `<key certificate-id=\"c2\"></key>`, `<key id=\"k3\">‹masked›</key>`, "<value>api://backend</value>"}},
		{"slot differences", "POST", root + "Microsoft.Web/sites/app/slotsdiffs",
			`{"value":[{"properties":{"settingName":"Stripe","settingType":"AppSetting","valueInCurrentSlot":"` + w + `","valueInTargetSlot":"` + w + `"}}]}`,
			2, []string{`"settingName":"Stripe"`, "AppSetting"}},
		{"shareable links", "POST", root + "Microsoft.Network/bastionHosts/b/getShareableLinks",
			`{"value":[{"vm":{"id":"` + vm + `"},"bsl":"https://bst-1.bastion.azure.com/api/shareable-url/` + w + `","createdAt":"2026-12-01T00:00:00Z"}]}`,
			1, []string{vm, "2026-12-01T00:00:00Z"}},
		{"web test headers", "GET", root + "Microsoft.Insights/webtests/w",
			`{"properties":{"Request":{"RequestUrl":"https://app.example.com/health","Headers":[{"key":"Authorization","value":"Bearer ` + w + `"},{"key":"Proxy-Authorization","value":"Basic ` + w + `"},{"key":"Cookie","value":"session=` + w + `"},{"key":"Set-Cookie","value":"id=` + w + `"},{"key":"Accept","value":"application/json"}]}}}`,
			4, []string{"https://app.example.com/health", `"value":"application/json"`, `"key":"Authorization"`, `"key":"Set-Cookie"`}},
		{"batch environment", "GET", root + "Microsoft.Batch/batchAccounts/b/pools/p",
			`{"properties":{"startTask":{"commandLine":"/bin/sh -c run.sh","environmentSettings":[{"name":"DB_PASSWORD","value":"` + w + `"},{"name":"REGION","value":"westeurope"}]}}}`,
			1, []string{"DB_PASSWORD", `"value":"westeurope"`, "/bin/sh -c run.sh"}},
		{"workflow raw authentication", "GET", root + "Microsoft.Logic/workflows/wf",
			`{"properties":{"definition":{"actions":{"Call":{"type":"Http","inputs":{"uri":"https://api.example.com","authentication":{"type":"Raw","value":"Bearer ` + w + `"}}}}}}}`,
			1, []string{"https://api.example.com", `"type":"Raw"`}},
		{"workflow queries", "GET", root + "Microsoft.Logic/workflows/wf2",
			`{"properties":{"definition":{"actions":{"Call":{"type":"Http","inputs":{"uri":"https://f.azurewebsites.net/api/h","queries":{"Code":"` + w + `","sig":"` + w + `","subscription-key":"` + w + `","page":"2"}}}}}}}`,
			3, []string{`"page":"2"`}},
		{"front door header action", "GET", root + "Microsoft.Network/frontDoors/fd/rulesEngines/re",
			`{"properties":{"rules":[{"name":"r1","action":{"requestHeaderActions":[{"headerActionType":"Overwrite","headerName":"X-Origin-Secret","value":"` + w + `"},{"headerActionType":"Overwrite","headerName":"X-Trace","value":"trace-on"}]}}]}}`,
			1, []string{"X-Origin-Secret", `"value":"trace-on"`}},
		{"rule set header action", "GET", root + "Microsoft.Cdn/profiles/p/ruleSets/rs/rules/r",
			`{"properties":{"actions":[{"name":"ModifyRequestHeader","parameters":{"typeName":"DeliveryRuleHeaderActionParameters","headerAction":"Overwrite","headerName":"x-api-key","value":"` + w + `"}}]}}`,
			1, []string{`"headerName":"x-api-key"`}},
		{"gateway header rewrite", "GET", root + "Microsoft.Network/applicationGateways/agw",
			`{"properties":{"rewriteRuleSets":[{"name":"rs","properties":{"rewriteRules":[{"name":"r","actionSet":{"requestHeaderConfigurations":[{"headerName":"Ocp-Apim-Subscription-Key","headerValue":"` + w + `"},{"headerName":"X-Forwarded-Host","headerValue":"contoso.example"}]}}]}}]}}`,
			1, []string{"Ocp-Apim-Subscription-Key", `"headerValue":"contoso.example"`}},
		{"deployment outputs", "GET", root + "Microsoft.Resources/deployments/d",
			`{"properties":{"outputs":{"storageKey":{"type":"String","value":"` + w + `"},"vpnPsk":{"type":"String","value":"` + w + `"},"endpoint":{"type":"String","value":"https://store.blob.core.windows.net/"}}}}`,
			2, []string{"https://store.blob.core.windows.net/"}},
		{"functions secrets file", "GET", site + "host.json",
			`{"masterKey":{"name":"master","value":"` + w + `","encrypted":false},"functionKeys":[{"name":"default","value":"` + w + `","encrypted":false}],"systemKeys":[{"name":"durabletask_extension","value":"` + w + `","encrypted":false}],"hostName":"app.azurewebsites.net"}`,
			3, []string{"durabletask_extension", "app.azurewebsites.net"}},
		{"settings file with a byte order mark", "GET", site + "local.settings.json",
			"\ufeff" + `{"IsEncrypted":false,"Values":{"DB_PASSWORD":"` + w + `","StripeApiKey":"` + w + `","REGION":"westeurope"}}`,
			2, []string{`"REGION":"westeurope"`}},
		{"secret text", "GET", root + "Microsoft.Resources/templateSpecs/ts",
			`{"properties":{"description":"DefaultEndpointsProtocol=https;AccountName=a;AccountKey=` + w + `;EndpointSuffix=core.windows.net","notes":"-----BEGIN RSA PRIVATE KEY-----\n` + w + `\n-----END RSA PRIVATE KEY-----","tags":["Endpoint=sb://x/;SharedAccessKeyName=k;SharedAccessKey=` + w + `"]}}`,
			3, nil},
		{"pair parents", "GET", root + "Microsoft.Devices/IotHubs/h2",
			`{"properties":{"keys":[{"name":"k1","value":"` + w + `"}],"settings":{"value":"` + w + `"}}}`,
			2, []string{`"name":"k1"`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text, result := armResult(t, tc.method, tc.path, tc.body)
			if strings.Contains(text, weak) {
				t.Fatalf("secret returned: %s", text)
			}
			if fmt.Sprint(result["masked"]) != fmt.Sprint(tc.masked) {
				t.Fatalf("masked %v, want %d: %s", result["masked"], tc.masked, text)
			}
			for _, k := range tc.keep {
				if !strings.Contains(text, k) {
					t.Fatalf("%q hidden: %s", k, text)
				}
			}
		})
	}
}

// Every type or action segment that ends in a secret word makes value, key,
// key1 and key2 secrets, and only those.
func TestARMSecretPathsMaskValues(t *testing.T) {
	const w = weak
	body := `{"properties":{"name":"primary","value":"` + w + `","key":"` + w + `","key1":"` + w + `","key2":"` + w + `"}}`
	for _, path := range []string{
		root + "Microsoft.ContainerRegistry/registries/r/tokens/t1",
		root + "Microsoft.Example/widgets/w/accessToken",
		root + "Microsoft.Example/widgets/w/administratorPasswords/p",
		root + "Microsoft.Example/widgets/w/password",
		root + "Microsoft.DevTestLab/labs/l/users/u/secrets/s",
		root + "Microsoft.Example/widgets/w/secrets/s/versions/1",
		root + "Microsoft.Example/widgets/w/secret",
		root + "Microsoft.Automation/automationAccounts/a/credentials/c",
		root + "Microsoft.Example/widgets/w/credential",
		root + "Microsoft.Example/widgets/w/signingKey",
	} {
		text, result := armResult(t, "GET", path, body)
		if strings.Contains(text, weak) || fmt.Sprint(result["masked"]) != "4" || !strings.Contains(text, `"name":"primary"`) {
			t.Errorf("%s: %s", path, text)
		}
	}
}

func TestARMKeepsOrdinaryValues(t *testing.T) {
	for _, tc := range []struct{ name, path, body string }{
		{"storage account", account,
			`{"id":"` + account + `","tags":{"owner":"data-team"},"properties":{"keyCreationTime":{"key1":"2026-01-01T00:00:00Z"},"encryption":{"keySource":"Microsoft.Keyvault","keyvaultproperties":{"keyname":"cmk","keyvaulturi":"https://v.vault.azure.net"}},"keyVaultId":"/vaults/v"}}`},
		{"metrics of a resource named like a secret", root + "Microsoft.Compute/virtualMachines/rotate-keys/providers/Microsoft.Insights/metrics",
			`{"value":[{"name":{"value":"Percentage CPU"},"timeseries":[{"metadatavalues":[{"name":{"value":"LUN"},"value":"0"}]}]}]}`},
		{"key metadata", root + "Microsoft.Sql/servers/s1/keys",
			`{"value":[{"name":"ServiceManaged","properties":{"serverKeyType":"ServiceManaged","uri":"https://v.vault.azure.net/keys/k/1","thumbprint":"ABCD"}}]}`},
		{"public keys", "/subscriptions/" + sub + "/providers/Microsoft.Compute/sshPublicKeys",
			`{"value":[{"name":"ops","properties":{"publicKey":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOps ops@example"}}]}`},
		{"ordinary name and value pairs", root + "Microsoft.Devices/IotHubs/h",
			`{"properties":{"routing":{"enrichments":[{"key":"deviceLocation","value":"$twin.tags.location"}]},"parameters":[{"name":"tokenLifetime","value":"3600"},{"name":"PasswordPolicy","value":"strict"}]}}`},
		{"ordinary headers", root + "Microsoft.Network/applicationGateways/agw",
			`{"properties":{"rewriteRuleSets":[{"name":"rs","properties":{"rewriteRules":[{"name":"r","actionSet":{"requestHeaderConfigurations":[{"headerName":"X-Forwarded-Host","headerValue":"contoso.example"}],"responseHeaderConfigurations":[{"headerName":"Strict-Transport-Security","value":"max-age=31536000"}]}}]}}]}}`},
		{"ordinary queries", root + "Microsoft.Logic/workflows/wf",
			`{"properties":{"definition":{"actions":{"Call":{"type":"Http","inputs":{"uri":"https://api.example.com/v1/items?codec=h264&tokenize=1&sigma=2&country_code=US","queries":{"page":"2","region":"eu"}}}}}}}`},
		{"ordinary policy", root + "Microsoft.ApiManagement/service/s/apis/a/policies/policy",
			`{"properties":{"format":"xml","value":"<policies><inbound><set-header name=\"x-functions-key\" exists-action=\"delete\" /><validate-jwt header-name=\"Authorization\"><required-claims><claim name=\"aud\"><value>api://backend</value></claim></required-claims></validate-jwt><set-header name=\"x-trace\"><value>trace-on</value></set-header><set-query-parameter name=\"api-version\"><value>2024-01-01</value></set-query-parameter></inbound></policies>"}}`},
		{"ordinary policy variables and keys", root + "Microsoft.ApiManagement/service/s/apis/a/policies/policy",
			`{"properties":{"format":"rawxml","value":"<policies><inbound><set-variable name=\"isMobile\" value=\"@(context.Request.Headers.GetValueOrDefault(\"User-Agent\",\"\").Contains(\"iPhone\"))\" /><set-variable name='region' value='westeurope' /><set-variable name=\"authHeader\" value=\"Authorization\" /><cache-store-value key=\"rates\" value=\"@(context.Variables[\"rates\"])\" duration=\"60\" /><validate-jwt header-name=\"Authorization\"><issuer-signing-keys><key certificate-id=\"c1\" /><key n=\"modulus\" e=\"AQAB\" /></issuer-signing-keys></validate-jwt><set-header name=\"x-trace\" exists-action=\"override\"><value xml:space=\"preserve\">trace-on</value></set-header><emit-metric name=\"Requests\" value=\"1\"><dimension name=\"API ID\" value=\"@(context.Api.Id)\" /></emit-metric></inbound></policies>"}}`},
		{"key descriptions", root + "Microsoft.ContainerService/managedClusters/c",
			`{"properties":{"encryptionKeyAlgorithm":"RSA-OAEP","privateKeyPath":"/etc/ssl/private/tls.key","passwordSecretIdentifier":"https://v.vault.azure.net/secrets/db","ssl.client.key.file":"/etc/ssl/client.key"}}`},
		{"plain variable", root + "Microsoft.Automation/automationAccounts/a/variables/v",
			`{"properties":{"isEncrypted":false,"value":"\"westeurope\""}}`},
		{"type that only contains a secret word", root + "Microsoft.Example/tokenizers/t",
			`{"properties":{"value":"v1","key":"k1","key1":"a","key2":"b"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text, result := armResult(t, "GET", tc.path, tc.body)
			if strings.Contains(text, masked) || fmt.Sprint(result["masked"]) != "0" {
				t.Fatalf("ordinary data masked: %s", text)
			}
		})
	}
}

// tokenPolicy is the usual API Management pattern that fetches a token,
// caches it and sends it on. It holds no literal secret, only named values and
// expressions.
const tokenPolicy = `<policies><inbound><base /><cache-lookup-value key="backend-token" variable-name="token" /><choose><when condition="@(!context.Variables.ContainsKey(&quot;token&quot;))"><send-request mode="new" response-variable-name="tokenResponse" timeout="20" ignore-error="false"><set-url>https://login.microsoftonline.com/{{tenant-id}}/oauth2/v2.0/token</set-url><set-method>POST</set-method><set-header name="Content-Type" exists-action="override"><value>application/x-www-form-urlencoded</value></set-header><set-body>@($&quot;grant_type=client_credentials&amp;client_id={{client-id}}&amp;scope={{scope}}&quot;)</set-body></send-request><set-variable name="token" value="@((string)((IResponse)context.Variables[&quot;tokenResponse&quot;]).Body.As&lt;JObject&gt;()[&quot;access_token&quot;])" /><set-variable name="tokenExpiresIn" value="@((int)((IResponse)context.Variables[&quot;tokenResponse&quot;]).Body.As&lt;JObject&gt;()[&quot;expires_in&quot;])" /><cache-store-value key="backend-token" value="@((string)context.Variables[&quot;token&quot;])" duration="3000" /></when></choose><set-variable name="code" value="@(context.Request.Url.Query.GetValueOrDefault(&quot;code&quot;, &quot;&quot;))" /><set-variable name="apiKey" value="{{backend-api-key}}" /><set-header name="Authorization" exists-action="override"><value>@(&quot;Bearer &quot; + (string)context.Variables[&quot;token&quot;])</value></set-header></inbound></policies>`

// The code and named values of a policy stay readable in both formats; only
// the literal text that a secret header sends is masked.
func TestARMKeepsPolicyCode(t *testing.T) {
	policy := root + "Microsoft.ApiManagement/service/s/apis/a/policies/policy"
	rawxml := strings.NewReplacer("&quot;", `"`, "&lt;", "<", "&gt;", ">", "&amp;", "&").Replace(tokenPolicy)
	for format, value := range map[string]string{"xml": tokenPolicy, "rawxml": rawxml} {
		_, result := armResult(t, "GET", policy, string(raw(obj{"properties": obj{"format": format, "value": value}})))
		want := strings.Replace(value, "Bearer ", masked+" ", 1)
		if got := str(at(object(result["body"]), "properties", "value")); got != want || fmt.Sprint(result["masked"]) != "1" {
			t.Errorf("%s: masked %v\n%s", format, result["masked"], got)
		}
	}
}

// A policy whose secrets hold "> <" in strings of their expressions is masked
// as it is alone, also after a value of lookup names each followed by a '<'
// that the scan looks ahead from once (see generics).
func TestARMPolicyAfterLookaheadChains(t *testing.T) {
	path := root + "Microsoft.ApiManagement/service/s/apis/orders/policies/policy"
	policy := `<policies><inbound><base /><set-header name="x-functions-key" exists-action="override"><value>@("fk-7h2> <` + weak + `")</value></set-header>` +
		`<set-variable name="apiKey" value="@("ak-1> <` + weak + `")" /><set-variable name="region" value="westeurope" /></inbound></policies>`
	want := `<policies><inbound><base /><set-header name="x-functions-key" exists-action="override"><value>@("` + masked + `")</value></set-header>` +
		`<set-variable name="apiKey" value="@("` + masked + `")" /><set-variable name="region" value="westeurope" /></inbound></policies>`
	for _, units := range []int{0, 100, 1000} {
		plant := ""
		if units > 0 {
			plant = `<set-variable name="apiKey" value="@(` + strings.Repeat("Value<", units) + `)" />`
		}
		_, result := armResult(t, "GET", path, string(raw(obj{"id": path, "properties": obj{"format": "rawxml", "value": plant + policy}})))
		if got := str(at(object(result["body"]), "properties", "value")); got != plant+want || fmt.Sprint(result["masked"]) != "2" {
			t.Errorf("%d units: masked %v\n%s", units, result["masked"], got)
		}
	}
}

// A crafted tag before a policy that makes the scan reach the final reading,
// and a crafted expression whose code runs on through the policy, leave no
// secret of the policy readable, wherever its value stands.
func TestARMPolicyAfterCodeReadBefore(t *testing.T) {
	path := root + "Microsoft.ApiManagement/service/s/apis/orders/policies/policy"
	plant := `<a` + strings.Repeat(` a="@(/*" b="@((/*"`, 16) + ` ! x*/` + strings.Repeat("x+", 200) + "x;\n" + `<set-variable x="@(`
	policy := `<policies><inbound><set-variable name="region" value="westeurope" />` +
		`<set-variable value="@(context.Variables.GetValueOrDefault<string>("k", "` + weak + `"))" name="clientSecret" /><base /></inbound></policies>`
	_, result := armResult(t, "GET", path, string(raw(obj{"id": path, "properties": obj{"format": "rawxml", "value": plant + policy}})))
	if got := str(at(object(result["body"]), "properties", "value")); strings.Contains(got, weak) || !strings.HasPrefix(got, plant) || fmt.Sprint(result["masked"]) != "1" {
		t.Errorf("masked %v\n%s", result["masked"], got[min(len(plant), len(got)):])
	}
}

// An answer that is not JSON is shown as text. One cut at the read limit is
// JSON without its end, and shown not at all.
func TestARMRawAnswers(t *testing.T) {
	text, result := armResult(t, "GET", root+"Microsoft.Network/connections", "upstream said: https://x.blob.core.windows.net/c?sig="+weak)
	if result["body"] != "upstream said: https://x.blob.core.windows.net/c?sig="+masked || fmt.Sprint(result["masked"]) != "1" {
		t.Fatal(text)
	}
	if text, result = armResult(t, "GET", root+"Microsoft.Network/connections", "null"); result["body"] != nil {
		t.Fatal(text)
	}
	big := `{"value":[{"name":"c1","properties":{"sharedKey":"` + weak + `"}},{"name":"` + strings.Repeat("x", 9<<20) + `"}]}`
	text, result = armResult(t, "GET", root+"Microsoft.Network/connections", big)
	if strings.Contains(text, weak) || result["body"] != nil || result["truncated"] != true {
		t.Fatal(clip(text, 1024))
	}
	// Text that opens like an array or an object is text too, however its
	// brackets nest, unless it starts as JSON nested deeper than encoding/json
	// reads (see TestARMAnswerTooDeep): an INI file, logs whose entries open
	// with a bracket, a printed list that never closes and a file of one JSON
	// document per line.
	entry := `[2026-12-19 10:00:00] production.ERROR: Unclosed '[' on line 12 {"exception":"[object] (ParseError(code: 0): Unclosed '[' on line 12 at /home/site/wwwroot/app/Http/Controllers/OrderController.php:12)"}` + "\n"
	for _, body := range []string{
		"[core]\nmode=fast\n[log]\nlevel=info\n",
		"trace: " + strings.Repeat("[", 600),
		strings.Repeat(entry, 600),
		strings.Repeat("[INFO [main] started\n", 600),
		"[" + strings.Repeat("[1, 2, \n", 600),
		strings.Repeat(`{"a":0}`+"\n", (5<<20)/8),
	} {
		if text, result = armResult(t, "GET", root+"Microsoft.Web/sites/app/extensions/api/vfs/site/wwwroot/app.log", body); result["body"] != clip(body, 1024) {
			t.Fatal(clip(text, 1024))
		}
	}
}

// A long text made of tags, strings, comments and values that never close is
// read once and stays as it is.
func TestARMLongTextStaysReadable(t *testing.T) {
	path := root + "Microsoft.Web/sites/app"
	for _, unit := range []string{`<a b="@(<x c="d">`, `<a b="@{<x c="d">`, `<a b='@(<x c='d'>`, `<key><set-header name="x">`, `<value><set-header name="x">`,
		`<a b="@(/* `, `<a b='@(" `, `<a name="apiKey" `, `<set-header name="x-api-key"><value>`} {
		text := strings.Repeat(unit, (128<<10)/len(unit))
		_, result := armResult(t, "GET", path, string(raw(obj{"id": path, "properties": obj{"description": text}})))
		if str(at(object(result["body"]), "properties", "description")) != text || fmt.Sprint(result["masked"]) != "0" || result["truncated"] != false {
			t.Errorf("%q: masked %v, truncated %v", unit, result["masked"], result["truncated"])
		}
		// The scan reads each byte of it a few times at most, far within the
		// budget past which it would fall back.
		s := newPolicyScan(text)
		s.run()
		if s.steps > 6*len(text) || s.fallback {
			t.Errorf("%q: %d steps for %d bytes, fallback %v", unit, s.steps, len(text), s.fallback)
		}
	}
}

// A text answer cut to its first 1024 characters may end inside a secret
// <value> or <key> that wraps over lines: what follows its opening tag is
// masked to the cut, and the mark of the cut stays.
func TestARMClippedTextMasksToTheCut(t *testing.T) {
	path := root + "Microsoft.Web/sites/app/extensions/api/vfs/site/wwwroot/gateway/policy.xml"
	prose := strings.Repeat("Gateway notes for the orders API. ", 28)
	lines := strings.Repeat("MIIBIjANBgkqhkiG9w0BAQEFAAOC\n", 8)
	for _, tc := range []struct{ open, close string }{
		{"<issuer-signing-keys><key>\n", "</key></issuer-signing-keys>"},
		{`<set-header name="x-api-key"><value>`, "</value></set-header>"},
	} {
		_, result := armResult(t, "GET", path, prose+tc.open+lines+tc.close)
		body := str(result["body"])
		if body != prose+tc.open+masked+"…" || fmt.Sprint(result["masked"]) != "1" {
			t.Errorf("masked %v\n%s", result["masked"], body)
		}
	}
	// A cut text with nothing to mask keeps the mark of the cut, and one
	// masked whole has none.
	_, result := armResult(t, "GET", path, prose+prose)
	if body := str(result["body"]); body != clip(prose+prose, 1024) || fmt.Sprint(result["masked"]) != "0" {
		t.Errorf("masked %v\n%s", result["masked"], body)
	}
	_, result = armResult(t, "GET", path, prose+"DefaultEndpointsProtocol=https;AccountName=a;AccountKey="+weak+";"+prose)
	if body := str(result["body"]); body != masked || fmt.Sprint(result["masked"]) != "1" {
		t.Errorf("masked %v\n%s", result["masked"], body)
	}
}

// When the call ends while its answer is masked, the masking stops and masks
// what it has not read. A read reports the end of the call rather than an
// answer with parts hidden; a change was sent, and reports its answer so, as
// an error would invite sending it again.
func TestARMReportsTheEndOfTheCall(t *testing.T) {
	d := workertest.Track(Drivers())["azure"]
	path := root + "Microsoft.Web/sites/app"
	policies := strings.Repeat(`<set-variable name="region" value="@(context.Variables[&quot;r&quot;])" />`, 20000)
	for _, tc := range []struct {
		method, text string
		stopped      bool // masking stops: the text holds tags
	}{
		// An answer with nothing to mask is whole, however late it is.
		{"GET", "ordinary text, nothing to mask", false},
		{"GET", policies, true},
		{"DELETE", "ordinary text, nothing to mask", false},
		{"DELETE", policies, true},
	} {
		method, text := tc.method, tc.text
		ctx, cancel := context.WithCancel(t.Context())
		var seen []string
		s := armServer(t, string(raw(obj{"id": path, "properties": obj{"description": text}})), &seen)
		do := s.Do
		s.Do = func(r *http.Request) (*http.Response, error) {
			res, e := do(r)
			if r.URL.Host == "management.azure.com" {
				// The answer arrives as the call ends.
				cancel()
			}
			return res, e
		}
		tool := armTool(method)
		args := raw(obj{"method": method, "path": path, "apiVersion": "2024-01-01"})
		p := gpp.ExecuteParams{Tool: tool, Arguments: args, Connection: cfg, Limits: limits, Policy: gpp.PolicyView{Limits: &limits}}
		if method != "GET" {
			prepared, e := d.Prepare(t.Context(), s, gpp.PrepareParams{Call: gpp.ToolCall{Tool: tool, Arguments: args}, Connection: cfg, Limits: limits})
			if e != nil || prepared.Preview == nil {
				t.Fatal(e)
			}
			p.Approved, p.ApprovalID, p.ApprovedPayload = true, "approved", prepared.Preview.Payload
		}
		res, e := d.Execute(ctx, s, p)
		cancel()
		if len(seen) != 1 {
			t.Fatal(method, seen)
		}
		if method == "GET" && tc.stopped {
			if !errors.Is(e, context.Canceled) {
				t.Fatal(e)
			}
			continue
		}
		result := object(decode(res.StructuredContent))
		description := str(at(object(result["body"]), "properties", "description"))
		noted := slices.Contains(stringsOf(result["notes"]), "Masking stopped when the call ended: the rest of the answer is masked.")
		if e != nil || res.IsError || res.Truncated != tc.stopped || result["truncated"] != tc.stopped || noted != tc.stopped {
			t.Fatalf("%s, stopped %v: %v, truncated %v, notes %v", method, tc.stopped, e, res.Truncated, result["notes"])
		}
		if tc.stopped && (!strings.HasSuffix(description, masked) || !strings.HasPrefix(text, strings.TrimSuffix(description, masked))) || !tc.stopped && description != text {
			t.Fatalf("%s: %.200s", method, description)
		}
	}
}

// A Service Bus read masks each message while it holds the message's lock.
// When the call ends while the read releases the locks, the messages, masked
// in full, are shown with a note that the locks left will expire.
func TestBusReadMasksBeforeReleasing(t *testing.T) {
	d := workertest.Track(Drivers())["azure"]
	f := &fixture{t: t}
	s := f.session()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	const count = 3
	locks, releases := 0, 0
	do := s.Do
	s.Do = func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "my-bus.servicebus.windows.net" {
			return do(r)
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/head"):
			if locks++; locks > count {
				return answer(204, nil), nil
			}
			res := answer(201, `<set-header name="x-api-key" exists-action="override"><value>`+weak+`</value></set-header>`)
			res.Header.Set("BrokerProperties", fmt.Sprintf(`{"LockToken":"lock%d","MessageId":"m%d","SequenceNumber":%d}`, locks, locks, 100+locks))
			return res, nil
		case r.Method == "PUT":
			// The call ends while the first lock is released, and no release
			// succeeds.
			releases++
			cancel()
			return nil, ctx.Err()
		}
		t.Fatalf("unexpected request %s %s", r.Method, r.URL)
		return nil, nil
	}
	args := raw(obj{"namespace": busID, "queue": "abc", "count": count})
	res, e := d.Execute(ctx, s, gpp.ExecuteParams{Tool: "azure_servicebus_read", Arguments: args, Connection: cfg, Limits: limits, Policy: gpp.PolicyView{Limits: &limits}})
	result := object(decode(res.StructuredContent))
	messages := list(result["messages"])
	if e != nil || len(messages) != count || fmt.Sprint(result["masked"]) != fmt.Sprint(count) || releases != count || strings.Contains(string(res.StructuredContent), weak) {
		t.Fatalf("%v, %d messages, %d releases: %s", e, len(messages), releases, res.StructuredContent)
	}
	for _, m := range messages {
		if text := str(object(m)["text"]); text != `<set-header name="x-api-key" exists-action="override"><value>`+masked+`</value></set-header>` {
			t.Fatal(text)
		}
	}
	if notes := stringsOf(result["notes"]); !slices.Contains(notes, fmt.Sprintf("%d message locks will expire automatically.", count)) {
		t.Fatal(notes)
	}
}

// A message text cut at maxBytes inside a secret value is masked to the cut,
// as the value runs on past it.
func TestBusReadMasksCutTextsToTheCut(t *testing.T) {
	d := workertest.Track(Drivers())["azure"]
	head := `<set-header name="Authorization" exists-action="override"><value>`
	body := head + "Basic dXNlcjpGSVJTVA==\nU0VDT05ETElORQ==\nTSECRETTHIRD</value></set-header>"
	for _, tc := range []struct {
		maxBytes int
		want     string
	}{
		{len(body), head + masked + "</value></set-header>"},
		{strings.Index(body, "U0VD") + 4, head + masked},
		{strings.Index(body, "TSECRET") + 4, head + masked},
	} {
		f := &fixture{t: t}
		s := f.session()
		do := s.Do
		s.Do = func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == "my-bus.servicebus.windows.net" && strings.HasSuffix(r.URL.Path, "/head") {
				if f.locks++; f.locks > 1 {
					return answer(204, nil), nil
				}
				res := answer(201, body)
				res.Header.Set("BrokerProperties", `{"LockToken":"lock","MessageId":"one","SequenceNumber":17}`)
				return res, nil
			}
			return do(r)
		}
		args := raw(obj{"namespace": busID, "queue": "abc", "maxBytes": tc.maxBytes})
		res, e := d.Execute(t.Context(), s, gpp.ExecuteParams{Tool: "azure_servicebus_read", Arguments: args, Connection: cfg, Limits: limits, Policy: gpp.PolicyView{Limits: &limits}})
		messages := list(object(decode(res.StructuredContent))["messages"])
		if e != nil || len(messages) != 1 {
			t.Fatalf("%v: %s", e, res.StructuredContent)
		}
		row := object(messages[0])
		if text := str(row["text"]); text != tc.want || row["truncated"] != (tc.maxBytes < len(body)) {
			t.Errorf("maxBytes %d: %q, truncated %v", tc.maxBytes, text, row["truncated"])
		}
	}
}

// Documentation that names a secret header and opens its <value> without
// closing it loses the rest of that line, as a value cut off would, and
// keeps the lines after it. A snippet that closes loses only its value.
func TestARMDocsSnippet(t *testing.T) {
	path := root + "Microsoft.ApiManagement/service/s/apis/orders"
	setup := "Gateway setup: inside <inbound>, add <set-header name=\"Ocp-Apim-Subscription-Key\" exists-action=\"override\"><value>"
	example := "Example: <set-header name=\"Ocp-Apim-Subscription-Key\"><value>"
	rest := "\nRate limits: 100 calls per minute per key.\nErrors: 429 when over the limit, 401 when the key is missing."
	for _, tc := range []struct{ desc, want string }{
		{setup + " followed by your key." + rest, setup + " " + masked + rest},
		{example + weak + "</value></set-header>" + rest, example + masked + "</value></set-header>" + rest},
	} {
		_, result := armResult(t, "GET", path, string(raw(obj{"id": path, "properties": obj{"displayName": "Orders", "description": tc.desc}})))
		if got := str(at(object(result["body"]), "properties", "description")); got != tc.want || fmt.Sprint(result["masked"]) != "1" {
			t.Errorf("masked %v\n%s", result["masked"], got)
		}
	}
}

func TestRedactKeepsOrdinaryData(t *testing.T) {
	ordinary := `{"accessPolicies":[{"permissions":{"secrets":["get","list"],"keys":["get"]}}],"secretNames":["a"],"keysMetadata":{"primaryMasterKey":{"generationTime":"2026-01-01T00:00:00Z"}},"value":"westeurope","note":"plain text"}`
	v := decode([]byte(ordinary))
	if n := redact(context.Background(), v, ""); n != 0 || string(raw(v)) != string(raw(decode([]byte(ordinary)))) {
		t.Fatalf("%d %s", n, raw(v))
	}
	for _, tc := range []struct {
		body       string
		secretPath bool
		want       string
		n          int
	}{
		{"plain text", false, "plain text", 0},
		{"AzureAbc", true, masked, 1},
		{masked, true, masked, 0},
		{"", true, "", 0},
	} {
		if b, n := redactBody(context.Background(), tc.body, tc.secretPath, false); b != tc.want || n != tc.n {
			t.Errorf("%q %v: %v %d", tc.body, tc.secretPath, b, n)
		}
	}
}

func TestMaskLeaves(t *testing.T) {
	v := obj{"a": []any{"x", obj{"b": "y"}, json.Number("1")}, "c": obj{"d": "z"}, "e": true}
	if n := maskLeaves(v); n != 3 || string(raw(v)) != `{"a":["‹masked›",{"b":"‹masked›"},1],"c":{"d":"‹masked›"},"e":true}` {
		t.Fatal(n, string(raw(v)))
	}
}

func TestSecretNames(t *testing.T) {
	for name, secret := range map[string]bool{
		"sendKeyValue": true, "validationKey": true, "decryptionKey": true, "encryptionKey": true,
		"integrityKey": true, "certificateKey": true, "x-functions-key": true, "Ocp-Apim-Subscription-Key": true,
		"x-api-key": true, "fs.azure.account.key.store.blob.core.windows.net": true, "aof-storage-connection-string-0": true,
		"MyApp:SigningKey": true, "Vpn:Passphrase": true, "valueInCurrentSlot": true, "valueInTargetSlot": true, "bsl": true,
		"storageKey": true, "psk": true, "vpnPsk": true, "Proxy-Authorization": true, "Cookie": true, "Set-Cookie": true,
		"systemKeys": true, "MyApp:FunctionKey": true, "private-key": true, "client.key": true, "shared.key": true,
		"primary-key": true, "secondary.key": true, "master-key": true, "admin.key": true, "auth-key": true,
		"authorization.key": true, "storage-key": true, "system.keys": true, "signing-key": true, "validation.key": true,
		"send-key-value": true, "value-in-target-slot": true, "custom.data": true, "user-data": true,
		"connection.string": true, "account-key": true, "access.key": true,
		"keyVaultId": false, "keySource": false, "encryptionKeySource": false, "certificateKeyVaultSecretId": false,
		"sendKeyName": false, "subscriptionKeyParameterNames": false, "signingKeyName": false, "keyCreationTime": false,
		"settingName": false, "absl": false, "cookieBasedAffinity": false, "affinityCookieName": false,
		"Crypto:EncryptionKeyAlgorithm": false, "ssl.client.key.file": false, "privateKeyPath": false,
		"passwordSecretIdentifier": false, "Auth:SigningKeyRotationDays": false,
	} {
		if isSecret(name) != secret {
			t.Errorf("isSecret(%q) = %v", name, !secret)
		}
	}
}

// Letters such as the long s and the dotless i fold to ASCII in service
// names, provider namespaces and resource types.
func TestFoldedNames(t *testing.T) {
	if got := service("Micro\u017Foft.KeyVault"); got != "keyvault" {
		t.Errorf("service: %s", got)
	}
	r := parseID(root + "Micro\u017Foft.In\u017Fights/component\u017F/c")
	if r.typ != "microsoft.insights/components" || !slices.Equal(r.ns, []string{"microsoft.insights"}) {
		t.Errorf("%s %v", r.typ, r.ns)
	}
}

// App Configuration values keep the rest of a URL readable.
func TestAppConfigMasksOnlyTheSignature(t *testing.T) {
	d := workertest.Track(Drivers())["azure"]
	f := &fixture{t: t, setting: "https://store001.blob.core.windows.net/c/b?sv=2024-01-01&sig=" + weak}
	p := gpp.ExecuteParams{Tool: "azure_appconfig_read", Arguments: raw(obj{"resource": configID, "key": "theme"}), Connection: cfg, Limits: limits, Policy: gpp.PolicyView{Limits: &limits}}
	res, e := d.Execute(t.Context(), f.session(), p)
	if e != nil || str(object(decode(res.StructuredContent))["value"]) != "https://store001.blob.core.windows.net/c/b?sv=2024-01-01&sig="+masked {
		t.Fatal(e, string(res.StructuredContent))
	}
}
