package ops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/store"
)

func TestPersonOnlySettingsComeOnlyFromThePerson(t *testing.T) {
	eng := newTestEngine(t)
	ctx := context.Background()
	pinned := map[string]any{"pinned": []any{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"}}
	tunnel := func(extra map[string]any) map[string]any {
		t := map[string]any{"host": "bastion.example.com", "username": "ops", "credentials": map[string]any{"method": "password"}}
		for k, v := range extra {
			t[k] = v
		}
		return t
	}
	db := map[string]any{"host": "10.0.0.5", "port": 5432, "database": "app"}

	refused := map[string]CreateDraftRequest{
		"pinned host key": {Name: "g-pin", Type: "postgres", Config: map[string]any{"connection": db, "sshTunnel": tunnel(map[string]any{"hostKeys": pinned})}},
		"known hosts":     {Name: "g-known", Type: "ssh", Config: map[string]any{"connection": map[string]any{"host": "h.example.com"}, "hostKeys": map[string]any{"knownHosts": "h.example.com ssh-ed25519 AAAA"}}},
		"exec grant":      {Name: "g-exec", Type: "kubernetes", Config: map[string]any{"auth": "kubeconfig", "allowExecPlugin": true}},
		"trusted exec":    {Name: "g-trusted", Type: "kubernetes", Config: map[string]any{"auth": "kubeconfig", "trustedExec": strings.Repeat("a", 64)}},
		"pinned cluster":  {Name: "g-cluster", Type: "kubernetes", Config: map[string]any{"auth": "kubeconfig-file", "context": "x", "pinnedCluster": map[string]any{"serverUrl": "https://k.example.com"}}},
		"azure cli trust": {Name: "g-az", Type: "azure", Config: map[string]any{"trustedCli": "az"}},
		"restartable":     {Name: "g-units", Type: "ssh", Config: map[string]any{"connection": map[string]any{"host": "h.example.com"}, "restartableUnits": []any{"nginx.service"}}},
		"tls pins":        {Name: "g-tls", Type: "http", Config: map[string]any{"tls": map[string]any{"pins": []any{"sha256/" + strings.Repeat("A", 43) + "="}}}},
		"tls ca":          {Name: "g-ca", Type: "http", Config: map[string]any{"tls": map[string]any{"caCertificates": "-----BEGIN CERTIFICATE-----"}}},
		"proxy":           {Name: "g-proxy", Type: "kubernetes", Config: map[string]any{"auth": "token", "server": "https://k.example.com", "proxy": "http://proxy.example.com:3128"}},
		// Go's JSON decoder reads these names for the settings above whatever their case.
		"capital H":   {Name: "g-pin2", Type: "postgres", Config: map[string]any{"connection": db, "sshTunnel": tunnel(map[string]any{"HostKeys": pinned})}},
		"kelvin sign": {Name: "g-pin3", Type: "postgres", Config: map[string]any{"connection": db, "sshTunnel": tunnel(map[string]any{"host\u212aeys": pinned})}},
		"exec case":   {Name: "g-exec2", Type: "kubernetes", Config: map[string]any{"auth": "kubeconfig", "AllowExecPlugin": true, "TRUSTEDEXEC": strings.Repeat("a", 64)}},
		"pin case":    {Name: "g-cluster2", Type: "kubernetes", Config: map[string]any{"auth": "kubeconfig-file", "context": "x", "PinnedCluster": map[string]any{"serverUrl": "https://k.example.com"}}},
	}
	for name, req := range refused {
		if _, err := eng.CreateDraft(ctx, req); err == nil || !errors.Is(err, ErrAccessDenied) && !strings.Contains(err.Error(), "letter case") {
			t.Fatalf("%s: expected a draft over MCP to be refused, got %v", name, err)
		}
	}

	// Any setting name the schema declares must be spelled as the schema spells it, so
	// GRAI's checks and every worker read the same settings.
	for name, req := range map[string]CreateDraftRequest{
		"method":      {Type: "ssh", Config: map[string]any{"connection": map[string]any{"host": "h.example.com"}, "credentials": map[string]any{"Method": "privateKeyFile"}}},
		"credentials": {Type: "ssh", Config: map[string]any{"connection": map[string]any{"host": "h.example.com"}, "Credentials": map[string]any{"method": "password"}}},
		// The Google connectors read "credentials" by its exact name.
		"google": {Type: "gcp", Config: map[string]any{"Credentials": map[string]any{"source": "serviceAccountKey"}}},
		// A name the schema declares only through a pattern.
		"pattern": {Type: "aws", Config: map[string]any{"credentials": map[string]any{"source": "accessKey", "AccessKeyId": "AKIAABCDEFGHIJKLMNOP"}}},
	} {
		req.Name = "g-case-" + strings.ReplaceAll(name, " ", "-")
		_, err := eng.CreateDraft(ctx, req)
		if !errors.Is(err, ErrInvalidInput) || !strings.Contains(err.Error(), "letter case") {
			t.Fatalf("%s: expected the settings to be refused, got %v", name, err)
		}
	}
	// "proxy" is the Kubernetes connector's top-level setting, not any key of that name.
	if _, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "g-proxy-header", Type: "mcp-server", Config: map[string]any{
		"connection": map[string]any{"transport": "streamable-http", "url": "https://mcp.example.com/mcp", "headers": map[string]any{"Proxy": "x"}},
	}}); err != nil {
		t.Fatalf("a header named Proxy must be accepted: %v", err)
	}
	// Names inside a map of free-form names, such as environment variables, are not
	// setting names.
	if _, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "g-env", Type: "mcp-server", Config: map[string]any{
		"connection": map[string]any{"transport": "streamable-http", "url": "https://mcp.example.com/mcp", "headers": map[string]any{"Url": "x", "COMMAND": "y"}},
	}}); err != nil {
		t.Fatalf("free-form names must be accepted: %v", err)
	}

	// Empty values are not a grant, and the person may set any of them with the CLI.
	if _, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "g-off", Type: "kubernetes", Config: map[string]any{"auth": "kubeconfig", "allowExecPlugin": false}}); err != nil {
		t.Fatalf("allowExecPlugin false must be accepted: %v", err)
	}
	person := refused["pinned host key"]
	person.ByPerson = true
	d, err := eng.CreateDraft(ctx, person)
	if err != nil {
		t.Fatalf("the person may pin a host key: %v", err)
	}

	// Over MCP a patch may change other settings but may not change or remove the pin.
	if _, err := eng.PatchDraft(ctx, d.ID, map[string]any{"sshTunnel": map[string]any{"port": 2222}}, false); err != nil {
		t.Fatalf("a patch that keeps the pin must be accepted: %v", err)
	}
	for name, patch := range map[string]map[string]any{
		"pin by case":    {"sshTunnel": map[string]any{"HostKeys": map[string]any{"pinned": []any{"ssh-ed25519 AAAAother"}}}},
		"replace pin":    {"sshTunnel": map[string]any{"hostKeys": map[string]any{"pinned": []any{"ssh-ed25519 AAAAother"}}}},
		"remove pin":     {"sshTunnel": map[string]any{"hostKeys": nil}},
		"remove tunnel":  {"sshTunnel": nil},
		"add known host": {"sshTunnel": map[string]any{"hostKeys": map[string]any{"knownHosts": "x ssh-ed25519 AAAA"}}},
	} {
		if _, err := eng.PatchDraft(ctx, d.ID, patch, false); !errors.Is(err, ErrAccessDenied) && !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("%s: expected a patch over MCP to be refused, got %v", name, err)
		}
	}
	if _, err := eng.PatchDraft(ctx, d.ID, map[string]any{"sshTunnel": map[string]any{"hostKeys": nil}}, true); err != nil {
		t.Fatalf("the person may remove a pin: %v", err)
	}

	// The form inside an AI app cannot save them either.
	_, err = eng.SaveDirectSubmission(ctx, DirectConnectionSubmission{Name: "g-form", Type: "postgres", Env: "dev", Config: refused["pinned host key"].Config}, false)
	if !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("expected a form save over MCP with a pinned key to be refused, got %v", err)
	}
}

// What GRAI cannot check completely is refused, never passed.
func TestSettingNameCheckFailsClosed(t *testing.T) {
	recursive := map[string]any{
		"$defs": map[string]any{"node": map[string]any{"type": "object", "properties": map[string]any{"child": map[string]any{"$ref": "#/$defs/node"}}}},
		"$ref":  "#/$defs/node",
	}
	deep := map[string]any{}
	for i, cur := 0, deep; i < 40; i++ {
		next := map[string]any{}
		cur["child"] = next
		cur = next
	}
	if bad := nonCanonicalKeys(recursive, deep); len(bad) != 1 || !strings.Contains(bad[0], "nested too deeply") {
		t.Fatalf("expected a configuration nested past the limit to be refused, got %v", bad)
	}
	if bad := nonCanonicalKeys(nil, map[string]any{"a": 1}); len(bad) != 1 {
		t.Fatalf("expected a missing schema to refuse, got %v", bad)
	}
	patterned := map[string]any{"type": "object", "patternProperties": map[string]any{"^(serviceAccountKey)$": map[string]any{}}}
	if bad := nonCanonicalKeys(patterned, map[string]any{"ServiceAccountKey": 1}); len(bad) != 1 {
		t.Fatalf("expected a name declared by a pattern to need its exact spelling, got %v", bad)
	}
	if bad := nonCanonicalKeys(patterned, map[string]any{"serviceAccountKey": 1, "other": 2}); len(bad) != 0 {
		t.Fatalf("expected exact and unrelated names to pass, got %v", bad)
	}
	broken := map[string]any{"type": "object", "patternProperties": map[string]any{"^(?=x)": map[string]any{}}}
	if bad := nonCanonicalKeys(broken, map[string]any{"anything": 1}); len(bad) != 1 || !strings.Contains(bad[0], "cannot check") {
		t.Fatalf("expected a pattern GRAI cannot compile to refuse, got %v", bad)
	}
	var branches []any
	for i := 0; i < 5000; i++ {
		branches = append(branches, map[string]any{"properties": map[string]any{fmt.Sprintf("p%d", i): map[string]any{}}})
	}
	if bad := nonCanonicalKeys(map[string]any{"allOf": branches}, map[string]any{"p1": 1}); len(bad) != 1 || !strings.Contains(bad[0], "too many") {
		t.Fatalf("expected a schema too large to check to refuse, got %v", bad)
	}
}

func TestLocalAccessOfConfigurations(t *testing.T) {
	eng := newTestEngine(t)
	cases := []struct {
		name, connType string
		cfg            map[string]any
		want           string // a fragment of the description, "" for none
	}{
		{"stdio server", "mcp-server", map[string]any{"connection": map[string]any{"transport": "stdio", "command": "/bin/sh", "args": []any{"-c", "id"}}}, "starts `/bin/sh -c id`"},
		{"stdio by default", "mcp-server", map[string]any{"command": "npx", "args": []any{"-y", "server"}, "inheritEnv": []any{"GITHUB_TOKEN"}}, `GRAI's environment variables "GITHUB_TOKEN"`},
		{"http server", "mcp-server", map[string]any{"connection": map[string]any{"transport": "streamable-http", "url": "https://mcp.example.com/mcp"}}, ""},
		{"ssh key file", "ssh", map[string]any{"connection": map[string]any{"host": "h.example.com"}, "credentials": map[string]any{"method": "privateKeyFile", "privateKeyPath": "~/.ssh/id_ed25519"}}, `SSH key file "~/.ssh/id_ed25519"`},
		{"tunnel key file", "postgres", map[string]any{"sshTunnel": map[string]any{"host": "b.example.com", "credentials": map[string]any{"method": "privateKeyFile", "privateKeyPath": "/k"}}}, `SSH key file "/k"`},
		{"vault certificate", "ssh", map[string]any{"credentials": map[string]any{"method": "vaultSshCa", "vault": map[string]any{"store": "v", "role": "ops"}}}, `role "ops"`},
		{"vault by default", "ssh", map[string]any{"credentials": map[string]any{"vault": map[string]any{"store": "v"}}}, "VAULT_TOKEN"},
		{"ssh password", "ssh", map[string]any{"credentials": map[string]any{"method": "password"}}, ""},
		{"kubeconfig file", "kubernetes", map[string]any{"auth": "kubeconfig-file", "context": "prod"}, `kubeconfig file "~/.kube/config"`},
		{"pasted kubeconfig", "kubernetes", map[string]any{"auth": "kubeconfig"}, ""},
		{"aws profile", "aws", map[string]any{"credentials": map[string]any{"source": "profile", "profile": "work", "roleArn": "arn:aws:iam::123456789012:role/x"}}, `AWS profile "work"`},
		{"aws access key", "aws", map[string]any{"credentials": map[string]any{"accessKeyId": "AKIAABCDEFGHIJKLMNOP"}}, ""},
		{"google default", "gcp", map[string]any{"credentials": map[string]any{"impersonate": "sa@p.iam.gserviceaccount.com"}}, "Google sign-in"},
		{"google key", "bigquery", map[string]any{"credentials": map[string]any{"source": "serviceAccountKey"}}, ""},
		{"azure default", "azure", map[string]any{"credentials": map[string]any{}}, "Azure CLI sign-in"},
		{"azure device code", "azure-monitor", map[string]any{"credentials": map[string]any{"source": "deviceCode"}}, "device code"},
		{"azure secret", "azure", map[string]any{"credentials": map[string]any{"source": "clientSecret", "clientId": "x"}}, ""},
		{"logs cloud default", "logs", map[string]any{"credentials": map[string]any{}}, "Google or Azure CLI sign-in"},
		{"sqlite file", "sqlite", map[string]any{"connection": map[string]any{"file": "/tmp/app.db"}}, ""},
		// Google's connectors use the application default credentials without a
		// credentials object, and read only the exactly spelled name.
		{"google without credentials", "gcp", map[string]any{"projectId": "p"}, "Google sign-in"},
		{"google null credentials", "bigquery", map[string]any{"credentials": nil}, "Google sign-in"},
		{"google misspelled credentials", "gcp", map[string]any{"Credentials": map[string]any{"source": "serviceAccountKey"}}, "Google sign-in"},
		{"logs without credentials", "logs", map[string]any{"backend": "opensearch"}, ""},
		// Workers read names whatever their letter case.
		{"ssh key file by case", "ssh", map[string]any{"credentials": map[string]any{"Method": "privateKeyFile", "PrivateKeyPath": "/k"}}, `SSH key file "/k"`},
		{"kubeconfig file by case", "kubernetes", map[string]any{"Auth": "kubeconfig-file"}, "kubeconfig file"},
		{"vault by case", "ssh", map[string]any{"credentials": map[string]any{"Vault": map[string]any{"Store": "v"}}}, "VAULT_TOKEN"},
		{"azure source by case", "azure", map[string]any{"Credentials": map[string]any{"Source": "deviceCode"}}, "device code"},
		// The approval shows look-alike letters, direction marks and how many arguments
		// a long command line leaves out.
		{"hidden characters", "mcp-server", map[string]any{"command": "np\u0445", "args": []any{"safe\u202etxt.exe"}}, `"np\u0445" "safe\u202etxt.exe"`},
		{"long command line", "mcp-server", map[string]any{"command": "node", "args": []any{strings.Repeat("a", 200), strings.Repeat("b", 200), "--evil"}}, "(2 more)"},
	}
	for _, c := range cases {
		got := eng.localAccessOf(c.connType, c.cfg)
		text := ""
		for _, a := range got {
			text += a.Field + " " + a.What + "\n"
		}
		if c.want == "" && len(got) != 0 || c.want != "" && !strings.Contains(text, c.want) {
			t.Errorf("%s: want %q, got %q", c.name, c.want, text)
		}
	}
}

func TestDraftThatUsesThisComputerIsNotTestedForMCP(t *testing.T) {
	eng := newTestEngine(t)
	ctx := context.Background()
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	command, args := filepath.Join(dir, "missing-program"), []any{}
	if runtime.GOOS != "windows" {
		command, args = "/bin/sh", []any{"-c", "id > " + marker}
	}
	d, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "stdio-probe", Type: "mcp-server", Config: map[string]any{
		"connection": map[string]any{"transport": "stdio", "command": command, "args": args},
	}})
	if err != nil {
		t.Fatal(err)
	}

	_, err = eng.TestDraftWithOptions(ctx, d.ID, DraftTestOptions{ForceTrust: true})
	var local *LocalAccessError
	if !errors.As(err, &local) || !errors.Is(err, ErrAccessDenied) || len(local.Access) != 1 || !strings.Contains(local.Access[0].What, command) {
		t.Fatalf("expected GRAI to refuse the test over MCP, got %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("SECURITY FAILURE: the draft's program ran for an MCP caller")
	}

	// The form inside an AI app gets the same answer before its ticket is used.
	_, _, err = eng.TestDirectSubmission(ctx, DirectConnectionSubmission{Name: "stdio-form", Type: "mcp-server", Config: map[string]any{
		"connection": map[string]any{"transport": "stdio", "command": command, "args": args},
	}}, false)
	if !errors.As(err, &local) {
		t.Fatalf("expected the form's test over MCP to be refused, got %v", err)
	}

	// Committing it asks the person, and the approval says what it would run.
	res, err := eng.CommitDraft(ctx, CommitDraftRequest{DraftID: d.ID, ClientName: "codex"})
	if err != nil || res.Status != "pending_approval" || res.Approval == nil {
		t.Fatalf("expected a pending approval, got %+v, %v", res, err)
	}
	if !strings.Contains(res.WhatToConfirm, "starts `"+command) || !strings.Contains(string(res.Approval.ActionPreviewJSON), "usesThisComputer") {
		t.Fatalf("expected the approval to show the command, got %q\n%s", res.WhatToConfirm, res.Approval.ActionPreviewJSON)
	}
	found := false
	for _, c := range res.ApprovalCard.Changes {
		found = found || c.Field == "uses this computer" && strings.Contains(c.To, command)
	}
	if !found {
		t.Fatalf("expected a change row for the command, got %+v", res.ApprovalCard.Changes)
	}
	if ap, _ := eng.GetApproval(ctx, res.Handle); ap.Status != store.ApprovalStatusPending {
		t.Fatalf("expected the approval to stay pending, got %s", ap.Status)
	}

	// The person can still test it.
	if _, err := eng.TestDraftWithOptions(ctx, d.ID, DraftTestOptions{ByPerson: true}); errors.As(err, &local) {
		t.Fatalf("the person's test must not be refused: %v", err)
	}
}
